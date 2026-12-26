// Package netops assembles the network operations domains for the API and worker.
package netops

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis_rate/v10"
	"github.com/hibiken/asynq"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"

	"github.com/gatework/go-zabbix"
	"github.com/gatework/net-connector/transport/ssh"

	"github.com/gatework/motor/internal/config"
	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/assurance"
	"github.com/gatework/motor/internal/netops/circuit"
	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/netops/diagnostic"
	"github.com/gatework/motor/internal/netops/fabric"
	"github.com/gatework/motor/internal/netops/firemon"
	"github.com/gatework/motor/internal/netops/wireless"
	"github.com/gatework/motor/internal/platform/authz"
)

// Module holds the network domains' services and handlers.
type Module struct {
	assurance   *assurance.Service
	guard       *authz.Guard
	wirelessSvc *wireless.Service
	runKinds    map[string]runKind
	db          *gorm.DB
	syncer      *device.Syncer
	connections *access.Connections
	sweeper     *access.Sweeper

	diagnostics *diagnostic.Service
	deployments *deploy.Service
	deployer    *deploy.Runner
	wireless    *wireless.Runner
	fabric      *fabric.Runner
	firemon     *firemon.Runner

	deviceHandler     *device.Handler
	circuitHandler    *circuit.Handler
	accessHandler     *access.Handler
	diagnosticHandler *diagnostic.Handler
	deployHandler     *deploy.Handler
	wirelessHandler   *wireless.Handler
	fabricHandler     *fabric.Handler
	firemonHandler    *firemon.Handler
}

// New constructs the network services using the application-owned connections.
func New(cfg config.Config, db *gorm.DB, rdb *redis.Client, tasks *asynq.Client, guard *authz.Guard, log *slog.Logger) (*Module, error) {
	source, err := device.NewNetdisco(device.NetdiscoConfig{
		URL: cfg.Netdisco.URL, Tenant: cfg.Netdisco.Tenant, TimeZone: cfg.Netdisco.TimeZone, Username: cfg.Netdisco.Username,
		Password: cfg.Netdisco.Password, APIKey: cfg.Netdisco.APIKey,
	})
	if err != nil {
		return nil, fmt.Errorf("netops: %w", err)
	}
	monitoring, err := monitoringClient(cfg.Zabbix)
	if err != nil {
		return nil, err
	}
	n := &Module{guard: guard, db: db}
	devices := device.NewService(db)
	n.syncer = device.NewSyncer(db, tasks, source, log)
	n.connections = access.NewConnections(db, devices, deviceAccess(cfg.Device))
	leases := access.NewLeases(db)
	n.sweeper = access.NewSweeper(leases, log)
	inspector := asynq.NewInspectorFromRedisClient(rdb)

	n.diagnostics = diagnostic.NewService(db, redis_rate.NewLimiter(rdb), diagnostic.Config{
		Name: cfg.Diagnostic.Name, PublicHost: cfg.Diagnostic.PublicHost,
		ServerPorts: cfg.Diagnostic.ServerPorts, MaxConcurrent: cfg.Diagnostic.MaxConcurrent,
		RateLimit: cfg.Diagnostic.RateLimit, RateWindow: cfg.Diagnostic.RateWindow,
	}, log)
	deployments := deploy.NewService(db, tasks, inspector, n.connections, deploy.Config{
		Enabled: cfg.Deploy.Enabled, TargetTimeout: cfg.Deploy.TargetTimeout,
		MaxTargets: cfg.Deploy.MaxTargets, MaxScriptBytes: cfg.Deploy.MaxScriptBytes,
	})
	n.deployments = deployments

	w := cfg.Wireless
	wsvc := wireless.NewService(db, tasks, devices, n.connections, wireless.Config{
		CollectTimeout: w.CollectTimeout, CommandTimeout: w.CommandTimeout, MaxOutputBytes: w.MaxOutputBytes,
		Interval: w.Interval, StaleAfter: w.StaleAfter, APUsername: w.APUsername, APPassword: w.APPassword,
	})
	n.wirelessSvc = wsvc
	n.deployer = deploy.NewRunner(deployments, leases, deploy.ConnectorDialer(), log, map[deploy.ManagedKind]deploy.CheckOperation{
		deploy.ManagedFiremonPolicy:  n.checkFiremon,
		deploy.ManagedWirelessClient: checkWirelessAction(wsvc, guard),
	})
	n.wireless = wireless.NewRunner(wsvc, n.connections, leases, wireless.ConnectorDialer(), log)
	n.wirelessHandler = wireless.NewHandler(wsvc)

	fabrics := n.setupFabric(cfg, tasks, inspector, devices, leases, source, monitoring, log)

	fw := cfg.Firemon
	firemons := firemon.NewService(db, tasks, inspector, devices, n.connections, firemon.Config{
		SnapshotDir: fw.SnapshotDir, MaxConfigBytes: fw.MaxConfigBytes, MaxRequestRows: fw.MaxRequestRows,
		MaxCollectionTargets: fw.MaxCollectionTargets, CollectTimeout: fw.CollectTimeout, AnalysisTimeout: fw.AnalysisTimeout,
	})
	if n.firemon, err = firemon.NewRunner(firemons, n.connections, leases, firemon.ConnectorDialer(), log); err != nil {
		return nil, fmt.Errorf("netops: %w", err)
	}
	n.firemon.SetScheduleAuthorizer(guard.Allowed)
	n.firemonHandler = firemon.NewHandler(firemons)
	n.runKinds = map[string]runKind{
		"diagnostic":          {diagnostic.PermRun, diagnostic.PermRun, n.diagnostics.Stop},
		"deployment":          {deploy.PermQuery, deploy.PermCancel, deployments.Cancel},
		"fabric.change":       {fabric.PermQuery, fabric.PermExecute, fabrics.CancelChange},
		"fabric.collection":   {read: fabric.PermQuery},
		"wireless.collection": {read: wireless.PermQuery},
		"firemon.import":      {firemon.PermList, firemon.PermImport, func(ctx context.Context, _ int64, id int64) error { return firemons.CancelImport(ctx, id) }},
		"firemon.collection":  {firemon.PermList, firemon.PermCollect, func(ctx context.Context, _ int64, id int64) error { return firemons.CancelCollection(ctx, id) }},
		"firemon.analysis":    {firemon.PermQuery, firemon.PermQuery, firemons.CancelAnalysis},
		"firemon.draft":       {firemon.PermDesign, firemon.PermDesign, firemons.CancelDraft},
	}

	n.deviceHandler = device.NewHandler(devices, device.NewGroups(db), n.syncer)
	n.diagnosticHandler = diagnostic.NewHandler(n.diagnostics)
	n.deployHandler = deploy.NewHandler(deployments)
	var metrics circuit.Metrics
	if monitoring != nil {
		metrics = monitoring.Metrics()
	}
	n.circuitHandler = circuit.NewHandler(circuit.NewService(db, metrics))
	n.accessHandler = access.NewHandler(n.connections, leases)
	return n, nil
}

// monitoringClient returns nil, which circuit treats as "not configured", when
// no URL is set.
func monitoringClient(c config.Zabbix) (*zabbix.Client, error) {
	if c.URL == "" {
		return nil, nil //nolint:nilnil // no Zabbix is a supported configuration
	}
	client, err := zabbix.New(c.URL, zabbix.Version(c.Version), zabbix.WithAPIToken(c.Token))
	if err != nil {
		return nil, fmt.Errorf("app: zabbix client: %w", err)
	}
	return client, nil
}

func deviceAccess(c config.Device) access.Config {
	profiles := make(map[string]access.Credentials, len(c.Profiles))
	for name, p := range c.Profiles {
		profiles[name] = access.Credentials{Username: p.Username, Password: p.Password, EnablePassword: p.EnablePassword}
	}
	return access.Config{
		Default:        access.Credentials{Username: c.Username, Password: c.Password, EnablePassword: c.EnablePassword},
		Profiles:       profiles,
		HostKeyPolicy:  ssh.Policy(strings.ReplaceAll(c.HostKeyPolicy, "_", "-")),
		KnownHosts:     c.KnownHosts,
		LoginTimeout:   c.LoginTimeout,
		CommandTimeout: c.CommandTimeout,
	}
}

// RegisterRoutes mounts authenticated network resources.
func (n *Module) RegisterRoutes(r gin.IRouter) {
	guard := n.guard
	n.registerRuns(r)
	registerWirelessActions(r, guard, n.wirelessSvc, n.deployments)
	r.POST("/firemon/drafts/:id/deployments", guard.Require(firemon.PermDesign), guard.Require(deploy.PermCreate), n.prepareFiremonChange)
	r.GET("/devices/:id/capabilities", guard.Require(device.PermQuery), n.capabilities)
	r.POST("/configurations/compare", guard.Require(device.PermQuery), compareConfigurations)
	n.assurance.RegisterRoutes(r, guard)
	n.deviceHandler.Register(r, guard)
	n.accessHandler.Register(r, guard)
	n.circuitHandler.Register(r, guard)
	n.diagnosticHandler.Register(r, guard)
	n.deployHandler.Register(r, guard)
	reviews := r.Group("/firemon", guard.Require(firemon.PermList))
	n.deployHandler.RegisterFiremonReview(reviews, guard)
	reviews.POST("/deployments/:id/retry", guard.Require(deploy.PermRetry), guard.Require(deploy.PermCreate), guard.Require(firemon.PermDesign), n.retryFiremonChange)
	reviews.POST("/deployments/:id/reconcile", guard.Require(deploy.PermExecute), n.reconcileFiremonChange)
	n.wirelessHandler.Register(r, guard)
	n.fabricHandler.Register(r, guard)
	n.firemonHandler.Register(r, guard)
}

// Shutdown drains the host-bound diagnostic processes.
func (n *Module) Shutdown(ctx context.Context) error { return n.diagnostics.Shutdown(ctx) }

// RegisterTasks installs worker handlers and recovers interrupted device syncs.
func (n *Module) RegisterTasks(ctx context.Context, mux *asynq.ServeMux) error {
	n.assurance.Register(mux)
	n.syncer.Register(mux)
	n.sweeper.Register(mux)
	n.deployer.Register(mux)
	n.wireless.Register(mux)
	n.fabric.Register(mux)
	n.firemon.Register(mux)
	return n.syncer.Recover(ctx)
}

// Schedule lists the fixed housekeeping schedule other domains need.
func (n *Module) Schedule() []*asynq.PeriodicTaskConfig {
	out := []*asynq.PeriodicTaskConfig{n.assurance.Schedule(), n.syncer.Schedule(), n.sweeper.Schedule(), n.deployer.Schedule()}
	out = append(out, n.wireless.Schedule()...)
	out = append(out, n.fabric.Schedule()...)
	return append(out, n.firemon.Schedule()...)
}

// Permissions lists network resource permissions for the role catalogue.
func Permissions() []authz.Permission {
	var catalog []authz.Permission
	catalog = append(catalog, device.Permissions()...)
	catalog = append(catalog, circuit.Permissions()...)
	catalog = append(catalog, access.Permissions()...)
	catalog = append(catalog, diagnostic.Permissions()...)
	catalog = append(catalog, deploy.Permissions()...)
	catalog = append(catalog, wireless.Permissions()...)
	catalog = append(catalog, fabric.Permissions()...)
	catalog = append(catalog, firemon.Permissions()...)
	catalog = append(catalog, authz.Resource(device.PermNetwork, "network:run", "运行记录", 10, authz.ActionList)...)
	catalog = append(catalog, assurance.Permissions()...)
	return catalog
}

func (n *Module) setupFabric(cfg config.Config, tasks *asynq.Client, inspector *asynq.Inspector, devices *device.Service, leases *access.Leases, source *device.Netdisco, monitoring *zabbix.Client, log *slog.Logger) *fabric.Service {
	fc := cfg.Fabric
	fabrics := fabric.NewService(n.db, tasks, inspector, devices, n.connections, fabric.Config{
		ChangesEnabled: fc.ChangesEnabled, CollectParallel: fc.CollectParallel,
		DeviceTimeout: fc.DeviceTimeout, MaxChangeTargets: fc.MaxChangeTargets,
	})
	n.assurance = assurance.New(n.db, source, monitoring, assurance.Config{
		MaxAge: fc.MaxEvidenceAge, Interval: fc.ReviewInterval, Timeout: fc.ReviewTimeout, Rules: cfg.Zabbix.Rules,
		DiscoveryKey:  strings.Join([]string{cfg.Netdisco.URL, cfg.Netdisco.Tenant, cfg.Netdisco.TimeZone}, "|"),
		MonitoringKey: cfg.Zabbix.URL + "|" + cfg.Zabbix.Version,
	})
	n.assurance.Configure(tasks, fabrics.Locate, n.guard.Allowed)
	fabrics.SetAssurance(n.assurance, n.guard.Allowed)
	n.fabric = fabric.NewRunner(fabrics, leases, fabric.ConnectorDialer(), log)
	n.fabricHandler = fabric.NewHandler(fabrics)
	return fabrics
}
