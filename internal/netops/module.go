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
	"github.com/gatework/motor/internal/netops/circuit"
	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/netops/diagnostic"
	"github.com/gatework/motor/internal/netops/fabric"
	"github.com/gatework/motor/internal/netops/firewall"
	"github.com/gatework/motor/internal/netops/wireless"
	"github.com/gatework/motor/internal/platform/authz"
)

// Module holds the network domains' services and handlers.
type Module struct {
	guard         *authz.Guard
	wirelessSvc   *wireless.Service
	runKinds      map[string]runKind
	deployEnabled bool
	db            *gorm.DB
	devices       *device.Service
	syncer        *device.Syncer
	connections   *access.Connections
	leases        *access.Leases
	sweeper       *access.Sweeper

	diagnostics *diagnostic.Service
	deployments *deploy.Service
	deployer    *deploy.Runner
	wireless    *wireless.Runner
	fabric      *fabric.Runner
	firewall    *firewall.Runner

	deviceHandler     *device.Handler
	circuitHandler    *circuit.Handler
	accessHandler     *access.Handler
	diagnosticHandler *diagnostic.Handler
	deployHandler     *deploy.Handler
	wirelessHandler   *wireless.Handler
	fabricHandler     *fabric.Handler
	firewallHandler   *firewall.Handler
}

// New constructs the network services using the application-owned connections.
func New(cfg config.Config, db *gorm.DB, rdb *redis.Client, tasks *asynq.Client, guard *authz.Guard, log *slog.Logger) (*Module, error) {
	source, err := device.NewNetdisco(device.NetdiscoConfig{
		URL: cfg.Netdisco.URL, Username: cfg.Netdisco.Username,
		Password: cfg.Netdisco.Password, APIKey: cfg.Netdisco.APIKey,
	})
	if err != nil {
		return nil, fmt.Errorf("netops: %w", err)
	}
	metrics, err := zabbixMetrics(cfg.Zabbix)
	if err != nil {
		return nil, err
	}
	n := &Module{guard: guard, db: db, deployEnabled: cfg.Deploy.Enabled}
	n.devices = device.NewService(db)
	n.syncer = device.NewSyncer(db, tasks, source, log)
	n.connections = access.NewConnections(db, n.devices, deviceAccess(cfg.Device))
	n.leases = access.NewLeases(db)
	n.sweeper = access.NewSweeper(n.leases, log)

	n.diagnostics = diagnostic.NewService(db, redis_rate.NewLimiter(rdb), diagnostic.Config{
		Name: cfg.Diagnostic.Name, PublicHost: cfg.Diagnostic.PublicHost,
		ServerPorts: cfg.Diagnostic.ServerPorts, MaxConcurrent: cfg.Diagnostic.MaxConcurrent,
		RateLimit: cfg.Diagnostic.RateLimit, RateWindow: cfg.Diagnostic.RateWindow,
	}, log)
	deployments := deploy.NewService(db, tasks, asynq.NewInspectorFromRedisClient(rdb), n.connections, deploy.Config{
		Enabled: cfg.Deploy.Enabled, TargetTimeout: cfg.Deploy.TargetTimeout,
		MaxTargets: cfg.Deploy.MaxTargets, MaxScriptBytes: cfg.Deploy.MaxScriptBytes,
	})
	n.deployments = deployments

	w := cfg.Wireless
	wsvc := wireless.NewService(db, tasks, n.devices, n.connections, wireless.Config{
		CollectTimeout: w.CollectTimeout, CommandTimeout: w.CommandTimeout, MaxOutputBytes: w.MaxOutputBytes,
		Interval: w.Interval, StaleAfter: w.StaleAfter, APUsername: w.APUsername, APPassword: w.APPassword,
	})
	n.wirelessSvc = wsvc
	n.deployer = deploy.NewRunner(deployments, n.leases, deploy.ConnectorDialer(), log, map[string]deploy.CheckOperation{"firewall-policy": n.checkFirewall, "wireless-client": checkWirelessAction(wsvc, guard)})
	n.wireless = wireless.NewRunner(wsvc, n.connections, n.leases, wireless.ConnectorDialer(), log)
	n.wirelessHandler = wireless.NewHandler(wsvc)

	fc := cfg.Fabric
	fabrics := fabric.NewService(db, tasks, asynq.NewInspectorFromRedisClient(rdb), n.devices, n.connections, fabric.Config{
		ChangesEnabled: fc.ChangesEnabled, CollectParallel: fc.CollectParallel,
		DeviceTimeout: fc.DeviceTimeout, MaxChangeTargets: fc.MaxChangeTargets,
	})
	n.fabric = fabric.NewRunner(fabrics, n.leases, fabric.ConnectorDialer(), log)
	n.fabricHandler = fabric.NewHandler(fabrics)

	fw := cfg.Firewall
	firewalls := firewall.NewService(db, tasks, asynq.NewInspectorFromRedisClient(rdb), n.devices, n.connections, firewall.Config{
		SnapshotDir: fw.SnapshotDir, MaxConfigBytes: fw.MaxConfigBytes, MaxRequestRows: fw.MaxRequestRows,
		MaxCollectionTargets: fw.MaxCollectionTargets, CollectTimeout: fw.CollectTimeout, AnalysisTimeout: fw.AnalysisTimeout,
	})
	if n.firewall, err = firewall.NewRunner(firewalls, n.connections, n.leases, firewall.ConnectorDialer(), log); err != nil {
		return nil, fmt.Errorf("netops: %w", err)
	}
	n.firewallHandler = firewall.NewHandler(firewalls)
	n.runKinds = map[string]runKind{
		"diagnostic":          {diagnostic.PermRun, diagnostic.PermRun, n.diagnostics.Stop},
		"deployment":          {deploy.PermQuery, deploy.PermCancel, deployments.Cancel},
		"fabric.change":       {fabric.PermQuery, fabric.PermExecute, fabrics.CancelChange},
		"fabric.collection":   {read: fabric.PermQuery},
		"wireless.collection": {read: wireless.PermQuery},
		"firewall.import":     {firewall.PermList, firewall.PermImport, func(ctx context.Context, _ int64, id int64) error { return firewalls.CancelImport(ctx, id) }},
		"firewall.collection": {firewall.PermList, firewall.PermCollect, func(ctx context.Context, _ int64, id int64) error { return firewalls.CancelCollection(ctx, id) }},
		"firewall.analysis":   {firewall.PermQuery, firewall.PermQuery, firewalls.CancelAnalysis},
		"firewall.draft":      {firewall.PermDesign, firewall.PermDesign, firewalls.CancelDraft},
	}

	n.deviceHandler = device.NewHandler(n.devices, device.NewGroups(db), n.syncer)
	n.diagnosticHandler = diagnostic.NewHandler(n.diagnostics)
	n.deployHandler = deploy.NewHandler(deployments)
	n.circuitHandler = circuit.NewHandler(circuit.NewService(db, metrics))
	n.accessHandler = access.NewHandler(n.connections, n.leases)
	return n, nil
}

// zabbixMetrics returns nil, which circuit treats as "not configured", when
// no URL is set.
func zabbixMetrics(c config.Zabbix) (circuit.Metrics, error) {
	if c.URL == "" {
		return nil, nil //nolint:nilnil // no Zabbix is a supported configuration
	}
	client, err := zabbix.New(c.URL, zabbix.WithAPIToken(c.Token))
	if err != nil {
		return nil, fmt.Errorf("app: zabbix client: %w", err)
	}
	return client.Metrics(), nil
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
func (n *Module) RegisterRoutes(r gin.IRoutes, guard *authz.Guard) {
	n.registerRuns(r, guard)
	registerWirelessActions(r, guard, n.wirelessSvc, n.deployments)
	r.POST("/firewalls/drafts/:id/deployments", guard.Require(firewall.PermDesign), guard.Require(deploy.PermCreate), n.prepareFirewallChange)
	r.GET("/devices/:id/capabilities", guard.Require(device.PermQuery), n.capabilities(guard))
	r.POST("/configurations/compare", guard.Require(device.PermQuery), compareConfigurations)
	n.deviceHandler.Register(r, guard)
	n.accessHandler.Register(r, guard)
	n.circuitHandler.Register(r, guard)
	n.diagnosticHandler.Register(r, guard)
	n.deployHandler.Register(r, guard)
	n.wirelessHandler.Register(r, guard)
	n.fabricHandler.Register(r, guard)
	n.firewallHandler.Register(r, guard)
}

// Shutdown drains the host-bound diagnostic processes.
func (n *Module) Shutdown(ctx context.Context) error { return n.diagnostics.Shutdown(ctx) }

// RegisterTasks installs worker handlers and recovers interrupted device syncs.
func (n *Module) RegisterTasks(ctx context.Context, mux *asynq.ServeMux) error {
	n.syncer.Register(mux)
	n.sweeper.Register(mux)
	n.deployer.Register(mux)
	n.wireless.Register(mux)
	n.fabric.Register(mux)
	n.firewall.Register(mux)
	return n.syncer.Recover(ctx)
}

// Schedule lists the fixed housekeeping schedule other domains need.
func (n *Module) Schedule() []*asynq.PeriodicTaskConfig {
	out := []*asynq.PeriodicTaskConfig{n.syncer.Schedule(), n.sweeper.Schedule(), n.deployer.Schedule()}
	out = append(out, n.wireless.Schedule()...)
	out = append(out, n.fabric.Schedule()...)
	return append(out, n.firewall.Schedule()...)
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
	catalog = append(catalog, firewall.Permissions()...)
	catalog = append(catalog, authz.Resource(device.PermNetwork, "network:run", "运行记录", 10, authz.ActionList)...)
	return catalog
}
