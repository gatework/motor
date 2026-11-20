package app

import (
	"fmt"

	"github.com/go-redis/redis_rate/v10"
	"github.com/hibiken/asynq"

	"github.com/gatework/go-zabbix"
	"github.com/gatework/net-connector/connector"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/circuit"
	"github.com/gatework/motor/internal/config"
	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/netops/diagnostic"
	"github.com/gatework/motor/internal/netops/fabric"
	"github.com/gatework/motor/internal/netops/firewall"
	"github.com/gatework/motor/internal/netops/wireless"
)

// network holds the network domains' services and handlers.
type network struct {
	devices     *device.Service
	syncer      *device.Syncer
	connections *access.Connections
	leases      *access.Leases
	sweeper     *access.Sweeper

	diagnostics *diagnostic.Service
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

func (a *App) buildNetwork() error {
	source, err := device.NewNetdisco(device.NetdiscoConfig{
		URL: a.cfg.Netdisco.URL, Username: a.cfg.Netdisco.Username,
		Password: a.cfg.Netdisco.Password, APIKey: a.cfg.Netdisco.APIKey,
	})
	if err != nil {
		return fmt.Errorf("app: %w", err)
	}
	metrics, err := zabbixMetrics(a.cfg.Zabbix)
	if err != nil {
		return err
	}
	n := &a.net
	n.devices = device.NewService(a.db)
	n.syncer = device.NewSyncer(a.db, a.tasks, source, a.log)
	n.connections = access.NewConnections(a.db, n.devices, deviceAccess(a.cfg.Device))
	n.leases = access.NewLeases(a.db)
	n.sweeper = access.NewSweeper(n.leases, a.log)

	n.diagnostics = diagnostic.NewService(a.db, redis_rate.NewLimiter(a.rdb), diagnostic.Config{
		Name: a.cfg.Diagnostic.Name, PublicHost: a.cfg.Diagnostic.PublicHost,
		ServerPorts: a.cfg.Diagnostic.ServerPorts, MaxConcurrent: a.cfg.Diagnostic.MaxConcurrent,
		RateLimit: a.cfg.Diagnostic.RateLimit, RateWindow: a.cfg.Diagnostic.RateWindow,
	}, a.log)
	deployments := deploy.NewService(a.db, a.tasks, asynq.NewInspectorFromRedisClient(a.rdb), n.connections, deploy.Config{
		Enabled: a.cfg.Deploy.Enabled, TargetTimeout: a.cfg.Deploy.TargetTimeout,
		MaxTargets: a.cfg.Deploy.MaxTargets, MaxScriptBytes: a.cfg.Deploy.MaxScriptBytes,
	})
	n.deployer = deploy.NewRunner(deployments, n.leases, deploy.ConnectorDialer(), a.log)

	w := a.cfg.Wireless
	wsvc := wireless.NewService(a.db, a.tasks, n.devices, n.connections, wireless.Config{
		CollectTimeout: w.CollectTimeout, CommandTimeout: w.CommandTimeout, MaxOutputBytes: w.MaxOutputBytes,
		Interval: w.Interval, StaleAfter: w.StaleAfter, APUsername: w.APUsername, APPassword: w.APPassword,
	})
	n.wireless = wireless.NewRunner(wsvc, n.connections, n.leases, wireless.ConnectorDialer(), a.log)
	n.wirelessHandler = wireless.NewHandler(wsvc)

	fc := a.cfg.Fabric
	fabrics := fabric.NewService(a.db, a.tasks, asynq.NewInspectorFromRedisClient(a.rdb), n.devices, n.connections, fabric.Config{
		ChangesEnabled: fc.ChangesEnabled, CollectParallel: fc.CollectParallel,
		DeviceTimeout: fc.DeviceTimeout, MaxChangeTargets: fc.MaxChangeTargets,
	})
	n.fabric = fabric.NewRunner(fabrics, n.leases, fabric.ConnectorDialer(), a.log)
	n.fabricHandler = fabric.NewHandler(fabrics)

	fw := a.cfg.Firewall
	firewalls := firewall.NewService(a.db, a.tasks, asynq.NewInspectorFromRedisClient(a.rdb), n.devices, firewall.Config{
		SnapshotDir: fw.SnapshotDir, MaxConfigBytes: fw.MaxConfigBytes, MaxRequestRows: fw.MaxRequestRows,
		MaxCollectionTargets: fw.MaxCollectionTargets, CollectTimeout: fw.CollectTimeout, AnalysisTimeout: fw.AnalysisTimeout,
	})
	if n.firewall, err = firewall.NewRunner(firewalls, n.connections, n.leases, firewall.ConnectorDialer(), a.log); err != nil {
		return fmt.Errorf("app: %w", err)
	}
	n.firewallHandler = firewall.NewHandler(firewalls)

	n.deviceHandler = device.NewHandler(n.devices, device.NewGroups(a.db), n.syncer)
	n.diagnosticHandler = diagnostic.NewHandler(n.diagnostics)
	n.deployHandler = deploy.NewHandler(deployments)
	n.circuitHandler = circuit.NewHandler(circuit.NewService(a.db, metrics))
	n.accessHandler = access.NewHandler(n.connections, n.leases)
	return nil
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
		HostKeyPolicy:  connector.HostKeyPolicy(c.HostKeyPolicy),
		KnownHosts:     c.KnownHosts,
		LoginTimeout:   c.LoginTimeout,
		CommandTimeout: c.CommandTimeout,
	}
}
