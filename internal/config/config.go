// Package config loads and validates the motor configuration.
//
// Settings come from an optional YAML file and are overridden by MOTOR_*
// environment variables: the key http.addr is read from MOTOR_HTTP_ADDR.
// Secrets are expected from the environment only.
package config

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// Config is the complete process configuration.
type Config struct {
	Recovery   Recovery   `mapstructure:"recovery"`
	HTTP       HTTP       `mapstructure:"http"`
	Database   Database   `mapstructure:"database"`
	Redis      Redis      `mapstructure:"redis"`
	Auth       Auth       `mapstructure:"auth"`
	Log        Log        `mapstructure:"log"`
	Worker     Worker     `mapstructure:"worker"`
	Metrics    Metrics    `mapstructure:"metrics"`
	Shutdown   Shutdown   `mapstructure:"shutdown"`
	Netdisco   Netdisco   `mapstructure:"netdisco"`
	Zabbix     Zabbix     `mapstructure:"zabbix"`
	Device     Device     `mapstructure:"device"`
	Deploy     Deploy     `mapstructure:"deploy"`
	Diagnostic Diagnostic `mapstructure:"diagnostic"`
	Wireless   Wireless   `mapstructure:"wireless"`
	Fabric     Fabric     `mapstructure:"fabric"`
	Firemon    Firemon    `mapstructure:"firemon"`
}

// Firemon configures firewall configuration analysis. SnapshotDir holds
// the parsed configuration snapshots; mount it persistently.
type Firemon struct {
	SnapshotDir          string        `mapstructure:"snapshot_dir"`
	MaxConfigBytes       int           `mapstructure:"max_config_bytes"`
	MaxRequestRows       int           `mapstructure:"max_request_rows"`
	MaxCollectionTargets int           `mapstructure:"max_collection_targets"`
	CollectTimeout       time.Duration `mapstructure:"collect_timeout"`
	AnalysisTimeout      time.Duration `mapstructure:"analysis_timeout"`
}

// Fabric configures VXLAN/EVPN fabrics. Executing changes is off unless
// enabled; previews always work.
type Fabric struct {
	MaxEvidenceAge   time.Duration `mapstructure:"max_evidence_age"`
	ReviewInterval   time.Duration `mapstructure:"review_interval"`
	ReviewTimeout    time.Duration `mapstructure:"review_timeout"`
	ChangesEnabled   bool          `mapstructure:"changes_enabled"`
	CollectParallel  int           `mapstructure:"collect_parallel"`
	DeviceTimeout    time.Duration `mapstructure:"device_timeout"`
	MaxChangeTargets int           `mapstructure:"max_change_targets"`
}

// Wireless configures read-only wireless controller collection. Zero
// durations take the package defaults; Interval 0 disables periodic
// collection. AP credentials are secrets: environment only.
type Wireless struct {
	CollectTimeout time.Duration `mapstructure:"collect_timeout"`
	CommandTimeout time.Duration `mapstructure:"command_timeout"`
	MaxOutputBytes int64         `mapstructure:"max_output_bytes"`
	Interval       time.Duration `mapstructure:"interval"`
	StaleAfter     time.Duration `mapstructure:"stale_after"`
	APUsername     string        `mapstructure:"ap_username"`
	APPassword     string        `mapstructure:"ap_password"`
}

// Deploy configures configuration deployment. It is off unless enabled.
type Deploy struct {
	Enabled        bool          `mapstructure:"enabled"`
	TargetTimeout  time.Duration `mapstructure:"target_timeout"`
	MaxTargets     int           `mapstructure:"max_targets"`
	MaxScriptBytes int           `mapstructure:"max_script_bytes"`
}

// Diagnostic configures probes run from the API host.
type Diagnostic struct {
	Name          string        `mapstructure:"name"`
	PublicHost    string        `mapstructure:"public_host"`
	ServerPorts   []int         `mapstructure:"server_ports"`
	MaxConcurrent int           `mapstructure:"max_concurrent"`
	RateLimit     int           `mapstructure:"rate_limit"`
	RateWindow    time.Duration `mapstructure:"rate_window"`
}

// Netdisco locates the inventory source. An empty URL disables sync.
type Netdisco struct {
	Tenant   string `mapstructure:"tenant"`
	TimeZone string `mapstructure:"time_zone"`
	URL      string `mapstructure:"url"`
	Username string `mapstructure:"username"`
	Password string `mapstructure:"password"`
	APIKey   string `mapstructure:"api_key"`
}

// Zabbix locates the monitoring API. An empty URL disables traffic.
type Zabbix struct {
	Version string   `mapstructure:"version"`
	Rules   []string `mapstructure:"rules"`
	URL     string   `mapstructure:"url"`
	Token   string   `mapstructure:"token"`
}

// DeviceCredentials sign in to devices.
type DeviceCredentials struct {
	Username       string `mapstructure:"username"`
	Password       string `mapstructure:"password"`
	EnablePassword string `mapstructure:"enable_password"`
}

// Device configures how motor reaches network devices. Profiles overrides
// credentials per connector profile (for example "huawei"), field by field.
type Device struct {
	DeviceCredentials `mapstructure:",squash"`

	Profiles       map[string]DeviceCredentials `mapstructure:"profiles"`
	HostKeyPolicy  string                       `mapstructure:"host_key_policy"`
	KnownHosts     string                       `mapstructure:"known_hosts"`
	LoginTimeout   time.Duration                `mapstructure:"login_timeout"`
	CommandTimeout time.Duration                `mapstructure:"command_timeout"`
}

// HTTP configures the API server.
type HTTP struct {
	Addr           string        `mapstructure:"addr"`
	ReadTimeout    time.Duration `mapstructure:"read_timeout"`
	WriteTimeout   time.Duration `mapstructure:"write_timeout"`
	TrustedProxies []string      `mapstructure:"trusted_proxies"`
	UploadDir      string        `mapstructure:"upload_dir"`
	UploadMaxBytes int64         `mapstructure:"upload_max_bytes"`
}

// Database configures the PostgreSQL connection pool.
type Database struct {
	URL             string        `mapstructure:"url"`
	MaxOpenConns    int           `mapstructure:"max_open_conns"`
	MaxIdleConns    int           `mapstructure:"max_idle_conns"`
	ConnMaxLifetime time.Duration `mapstructure:"conn_max_lifetime"`
	SlowThreshold   time.Duration `mapstructure:"slow_threshold"`
}

// Redis configures the Redis connection shared by cache and asynq.
type Redis struct {
	Addr     string `mapstructure:"addr"`
	Password string `mapstructure:"password"`
	DB       int    `mapstructure:"db"`
}

// Auth configures sessions and login protection.
type Auth struct {
	JWTSecret      string        `mapstructure:"jwt_secret"`
	TokenTTL       time.Duration `mapstructure:"token_ttl"`
	CaptchaEnabled bool          `mapstructure:"captcha_enabled"`
	LoginAttempts  int           `mapstructure:"login_attempts"`
	LoginWindow    time.Duration `mapstructure:"login_window"`
	// MFAKey is the base64 32-byte key that seals TOTP secrets. Without it,
	// users cannot enrol in multi-factor authentication.
	MFAKey string `mapstructure:"mfa_key"`
}

// Log configures the process logger.
type Log struct {
	Level  string `mapstructure:"level"`
	Format string `mapstructure:"format"`
}

// Worker configures the asynq task server.
type Worker struct {
	Concurrency int            `mapstructure:"concurrency"`
	Queues      map[string]int `mapstructure:"queues"`
}

// Metrics configures the Prometheus endpoint. An empty token disables it.
type Metrics struct {
	Token string `mapstructure:"token"`
}

// Shutdown bounds how long the process waits for in-flight work.
type Shutdown struct {
	Timeout time.Duration `mapstructure:"timeout"`
}

// Load reads the file at path, when path is not empty, applies environment
// overrides and validates the result.
func Load(path string) (Config, error) {
	v := viper.New()
	setDefaults(v)
	v.SetEnvPrefix("MOTOR")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()
	if path != "" {
		v.SetConfigFile(path)
		if err := v.ReadInConfig(); err != nil {
			return Config{}, fmt.Errorf("config: read %s: %w", path, err)
		}
	}
	var c Config
	if err := v.Unmarshal(&c); err != nil {
		return Config{}, fmt.Errorf("config: decode: %w", err)
	}
	c.Recovery.SMTPPassword = os.Getenv("MOTOR_RECOVERY_SMTP_PASSWORD")
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Validate reports every invalid setting at once.
func (c Config) Validate() error {
	var errs []error
	if err := c.Recovery.validate(); err != nil {
		errs = append(errs, err)
	}
	if f := c.Fabric; f.MaxEvidenceAge < 0 || f.ReviewInterval < 0 || f.ReviewTimeout < 0 || f.ReviewTimeout > 24*time.Hour || f.ReviewTimeout > 0 && f.ReviewInterval > f.ReviewTimeout {
		errs = append(errs, errors.New("config: fabric evidence age, interval or review timeout invalid"))
	}
	if c.Database.URL == "" {
		errs = append(errs, errors.New("config: database.url is required (MOTOR_DATABASE_URL)"))
	}
	if c.Redis.Addr == "" {
		errs = append(errs, errors.New("config: redis.addr is required (MOTOR_REDIS_ADDR)"))
	}
	if len(c.Auth.JWTSecret) < 32 {
		errs = append(errs, errors.New("config: auth.jwt_secret must be at least 32 bytes (MOTOR_AUTH_JWT_SECRET)"))
	}
	if c.Auth.TokenTTL <= 0 {
		errs = append(errs, errors.New("config: auth.token_ttl must be positive"))
	}
	if c.Worker.Concurrency <= 0 {
		errs = append(errs, errors.New("config: worker.concurrency must be positive"))
	}
	if p := c.Device.HostKeyPolicy; p != "strict" && p != "accept_new" {
		errs = append(errs, errors.New("config: device.host_key_policy must be strict or accept_new"))
	}
	if c.Shutdown.Timeout <= 0 {
		errs = append(errs, errors.New("config: shutdown.timeout must be positive"))
	}
	return errors.Join(errs...)
}

// setDefaults declares every key, which also lets AutomaticEnv override
// keys that the file does not mention.
func setDefaults(v *viper.Viper) {
	for key, value := range defaults() {
		v.SetDefault(key, value)
	}
}

// defaults declares every key with its default value.
func defaults() map[string]any {
	out := map[string]any{
		"http.addr":                      ":8000",
		"http.read_timeout":              30 * time.Second,
		"http.write_timeout":             60 * time.Second,
		"http.trusted_proxies":           []string{},
		"http.upload_dir":                "data/upload",
		"http.upload_max_bytes":          32 << 20,
		"database.url":                   "",
		"database.max_open_conns":        20,
		"database.max_idle_conns":        5,
		"database.conn_max_lifetime":     time.Hour,
		"database.slow_threshold":        500 * time.Millisecond,
		"redis.addr":                     "",
		"redis.password":                 "",
		"redis.db":                       0,
		"recovery.public_origin":         "",
		"recovery.smtp_address":          "",
		"recovery.smtp_from":             "",
		"recovery.smtp_username":         "",
		"recovery.smtp_mode":             "starttls",
		"auth.jwt_secret":                "",
		"auth.token_ttl":                 8 * time.Hour,
		"auth.captcha_enabled":           true,
		"auth.login_attempts":            20,
		"auth.login_window":              5 * time.Minute,
		"auth.mfa_key":                   "",
		"log.level":                      "info",
		"log.format":                     "json",
		"worker.concurrency":             20,
		"worker.queues":                  map[string]int{"critical": 6, "default": 3, "analysis": 2, "low": 1},
		"metrics.token":                  "",
		"shutdown.timeout":               25 * time.Second,
		"device.profiles":                map[string]any{},
		"deploy.enabled":                 false,
		"deploy.target_timeout":          10 * time.Minute,
		"deploy.max_targets":             100,
		"deploy.max_script_bytes":        64 << 10,
		"firemon.snapshot_dir":           "data/firemon",
		"firemon.max_config_bytes":       16 << 20,
		"firemon.max_request_rows":       1000,
		"firemon.max_collection_targets": 100,
		"firemon.collect_timeout":        5 * time.Minute,
		"firemon.analysis_timeout":       5 * time.Minute,
		"fabric.changes_enabled":         false,
		"fabric.collect_parallel":        4,
		"fabric.device_timeout":          5 * time.Minute,
		"fabric.max_change_targets":      50,
		"wireless.collect_timeout":       15 * time.Minute,
		"wireless.command_timeout":       3 * time.Minute,
		"wireless.max_output_bytes":      16 << 20,
		"wireless.interval":              time.Duration(0),
		"wireless.stale_after":           36 * time.Hour,
		"wireless.ap_username":           "",
		"wireless.ap_password":           "",
		"diagnostic.name":                "motor",
		"diagnostic.public_host":         "",
		"diagnostic.server_ports":        []int{5201, 5202, 5203, 5204},
		"diagnostic.max_concurrent":      4,
		"diagnostic.rate_limit":          30,
		"diagnostic.rate_window":         10 * time.Minute,
		"device.host_key_policy":         "strict",
		"device.login_timeout":           30 * time.Second,
		"device.command_timeout":         60 * time.Second,
		"device.username":                "",
		"device.password":                "",
		"device.enable_password":         "",
		"device.known_hosts":             "",
	}

	maps.Copy(out, assuranceDefaults())
	return out
}

func assuranceDefaults() map[string]any {
	return map[string]any{
		"netdisco.tenant":         "",
		"netdisco.time_zone":      "",
		"zabbix.version":          "7.4",
		"zabbix.rules":            []string{},
		"fabric.max_evidence_age": 5 * time.Minute,
		"fabric.review_interval":  5 * time.Second,
		"fabric.review_timeout":   2 * time.Minute,
		"netdisco.url":            "",
		"netdisco.username":       "",
		"netdisco.password":       "",
		"netdisco.api_key":        "",
		"zabbix.url":              "",
		"zabbix.token":            "",
	}
}
