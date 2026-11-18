// Package config loads and validates the motor configuration.
//
// Settings come from an optional YAML file and are overridden by MOTOR_*
// environment variables: the key http.addr is read from MOTOR_HTTP_ADDR.
// Secrets are expected from the environment only.
package config

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// Config is the complete process configuration.
type Config struct {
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
	URL      string `mapstructure:"url"`
	Username string `mapstructure:"username"`
	Password string `mapstructure:"password"`
	APIKey   string `mapstructure:"api_key"`
}

// Zabbix locates the monitoring API. An empty URL disables traffic.
type Zabbix struct {
	URL   string `mapstructure:"url"`
	Token string `mapstructure:"token"`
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
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Validate reports every invalid setting at once.
func (c Config) Validate() error {
	var errs []error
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
	v.SetDefault("http.addr", ":8000")
	v.SetDefault("http.read_timeout", 30*time.Second)
	v.SetDefault("http.write_timeout", 60*time.Second)
	v.SetDefault("http.trusted_proxies", []string{})
	v.SetDefault("http.upload_dir", "data/upload")
	v.SetDefault("http.upload_max_bytes", 32<<20)
	v.SetDefault("database.url", "")
	v.SetDefault("database.max_open_conns", 20)
	v.SetDefault("database.max_idle_conns", 5)
	v.SetDefault("database.conn_max_lifetime", time.Hour)
	v.SetDefault("database.slow_threshold", 500*time.Millisecond)
	v.SetDefault("redis.addr", "")
	v.SetDefault("redis.password", "")
	v.SetDefault("redis.db", 0)
	v.SetDefault("auth.jwt_secret", "")
	v.SetDefault("auth.token_ttl", 8*time.Hour)
	v.SetDefault("auth.captcha_enabled", true)
	v.SetDefault("auth.login_attempts", 20)
	v.SetDefault("auth.login_window", 5*time.Minute)
	v.SetDefault("auth.mfa_key", "")
	v.SetDefault("log.level", "info")
	v.SetDefault("log.format", "json")
	v.SetDefault("worker.concurrency", 20)
	v.SetDefault("worker.queues", map[string]int{"critical": 6, "default": 3, "analysis": 2, "low": 1})
	v.SetDefault("metrics.token", "")
	v.SetDefault("shutdown.timeout", 25*time.Second)
	for _, k := range []string{"netdisco.url", "netdisco.username", "netdisco.password", "netdisco.api_key",
		"zabbix.url", "zabbix.token", "device.username", "device.password", "device.enable_password",
		"device.known_hosts"} {
		v.SetDefault(k, "")
	}
	v.SetDefault("device.profiles", map[string]any{})
	v.SetDefault("deploy.enabled", false)
	v.SetDefault("deploy.target_timeout", 10*time.Minute)
	v.SetDefault("deploy.max_targets", 100)
	v.SetDefault("deploy.max_script_bytes", 64<<10)
	v.SetDefault("wireless.collect_timeout", 15*time.Minute)
	v.SetDefault("wireless.command_timeout", 3*time.Minute)
	v.SetDefault("wireless.max_output_bytes", 16<<20)
	v.SetDefault("wireless.interval", time.Duration(0))
	v.SetDefault("wireless.stale_after", 36*time.Hour)
	v.SetDefault("wireless.ap_username", "")
	v.SetDefault("wireless.ap_password", "")
	v.SetDefault("diagnostic.name", "motor")
	v.SetDefault("diagnostic.public_host", "")
	v.SetDefault("diagnostic.server_ports", []int{5201, 5202, 5203, 5204})
	v.SetDefault("diagnostic.max_concurrent", 4)
	v.SetDefault("diagnostic.rate_limit", 30)
	v.SetDefault("diagnostic.rate_window", 10*time.Minute)
	v.SetDefault("device.host_key_policy", "strict")
	v.SetDefault("device.login_timeout", 30*time.Second)
	v.SetDefault("device.command_timeout", 60*time.Second)
}
