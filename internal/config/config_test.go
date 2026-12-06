package config_test

import (
	"strings"
	"testing"

	"github.com/gatework/motor/internal/config"
)

func TestLoad_FromEnvironment(t *testing.T) {
	t.Setenv("MOTOR_DATABASE_URL", "postgres://u:p@db/motor")
	t.Setenv("MOTOR_REDIS_ADDR", "redis:6379")
	t.Setenv("MOTOR_AUTH_JWT_SECRET", strings.Repeat("s", 32))
	t.Setenv("MOTOR_HTTP_ADDR", ":9000")
	t.Setenv("MOTOR_FIREMON_SNAPSHOT_DIR", "/snapshots/firemon")

	c, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.HTTP.Addr != ":9000" || c.Database.URL != "postgres://u:p@db/motor" || c.Worker.Queues["critical"] == 0 {
		t.Fatalf("Load() = %+v", c)
	}
	if c.Firemon.SnapshotDir != "/snapshots/firemon" {
		t.Fatalf("Firemon snapshot directory = %q", c.Firemon.SnapshotDir)
	}
}

func TestLoad_ReportsEveryMissingSecret(t *testing.T) {
	t.Setenv("MOTOR_DATABASE_URL", "")
	t.Setenv("MOTOR_REDIS_ADDR", "")
	t.Setenv("MOTOR_AUTH_JWT_SECRET", "")
	_, err := config.Load("")
	if err == nil {
		t.Fatal("Load() accepted an empty configuration")
	}
	for _, want := range []string{"database.url", "redis.addr", "auth.jwt_secret"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %s", err, want)
		}
	}
}

func TestLoad_ExampleFile(t *testing.T) {
	t.Setenv("MOTOR_DATABASE_URL", "postgres://u:p@db/motor")
	t.Setenv("MOTOR_REDIS_ADDR", "redis:6379")
	t.Setenv("MOTOR_AUTH_JWT_SECRET", strings.Repeat("s", 32))
	c, err := config.Load("../../config.example.yml")
	if err != nil {
		t.Fatal(err)
	}
	if c.Deploy.Enabled || c.Diagnostic.ServerPorts[0] != 5201 || c.Device.HostKeyPolicy != "strict" {
		t.Fatalf("Load(example) = %+v", c)
	}
}
