package device_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

func TestNetdiscoObservationTime(t *testing.T) {
	t.Parallel()
	cfg := device.NetdiscoConfig{URL: "https://example.invalid", APIKey: "test"}
	n, err := device.NewNetdisco(cfg)
	if err != nil || n.ParseTime(new("2026-01-01 00:00:00")) != nil {
		t.Fatalf("missing zone: %v", err)
	}
	cfg.TimeZone = "unknown/invalid"
	if _, err = device.NewNetdisco(cfg); err == nil {
		t.Fatal("accepted invalid time zone")
	}
	cfg.TimeZone = "America/Los_Angeles"
	n, err = device.NewNetdisco(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for input, want := range map[string]string{
		"2026-01-01 00:00:00.123":   "2026-01-01T08:00:00.123Z",
		"2026-07-01 00:00:00":       "2026-07-01T07:00:00Z",
		"2026-01-01 00:00:00+08":    "2025-12-31T16:00:00Z",
		"2026-11-01T01:30:00-08:00": "2026-11-01T09:30:00Z",
		"2026-11-01 01:30:00":       "", "2026-03-08 02:30:00": "", "unknown": "",
	} {
		got := n.ParseTime(&input)
		if want == "" && got != nil || want != "" && (got == nil || got.UTC().Format(time.RFC3339Nano) != want) {
			t.Errorf("%s = %v, want %s", input, got, want)
		}
	}
}

func TestNetdiscoSyncAtomicPages(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := dbtest.New(t)
	baseline := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, mode := range []string{"duplicate", "missing", "failed", "complete"} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			if r.URL.Path != "/t/lab/api/v1/search/device" || q.Has("q") || q.Get("limit") != "100" || q.Get("fields") != "ip,name,dns,serial,vendor,model,os,os_ver,location,contact,description,mac,tags,creation,last_discover" {
				t.Errorf("inventory request = %s", r.URL)
			}
			switch q.Get("offset") {
			case "0":
				rows := make([]map[string]string, 100)
				for i := range rows {
					rows[i] = map[string]string{"ip": fmt.Sprintf("192.0.2.%d", i+1), "serial": fmt.Sprintf("serial-%d", i)}
				}
				if err := json.NewEncoder(w).Encode(rows); err != nil {
					t.Error(err)
				}
			case "100":
				switch mode {
				case "duplicate":
					_, _ = fmt.Fprint(w, `[{"ip":"::ffff:192.0.2.1","serial":"different"}]`)
				case "missing":
					_, _ = fmt.Fprint(w, `[{"name":"bad"}]`)
				case "failed":
					w.WriteHeader(http.StatusBadGateway)
				case "complete":
					_, _ = fmt.Fprint(w, `[{"ip":"::ffff:192.0.2.101","serial":"final","last_discover":"2026-02-02 09:00:00"}]`)
				}
			default:
				t.Errorf("unexpected offset %q", q.Get("offset"))
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		src, err := device.NewNetdisco(device.NetdiscoConfig{URL: server.URL, Tenant: "lab", APIKey: "fixture", TimeZone: "Asia/Shanghai"})
		if err != nil {
			t.Fatal(err)
		}
		s := device.NewSyncer(db, nil, src, nil)
		if err = db.WithContext(ctx).Model(&device.SyncState{}).Where("id = 1").Updates(map[string]any{"run_id": 1, "status": device.SyncQueued, "last_success_at": baseline}).Error; err != nil {
			t.Fatal(err)
		}
		runErr := s.RunSync(ctx)
		server.Close()
		status, err := s.Status(ctx)
		if err != nil || status.LastSuccessAt == nil {
			t.Fatalf("status = %+v %v", status, err)
		}
		rows, err := device.NewService(db).All(ctx, device.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		if mode != "complete" {
			if !errors.Is(runErr, device.ErrNetdiscoUnavailable) || status.Status != device.SyncFailed || !status.LastSuccessAt.Equal(baseline) || len(rows) != 0 {
				t.Fatalf("%s: state %+v, count %d, err %v", mode, status, len(rows), runErr)
			}
			continue
		}
		if runErr != nil || len(rows) != 101 || status.Status != device.SyncSucceeded || !status.LastSuccessAt.After(baseline) || rows[100].IP != "192.0.2.101" || rows[100].LastDiscoveredAt == nil || rows[100].LastDiscoveredAt.UTC().Hour() != 1 {
			t.Fatalf("complete: state %+v, count %d, err %v", status, len(rows), runErr)
		}
	}
}
