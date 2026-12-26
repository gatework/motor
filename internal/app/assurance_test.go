package app_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/gatework/motor/internal/config"
	"github.com/gatework/motor/internal/netops/assurance"
	"github.com/gatework/motor/internal/netops/device"
)

// TestHTTP_AssessmentWorker crosses the real authorization, Redis and
// PostgreSQL boundaries without requiring a live switch or a monitoring service.
func TestHTTP_AssessmentWorker(t *testing.T) {
	a, db := newTestApp(t, func(cfg *config.Config) { cfg.Worker.Queues = map[string]int{"analysis": 1} })
	h, err := a.Handler()
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{IP: "192.0.2.42", Name: "leaf1", Status: device.StatusActive, GroupSource: device.SourceAuto, ClassificationSource: device.SourceAuto, Version: 1}
	if err := db.Create(&d).Error; err != nil {
		t.Fatal(err)
	}
	admin := &client{t: t, h: h}
	admin.login("admin", "123456")
	const endpoint = "/api/v1/netops/assessments"
	query := map[string]any{"requestKey": "ec65cc99-d4b0-458b-a925-71887d4edec7", "deviceId": d.ID, "port": "Eth1/1"}
	queued := responseData[assurance.Assessment](t, expectEndpoint(admin, 200, http.MethodPost, endpoint, query))
	if queued.ID <= 0 || queued.Status != "queued" {
		t.Fatalf("not enqueued: %+v", queued)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	done := make(chan error, 1)
	go func() { done <- a.RunWorker(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("worker: %v", err)
		}
	}()
	path := fmt.Sprintf("%s/%d", endpoint, queued.ID)
	for {
		got := responseData[assurance.Assessment](t, expectEndpoint(admin, 200, http.MethodGet, path, nil))
		if got.Status == "partial" {
			if len(got.Result) != 1 || got.Result[0].Port != "Ethernet1/1" || len(got.Result[0].Evidence) != 2 {
				t.Fatalf("missing evidence: %+v", got)
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("assessment: %+v", got)
		case <-time.After(100 * time.Millisecond):
		}
	}
	query["port"] = "Eth1/2"
	expectEndpoint(admin, 409, http.MethodPost, endpoint, query)
}
