package wireless

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/net-connector/terminal"
	"github.com/gatework/wireless/action"
)

type actionConnection struct{ access.Connection }

func (c actionConnection) Effective(context.Context, int64) (access.Connection, error) {
	return c.Connection, nil
}

func TestRestoreReviewedClient(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.svc.connections = actionConnection{access.Connection{Profile: "h3c_wireless", Version: 3, WriteReady: true}}
	c := Client{ControllerID: f.wlc.ID, MAC: "02:00:5e:10:00:01", ObservedAt: time.Now(), Details: Details{}}
	if err := f.db.Create(&c).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.PlanAction(t.Context(), c.ID, action.KindUnblock); !errors.Is(err, ErrActionStale) {
		t.Fatalf("no coverage = %v", err)
	}
	cov := Coverage{ControllerSerialDigest: serialDigest(f.wlc.Serial), ControllerID: c.ControllerID, Dimension: DimClients, Status: "complete", ObservedAt: c.ObservedAt, CompleteAt: &c.ObservedAt, Issues: []string{}}
	if err := f.db.Create(&cov).Error; err != nil {
		t.Fatal(err)
	}
	for _, kind := range []action.Kind{action.KindKick, action.KindBlock} {
		review, err := f.svc.PlanAction(t.Context(), c.ID, kind)
		if err != nil || review.Mode != "manualReview" || len(review.Commands) != 0 {
			t.Fatalf("review(%s) = %+v, %v", kind, review, err)
		}
	}
	p, err := f.svc.PlanAction(t.Context(), c.ID, action.KindUnblock)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Commands) == 0 || p.Readback == "" || !p.Matches(p.ActionSubject) {
		t.Fatalf("restoration plan = %+v", p)
	}
	const header = "MAC address      Duration\n"
	const prompt = "<AC>"
	body := header + "0200-5e10-0001  permanent\n" + prompt
	read := func(_ context.Context, cmd string) (terminal.Response, error) {
		if cmd == "display version" || cmd == "display device manuinfo" {
			return terminal.Response{Body: []string{f.outputs[cmd]}, Prompt: prompt, Verdict: terminal.Accepted}, nil
		}
		if cmd != p.Readback {
			t.Fatalf("read %q", cmd)
		}
		return terminal.Response{Raw: body, Prompt: prompt, Verdict: terminal.Accepted}, nil
	}
	done, verify, err := p.CheckBefore(t.Context(), read)
	if err != nil || done || verify == nil {
		t.Fatalf("check = %v, %v", done, err)
	}
	if err := verify(t.Context()); err == nil {
		t.Fatal("still-listed station verified")
	}
	body = "unexpected reply\n" + prompt
	if err := verify(t.Context()); err == nil {
		t.Fatal("unrecognized reply verified")
	}
	body = header
	if err := verify(t.Context()); err == nil {
		t.Fatal("table without closing prompt verified")
	}
	body += prompt
	if err := verify(t.Context()); err != nil {
		t.Fatal(err)
	}
	if done, _, err := p.CheckBefore(t.Context(), read); !done || err != nil {
		t.Fatalf("already restored = %v, %v", done, err)
	}
	f.outputs["display device manuinfo"] = "DEVICE_SERIAL_NUMBER : replacement"
	if _, _, err := p.CheckBefore(t.Context(), read); !errors.Is(err, ErrActionStale) {
		t.Fatalf("different chassis = %v", err)
	}
	if err := verify(t.Context()); !errors.Is(err, ErrActionStale) {
		t.Fatalf("readback on different chassis = %v", err)
	}
	original := p.ActionSubject
	original.MAC = "02:00:5e:10:00:02"
	if p.Matches(original) {
		t.Fatal("different client matched")
	}
	if err := f.db.Model(&cov).Update("status", "partial").Error; err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.PlanAction(t.Context(), c.ID, action.KindUnblock); !errors.Is(err, ErrActionStale) {
		t.Fatalf("partial coverage = %v", err)
	}
	if err := f.db.Model(&cov).Update("status", "complete").Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&c).Update("observed_at", c.ObservedAt.Add(-48*time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.PlanAction(t.Context(), c.ID, action.KindUnblock); !errors.Is(err, ErrActionStale) {
		t.Fatalf("stale evidence = %v", err)
	}
}
