package fabric

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/hibiken/asynq"
)

// RunCollection runs one collection task without asynq.
func (r *Runner) RunCollection(ctx context.Context, id int64) error {
	b, _ := json.Marshal(idPayload{ID: id})
	return r.collect(ctx, asynq.NewTask(TypeCollect, b))
}

// RunChange runs one change task without asynq.
func (r *Runner) RunChange(ctx context.Context, id int64) error {
	b, _ := json.Marshal(idPayload{ID: id})
	return r.change(ctx, asynq.NewTask(TypeChange, b))
}

// RunSchedule runs the periodic schedule once.
func (r *Runner) RunSchedule(ctx context.Context) error { return r.schedule(ctx, nil) }

// RunRecover runs recovery once.
func (r *Runner) RunRecover(ctx context.Context) error { return r.recover(ctx, nil) }

// LeafConfig is an NX-OS leaf running configuration carrying VNI 10010 on
// VLAN 10 in VRF tenant. address, when set, is the SVI's gateway; mapped
// says whether VLAN 10 is mapped to the VNI.
func LeafConfig(hostname, address string, mapped bool) string {
	var b strings.Builder
	b.WriteString("hostname " + hostname + "\nfeature nv overlay\nnv overlay evpn\nvlan 10\n  name SVC10\n")
	if mapped {
		b.WriteString("  vn-segment 10010\n")
	}
	b.WriteString("interface Vlan10\n  no shutdown\n  vrf member tenant\n")
	if address != "" {
		b.WriteString("  ip address " + address + "\n")
	}
	b.WriteString("  fabric forwarding mode anycast-gateway\n" +
		"interface nve1\n  no shutdown\n  host-reachability protocol bgp\n  source-interface loopback1\n" +
		"  member vni 10010\n    ingress-replication protocol bgp\n" +
		"evpn\n  vni 10010 l2\n    rd auto\n    route-target import auto\n    route-target export auto\n")
	return b.String()
}
