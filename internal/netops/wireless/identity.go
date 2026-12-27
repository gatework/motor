package wireless

import (
	"context"
	"strings"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/facts"
	"github.com/gatework/wireless/vendors/h3c"
)

// serialDigest binds evidence to a non-placeholder hardware serial without
// exposing the probe output or serial in a managed deployment.
func serialDigest(serial string) string {
	key := strings.ToUpper(strings.TrimSpace(serial))
	switch key {
	case "", "-", "N/A", "NA", "UNKNOWN", "NONE", "UNAVAILABLE", "NOT SPECIFIED":
		return ""
	}
	if strings.Trim(key, "0-:") == "" {
		return ""
	}
	return string(evidence.DigestString(key))
}

func capturedSerial(probe facts.Probe, data capture.Capture) string {
	outputs := make([]string, 0, len(probe.Commands))
	for _, command := range probe.Commands {
		result, ok := data.Output(command)
		if !ok || !result.OK() {
			return ""
		}
		outputs = append(outputs, result.Normalized())
	}
	return parsedSerial(probe, outputs)
}

func parsedSerial(probe facts.Probe, outputs []string) string {
	identity, err := probe.Parse(outputs)
	if err != nil {
		return ""
	}
	return serialDigest(identity.Serial)
}

func (p ActionPlan) verifyController(ctx context.Context, read ReadCommand) error {
	probe, ok := profiles.Facts(h3c.Platform)
	if !ok || p.serialDigest == "" {
		return ErrActionStale
	}
	out := make([]string, 0, len(probe.Commands))
	for _, command := range probe.Commands {
		reply, err := read(ctx, command)
		if err != nil {
			return errUnverified
		}
		out = append(out, reply.Text())
	}
	if parsedSerial(probe, out) != p.serialDigest {
		return ErrActionStale
	}
	return nil
}
