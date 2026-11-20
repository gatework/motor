// Package firewall parses firewall configurations, answers whether access
// requests are permitted and designs policy changes, using
// github.com/gatework/firemon.
//
// An Instance is one policy context (device, VDOM or virtual system) of an
// inventory firewall, grouped into network Domains. Its configuration
// arrives by offline import (task firewall:import) or by a read-only
// capture over SSH under a device lease (task firewall:collect). Either is
// parsed into an immutable firemon graph, archived by revision in the
// snapshot directory, and projected into PostgreSQL (firewall_snapshots,
// firewall_objects, firewall_object_refs), which is what the API browses
// and what decides each instance's current snapshot.
//
// A saved Request is analysed (task firewall:analyze on queue analysis)
// against the current snapshots of its domain; a Draft designs proven rule
// changes for the gaps an analysis found (task firewall:design). Drafts
// are review artifacts: nothing is pushed to devices.
package firewall
