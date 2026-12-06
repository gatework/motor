// Package firemon parses firewall configurations, answers whether access
// requests are permitted and designs policy changes, using
// github.com/gatework/firemon.
//
// An Instance is one policy context (device, VDOM or virtual system) of an
// inventory firewall, grouped into network Domains. Its configuration
// arrives by offline import (task firemon:import) or by a read-only
// capture over SSH under a device lease (task firemon:collect). Either is
// parsed into an immutable firemon graph, archived by revision in the
// snapshot directory, and projected into PostgreSQL (firemon_snapshots,
// firemon_objects, firemon_object_refs), which is what the API browses
// and what decides each instance's current snapshot.
//
// A saved Request is analysed (task firemon:analyze on queue analysis)
// against the current snapshots of its domain; a Draft designs proven rule
// changes for the gaps an analysis found (task firemon:design). Drafts
// are review artifacts: nothing is pushed to devices.
package firemon
