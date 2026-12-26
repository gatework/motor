// Package fabric manages VXLAN/EVPN fabrics of Cisco NX-OS leaves, borders
// and spines on top of the Fabric SDK.
//
// Membership: case-insensitive name rules map inventory devices with a
// fabric role (leaf_switch, border_switch, spine_switch) to fabrics; an
// operator may pin a device manually. Rules are previewed and saved as one
// versioned set, and re-applied by the periodic fabric:schedule task so
// newly synchronised devices join on their own.
//
// Collection: a fabric:collect task takes the fabric lock, then a read
// lease per member, and collects configuration and runtime dimensions with
// the Fabric SDK. Per device and dimension the latest usable observation is kept;
// a failed attempt never erases it but downgrades it, as does evidence
// older than twice its interval. Every collection ends with an assessment
// through Fabric SDK rules, stored as history only when its result changes.
//
// An operator selects a standard leaf, a VNI and a missing gateway or VLAN
// mapping. The SDK's review package builds an immutable repair document for
// each target. Motor checks the whole batch before approval, enqueueing and
// the first device session. ACL repairs remain unavailable.
//
// With changes enabled, the worker holds the fabric lock and leases each
// device in turn. It checks the live configuration, records the write intent,
// executes the reviewed script, records receipts and verifies the readback.
// Any unsuccessful target stops the batch. An uncertain outcome quarantines
// the device. The worker never replays a write.
package fabric
