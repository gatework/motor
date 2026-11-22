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
// Changes: an operator picks a standard leaf, a Fabric increment kind
// (svi_gateway_add, vlan_vni_add, svi_acl) and a VNI; the service derives
// the exact change for each target leaf from collected evidence and binds
// it into an immutable NetOps change envelope. Executing (only when
// Config.ChangesEnabled) runs one fabric:change task: fabric lock, then per
// target in order a device lease, a live configuration read checked against
// the plan, the durable write intent, the write, receipts and a readback
// that must prove the change and nothing else. Any failure after the write
// intent is uncertain and quarantines the device; the first target that
// does not succeed stops the rest. Nothing is replayed.
package fabric
