// Package wireless manages wireless controllers and what they report:
// access points, radios, BSSes and clients.
//
// A controller is an inventory device of type wireless_controller. Its
// evidence is read by a Collection, which runs as the asynq task
// wireless:collect on the default queue under a read device lease, using
// go-wireless to send read-only commands and parse their output. Nothing is
// ever written to a device.
//
// A dimension (access_points, radios, bsses, clients, lldp) replaces the
// stored facts only when its observation is complete; partial or failed
// evidence is recorded in the collection's results and in Coverage but never
// overwrites the last complete facts. Access points persist across
// collections so operator metadata (alias, location, owner, notes and the
// uplink switch port) survives; radios, BSSes and clients are replaced as a
// whole. Analysis treats incomplete or stale coverage as unknown rather than
// healthy.
package wireless
