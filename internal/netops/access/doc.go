// Package access is how every network domain reaches a device: the
// credentials and connection profile to use, whether the device is ready
// for a read or a write, and the device lease that gives one piece of work
// exclusive use of it. See GLOSSARY.md for lease, quarantine, fabric lock
// and lease sweep.
package access
