// Package device owns the network inventory: devices discovered by
// Netdisco, the operator-owned fields layered on top of them, and device
// groups. Synchronisation runs as the asynq task device:sync and records
// its progress in the single device_sync row.
package device
