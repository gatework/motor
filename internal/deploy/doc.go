// Package deploy pushes operator-approved configuration to devices.
//
// A Deployment has one Target per device. Each target runs as its own
// asynq task (deploy:target) on the critical queue, never retried. The task
// claims the target, takes the device lease, records the write intent
// (attempted) and only then sends the script. If anything fails after the
// write intent the target is uncertain and the device is quarantined: a
// change may or may not be on the device, and an operator must check before
// it takes new work. Only targets that failed before anything was written
// can be retried, as a new linked deployment.
package deploy
