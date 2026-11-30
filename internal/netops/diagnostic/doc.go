// Package diagnostic runs bounded network probes (ping, mtr, traceroute,
// nexttrace, iperf3) from the backend host for operators.
//
// Unlike other long work, probes run in the API process rather than as
// asynq tasks: they are interactive, last at most two minutes, and an
// iperf3 server must listen on the host whose ports are published. Their
// state and output live in diagnostic_runs, so any replica can answer a
// poll or a cancellation.
package diagnostic
