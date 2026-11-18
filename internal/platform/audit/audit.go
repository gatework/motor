// Package audit defines the audit events that domains emit. The system
// package stores them; domains depend only on these types and the
// Recorder interface they declare.
package audit

import "time"

// Login is one sign-in attempt.
type Login struct {
	Username  string
	UserID    *int64
	Success   bool
	Reason    string
	ClientIP  string
	UserAgent string
	At        time.Time
}

// Operation is one state-changing API call.
type Operation struct {
	UserID    *int64
	Method    string
	Route     string
	Path      string
	Status    int
	Duration  time.Duration
	ClientIP  string
	RequestID string
	At        time.Time
}
