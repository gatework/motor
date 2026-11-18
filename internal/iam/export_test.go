package iam

import "time"

// SetClock replaces the MFA clock in tests.
func (s *MFA) SetClock(now func() time.Time) { s.now = now }
