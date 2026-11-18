package device

import "context"

// RunSync claims and runs a queued sync without asynq.
func (s *Syncer) RunSync(ctx context.Context) error { return s.handle(ctx, nil) }
