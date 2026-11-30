package deploy

import (
	"context"
	"encoding/json"

	"github.com/hibiken/asynq"
)

// RunTarget runs one target task without asynq.
func (r *Runner) RunTarget(ctx context.Context, targetID int64) error {
	b, _ := json.Marshal(targetPayload{TargetID: targetID})
	return r.target(ctx, asynq.NewTask(TypeTarget, b))
}
