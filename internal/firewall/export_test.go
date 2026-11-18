package firewall

import (
	"context"
	"encoding/json"

	"github.com/hibiken/asynq"
)

// Process runs one task for row id without asynq.
func (r *Runner) Process(ctx context.Context, typ string, id int64) error {
	b, _ := json.Marshal(taskPayload{ID: id})
	mux := asynq.NewServeMux()
	r.Register(mux)
	return mux.ProcessTask(ctx, asynq.NewTask(typ, b))
}
