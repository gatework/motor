package wireless

import (
	"context"
	"encoding/json"

	"github.com/hibiken/asynq"
)

// RunCollect claims and runs one collection task without asynq.
func (r *Runner) RunCollect(ctx context.Context, collectionID int64) error {
	b, _ := json.Marshal(collectPayload{CollectionID: collectionID})
	return r.collect(ctx, asynq.NewTask(TypeCollect, b))
}

// RunSchedule runs the periodic scheduling task without asynq.
func (r *Runner) RunSchedule(ctx context.Context) error { return r.schedule(ctx, nil) }

// RunRecover runs the recovery task without asynq.
func (r *Runner) RunRecover(ctx context.Context) error { return r.recover(ctx, nil) }

// ParseCSV exposes the import parser.
var ParseCSV = parseCSV
