package database

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/gorm/logger"
)

// quietConstraints drops integrity-constraint violations from the SQL log.
// Stores translate them into domain errors (a taken username, a missing
// parent), so logging them as database errors would only add noise.
type quietConstraints struct {
	logger.Interface
}

// LogMode implements logger.Interface.
func (q quietConstraints) LogMode(level logger.LogLevel) logger.Interface {
	return quietConstraints{Interface: q.Interface.LogMode(level)}
}

// Trace implements logger.Interface.
func (q quietConstraints) Trace(ctx context.Context, begin time.Time, fc func() (string, int64), err error) {
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && len(pgErr.Code) == 5 && pgErr.Code[:2] == "23" {
		err = nil
	}
	q.Interface.Trace(ctx, begin, fc, err)
}
