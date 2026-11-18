// Package app is the composition root. It constructs every dependency from
// the configuration, mounts the HTTP routes and registers task handlers.
// Nothing else in motor builds long-lived dependencies.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/hibiken/asynq"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/config"
	"github.com/gatework/motor/internal/iam"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/migrations"
)

// App holds the process-wide dependencies.
type App struct {
	cfg      config.Config
	log      *slog.Logger
	db       *gorm.DB
	rdb      *redis.Client
	tasks    *asynq.Client
	migrator *database.Migrator
	guard    *authz.Guard
	issuer   *auth.Issuer

	sessions *iam.Sessions
	captchas *iam.Captchas
}

// New opens the database and Redis and builds every service. The caller
// must call Close.
func New(ctx context.Context, cfg config.Config, log *slog.Logger) (_ *App, err error) {
	a := &App{cfg: cfg, log: log}
	defer func() {
		if err != nil {
			err = errors.Join(err, a.Close())
		}
	}()

	if a.db, err = database.Open(ctx, cfg.Database, log); err != nil {
		return nil, err
	}
	a.rdb = redis.NewClient(&redis.Options{Addr: cfg.Redis.Addr, Password: cfg.Redis.Password, DB: cfg.Redis.DB})
	if err = a.rdb.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("app: redis ping: %w", err)
	}
	a.tasks = asynq.NewClientFromRedisClient(a.rdb)
	if a.migrator, err = database.NewMigrator(a.db, migrations.FS); err != nil {
		return nil, err
	}
	if a.issuer, err = auth.NewIssuer([]byte(cfg.Auth.JWTSecret), cfg.Auth.TokenTTL, nil); err != nil {
		return nil, fmt.Errorf("app: %w", err)
	}

	iamStore := iam.NewStore(a.db)
	if a.guard, err = authz.NewGuard(ctx, iamStore, a.rdb, Catalog()); err != nil {
		return nil, err
	}
	a.captchas = iam.NewCaptchas(a.rdb, cfg.Auth.CaptchaEnabled)
	a.sessions = iam.NewSessions(iamStore, a.issuer, a.captchas, a.guard, a.rdb, iam.LoginLimit{
		Attempts: cfg.Auth.LoginAttempts,
		Window:   cfg.Auth.LoginWindow,
	})
	return a, nil
}

// Close releases every resource New opened, in reverse order.
func (a *App) Close() error {
	var errs []error
	// a.tasks shares a.rdb; asynq refuses to close a shared connection, so
	// closing a.rdb releases both.
	if a.rdb != nil {
		errs = append(errs, a.rdb.Close())
	}
	if a.db != nil {
		errs = append(errs, database.Close(a.db))
	}
	return errors.Join(errs...)
}

// Catalog returns every permission key a route may require.
func Catalog() []authz.Permission {
	catalog := []authz.Permission{iam.RootPermission()}
	catalog = append(catalog, iam.Permissions()...)
	return catalog
}
