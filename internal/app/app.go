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

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/circuit"
	"github.com/gatework/motor/internal/config"
	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/netops/diagnostic"
	"github.com/gatework/motor/internal/netops/fabric"
	"github.com/gatework/motor/internal/netops/firewall"
	"github.com/gatework/motor/internal/iam"
	"github.com/gatework/motor/internal/job"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/upload"
	"github.com/gatework/motor/internal/system"
	"github.com/gatework/motor/internal/netops/wireless"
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
	uploads  *upload.Store

	sessions *iam.Sessions
	captchas *iam.Captchas
	iamAdmin *iam.AdminHandler
	iamMe    *iam.MeHandler

	audit     *system.Audit
	settings  *system.Settings
	jobs      *job.Handler
	jobRunner *job.Runner
	builtins  job.Builtins

	net network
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
	a.uploads = upload.New(cfg.HTTP.UploadDir, "/uploads", cfg.HTTP.UploadMaxBytes)

	a.audit = system.NewAudit(a.db, a.log)
	a.settings = system.NewSettings(a.db)
	a.builtins = job.NewBuiltins(auditPruneBuiltin(a.audit, a.settings))
	if err = a.buildIAM(ctx); err != nil {
		return nil, err
	}
	if err = a.buildNetwork(); err != nil {
		return nil, err
	}
	a.jobRunner = job.NewRunner(a.db, a.builtins, a.log)
	a.jobs = job.NewHandler(job.NewService(a.db, a.tasks, a.builtins), a.jobRunner)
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
	catalog = append(catalog, system.Permissions()...)
	catalog = append(catalog, job.Permissions()...)
	catalog = append(catalog, device.Permissions()...)
	catalog = append(catalog, circuit.Permissions()...)
	catalog = append(catalog, access.Permissions()...)
	catalog = append(catalog, diagnostic.Permissions()...)
	catalog = append(catalog, deploy.Permissions()...)
	catalog = append(catalog, wireless.Permissions()...)
	catalog = append(catalog, fabric.Permissions()...)
	catalog = append(catalog, firewall.Permissions()...)
	return catalog
}

// Seed initialises reference data. It is idempotent.
func Seed(ctx context.Context, db *gorm.DB, adminPassword string) (iam.SeedResult, error) {
	res, err := iam.Seed(ctx, db, Catalog(), adminPassword)
	if err != nil {
		return res, err
	}
	if err := system.SeedSettings(ctx, db); err != nil {
		return res, err
	}
	return res, nil
}

func (a *App) buildIAM(ctx context.Context) error {
	box, err := mfaBox(a.cfg.Auth.MFAKey)
	if err != nil {
		return err
	}
	store := iam.NewStore(a.db)
	if a.guard, err = authz.NewGuard(ctx, store, a.rdb, Catalog()); err != nil {
		return err
	}
	cache := iam.NewAuthCache(a.rdb)
	mfa := iam.NewMFA(a.db, box)
	a.captchas = iam.NewCaptchas(a.rdb, a.cfg.Auth.CaptchaEnabled)
	a.sessions = iam.NewSessions(store, mfa, a.issuer, a.captchas, a.guard, a.rdb, a.audit, iam.LoginLimit{
		Attempts: a.cfg.Auth.LoginAttempts,
		Window:   a.cfg.Auth.LoginWindow,
	})
	a.iamAdmin = iam.NewAdminHandler(
		iam.NewUsers(a.db, cache, a.guard),
		iam.NewRoles(a.db, a.guard),
		iam.NewDepartments(a.db),
		iam.NewPosts(a.db),
	)
	a.iamMe = iam.NewMeHandler(iam.NewProfiles(a.db, cache, a.issuer, a.uploads), mfa)
	return nil
}
