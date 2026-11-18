// Package cli implements the motor command line.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime/debug"
	"strings"

	"github.com/redis/go-redis/v9"
	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"

	"github.com/gatework/motor/internal/app"
	"github.com/gatework/motor/internal/config"
	"github.com/gatework/motor/internal/iam"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/migrations"
)

// Run executes the command line and returns the process exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	root := newRoot(stdout, stderr) //nolint:contextcheck // commands receive ctx through ExecuteContext
	root.SetArgs(args)
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

type options struct {
	configPath string
	stdout     io.Writer
	stderr     io.Writer
}

func newRoot(stdout, stderr io.Writer) *cobra.Command {
	o := &options{stdout: stdout, stderr: stderr}
	root := &cobra.Command{
		Use:           "motor",
		Short:         "motor network-operations backend",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.PersistentFlags().StringVarP(&o.configPath, "config", "c", "", "configuration file (YAML); MOTOR_* variables override it")
	root.AddCommand(
		newServe(o),
		newWorker(o),
		newMigrate(o),
		newSeed(o),
		newVersion(o),
	)
	return root
}

func newServe(o *options) *cobra.Command {
	var withWorker bool
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the HTTP API",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return o.withApp(cmd.Context(), func(ctx context.Context, a *app.App) error {
				if !withWorker {
					return a.Serve(ctx)
				}
				g, ctx := errgroup.WithContext(ctx)
				g.Go(func() error { return a.Serve(ctx) })
				g.Go(func() error { return a.RunWorker(ctx) })
				return g.Wait()
			})
		},
	}
	cmd.Flags().BoolVar(&withWorker, "with-worker", false, "also process tasks in this process (development)")
	return cmd
}

func newWorker(o *options) *cobra.Command {
	return &cobra.Command{
		Use:   "worker",
		Short: "Process background tasks and periodic schedules",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return o.withApp(cmd.Context(), func(ctx context.Context, a *app.App) error {
				return a.RunWorker(ctx)
			})
		},
	}
}

func newMigrate(o *options) *cobra.Command {
	cmd := &cobra.Command{Use: "migrate", Short: "Manage the database schema"}
	run := func(fn func(context.Context, *database.Migrator) error) func(*cobra.Command, []string) error {
		return func(cmd *cobra.Command, _ []string) error {
			cfg, log, err := o.load()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			db, err := database.Open(ctx, cfg.Database, log)
			if err != nil {
				return err
			}
			defer closeLogged(ctx, log, "database", func() error { return database.Close(db) })
			m, err := database.NewMigrator(db, migrations.FS)
			if err != nil {
				return err
			}
			return fn(ctx, m)
		}
	}
	cmd.AddCommand(
		&cobra.Command{Use: "up", Short: "Apply pending migrations", RunE: run(func(ctx context.Context, m *database.Migrator) error {
			n, err := m.Up(ctx)
			fmt.Fprintf(o.stdout, "applied %d migration(s)\n", n)
			return err
		})},
		&cobra.Command{Use: "down", Short: "Roll back the latest migration", RunE: run(func(ctx context.Context, m *database.Migrator) error {
			return m.Down(ctx)
		})},
		&cobra.Command{Use: "status", Short: "List migrations", RunE: run(func(ctx context.Context, m *database.Migrator) error {
			st, err := m.Status(ctx)
			if err != nil {
				return err
			}
			for _, s := range st {
				state := "pending"
				if s.Applied {
					state = "applied"
				}
				fmt.Fprintf(o.stdout, "%-8s %s\n", state, s.Source)
			}
			return nil
		})},
	)
	return cmd
}

func newSeed(o *options) *cobra.Command {
	return &cobra.Command{
		Use:   "seed",
		Short: "Synchronise permissions and create the admin account (idempotent)",
		Long: "Synchronise the permission tree with the code, ensure the built-in admin role,\n" +
			"and create the admin user with MOTOR_SEED_ADMIN_PASSWORD when it does not exist.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, log, err := o.load()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			db, err := database.Open(ctx, cfg.Database, log)
			if err != nil {
				return err
			}
			defer closeLogged(ctx, log, "database", func() error { return database.Close(db) })
			res, err := iam.Seed(ctx, db, app.Catalog(), os.Getenv("MOTOR_SEED_ADMIN_PASSWORD"))
			if err != nil {
				return err
			}
			rdb := redis.NewClient(&redis.Options{Addr: cfg.Redis.Addr, Password: cfg.Redis.Password, DB: cfg.Redis.DB})
			defer closeLogged(ctx, log, "redis", rdb.Close)
			if err := authz.BumpVersion(ctx, rdb); err != nil {
				return err
			}
			fmt.Fprintf(o.stdout, "permissions: %d, admin created: %t\n", res.Permissions, res.AdminCreated)
			return nil
		},
	}
}

func newVersion(o *options) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the build version",
		Run: func(*cobra.Command, []string) {
			v := "devel"
			if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
				v = bi.Main.Version
			}
			fmt.Fprintln(o.stdout, "motor", v)
		},
	}
}

func (o *options) load() (config.Config, *slog.Logger, error) {
	cfg, err := config.Load(o.configPath)
	if err != nil {
		return config.Config{}, nil, err
	}
	log, err := newLogger(cfg.Log, o.stderr)
	if err != nil {
		return config.Config{}, nil, err
	}
	return cfg, log, nil
}

func (o *options) withApp(ctx context.Context, fn func(context.Context, *app.App) error) (err error) {
	cfg, log, err := o.load()
	if err != nil {
		return err
	}
	slog.SetDefault(log)
	a, err := app.New(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, a.Close()) }()
	return fn(ctx, a)
}

func newLogger(c config.Log, w io.Writer) (*slog.Logger, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(c.Level)); err != nil {
		return nil, fmt.Errorf("config: log.level: %w", err)
	}
	opts := &slog.HandlerOptions{Level: level}
	switch strings.ToLower(c.Format) {
	case "json":
		return slog.New(slog.NewJSONHandler(w, opts)), nil
	case "text":
		return slog.New(slog.NewTextHandler(w, opts)), nil
	}
	return nil, fmt.Errorf("config: log.format must be json or text, got %q", c.Format)
}

func closeLogged(ctx context.Context, log *slog.Logger, what string, fn func() error) {
	if err := fn(); err != nil {
		log.WarnContext(ctx, "close failed", slog.String("resource", what), slog.Any("error", err))
	}
}
