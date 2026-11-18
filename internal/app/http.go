package app

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/gatework/motor/internal/iam"
	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/httpx"
	"github.com/gatework/motor/internal/system"
)

var errNoRoute = apperr.ErrNotFound.WithMessage("接口不存在")

// Handler builds the HTTP handler with every route mounted.
func (a *App) Handler() (http.Handler, error) {
	gin.SetMode(gin.ReleaseMode)
	httpx.UseJSONFieldNames()
	r := gin.New()
	if err := r.SetTrustedProxies(a.cfg.HTTP.TrustedProxies); err != nil {
		return nil, fmt.Errorf("app: trusted proxies: %w", err)
	}
	r.Use(httpx.Observe(a.log), httpx.Recover())
	r.NoRoute(func(c *gin.Context) { httpx.Fail(c, errNoRoute) })

	r.GET("/healthz", func(c *gin.Context) { c.String(http.StatusOK, "ok") })
	r.GET("/readyz", a.ready)
	if a.cfg.Metrics.Token != "" {
		r.GET("/metrics", a.metrics())
	}

	r.Static(a.uploads.URLPrefix(), a.uploads.Dir())

	api := r.Group("/api/v1")
	authed := api.Group("", auth.Middleware(a.issuer, a.sessions), a.audit.Middleware())
	iam.NewSessionHandler(a.sessions, a.captchas).Register(api, authed)
	a.iamMe.Register(authed)
	a.iamAdmin.Register(authed, a.guard)
	system.NewHandler(system.NewDictionaries(a.db), a.settings, a.audit, system.NewHost("/"), routeLister(r)).
		Register(api, authed, a.guard)
	a.jobs.Register(authed, a.guard)
	a.net.deviceHandler.Register(authed, a.guard)
	a.net.accessHandler.Register(authed, a.guard)
	a.net.circuitHandler.Register(authed, a.guard)
	a.net.diagnosticHandler.Register(authed, a.guard)
	a.net.deployHandler.Register(authed, a.guard)
	a.net.wirelessHandler.Register(authed, a.guard)
	a.net.fabricHandler.Register(authed, a.guard)
	a.net.firewallHandler.Register(authed, a.guard)
	return r, nil
}

// Serve runs the HTTP server until ctx is cancelled, then drains it within
// the shutdown budget.
func (a *App) Serve(ctx context.Context) error {
	h, err := a.Handler() //nolint:contextcheck // gin handlers take their context from each request
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              a.cfg.HTTP.Addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       a.cfg.HTTP.ReadTimeout,
		WriteTimeout:      a.cfg.HTTP.WriteTimeout,
	}
	errc := make(chan error, 1)
	go func() {
		a.log.InfoContext(ctx, "http server listening", slog.String("addr", srv.Addr))
		errc <- srv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		return fmt.Errorf("app: http server: %w", err)
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.cfg.Shutdown.Timeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("app: http shutdown: %w", err)
	}
	if err := a.net.diagnostics.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("app: http server: %w", err)
	}
	a.log.InfoContext(ctx, "http server stopped")
	return nil
}

func routeLister(r *gin.Engine) func() []system.Route {
	return func() []system.Route {
		info := r.Routes()
		out := make([]system.Route, 0, len(info))
		for _, ri := range info {
			out = append(out, system.Route{Method: ri.Method, Path: ri.Path})
		}
		return out
	}
}

type check struct {
	Name  string `json:"name"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func (a *App) ready(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
	defer cancel()
	checks := []check{
		probe("database", func() error {
			sqlDB, err := a.db.DB()
			if err != nil {
				return err
			}
			return sqlDB.PingContext(ctx)
		}),
		probe("redis", func() error { return a.rdb.Ping(ctx).Err() }),
		probe("migrations", func() error {
			pending, err := a.migrator.Pending(ctx)
			if err == nil && pending {
				return errors.New("pending migrations")
			}
			return err
		}),
	}
	status := http.StatusOK
	for _, ch := range checks {
		if !ch.OK {
			status = http.StatusServiceUnavailable
		}
	}
	c.JSON(status, gin.H{"ok": status == http.StatusOK, "checks": checks})
}

func probe(name string, fn func() error) check {
	if err := fn(); err != nil {
		return check{Name: name, Error: err.Error()}
	}
	return check{Name: name, OK: true}
}

func (a *App) metrics() gin.HandlerFunc {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	h := promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
	want := []byte(a.cfg.Metrics.Token)
	return func(c *gin.Context) {
		got, ok := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), want) != 1 {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(c.Writer, c.Request)
	}
}
