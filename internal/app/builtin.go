package app

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/gatework/motor/internal/job"
	"github.com/gatework/motor/internal/platform/secretbox"
	"github.com/gatework/motor/internal/system"
)

// auditPruneBuiltin deletes audit entries older than the retention setting.
func auditPruneBuiltin(audit *system.Audit, settings *system.Settings) job.Builtin {
	return job.Builtin{
		Name:        "audit.prune",
		Description: "按“审计日志保留天数”清理过期的登录与操作日志",
		Run: func(ctx context.Context, _ string) (string, error) {
			v, err := settings.Value(ctx, "audit.retention_days")
			if err != nil {
				return "", err
			}
			days, err := strconv.Atoi(v)
			if err != nil || days < 1 {
				return "", fmt.Errorf("audit.retention_days must be a positive integer, got %q", v)
			}
			n, err := audit.Prune(ctx, time.Now().AddDate(0, 0, -days))
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("deleted %d entries older than %d days", n, days), nil
		},
	}
}

func mfaBox(key string) (*secretbox.Box, error) {
	if key == "" {
		return nil, nil //nolint:nilnil // no key means MFA enrolment is off, which callers handle
	}
	box, err := secretbox.New(key)
	if err != nil {
		return nil, fmt.Errorf("app: auth.mfa_key: %w", err)
	}
	return box, nil
}
