package iam

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mojocn/base64Captcha"
	"github.com/redis/go-redis/v9"
)

const captchaTTL = 5 * time.Minute

// Captcha is a login challenge image.
type Captcha struct {
	ID    string `json:"id"`
	Image string `json:"image"` // data URI
}

// Captchas issues and checks login captchas. Answers live in Redis so any
// replica can check them, and each answer can be used once.
type Captchas struct {
	rdb     redis.Cmdable
	driver  *base64Captcha.DriverDigit
	enabled bool
}

// NewCaptchas returns a captcha service. When enabled is false, Verify
// accepts anything; use that only in development.
func NewCaptchas(rdb redis.Cmdable, enabled bool) *Captchas {
	return &Captchas{
		rdb:     rdb,
		driver:  base64Captcha.NewDriverDigit(80, 240, 4, 0.7, 80),
		enabled: enabled,
	}
}

// New draws a captcha and stores its answer.
func (c *Captchas) New(ctx context.Context) (Captcha, error) {
	id, question, answer := c.driver.GenerateIdQuestionAnswer()
	item, err := c.driver.DrawCaptcha(question)
	if err != nil {
		return Captcha{}, fmt.Errorf("iam: draw captcha: %w", err)
	}
	if err := c.rdb.Set(ctx, captchaKey(id), answer, captchaTTL).Err(); err != nil {
		return Captcha{}, fmt.Errorf("iam: store captcha: %w", err)
	}
	return Captcha{ID: id, Image: item.EncodeB64string()}, nil
}

// Verify consumes the captcha and reports ErrCaptcha when the answer is
// wrong, missing or expired.
func (c *Captchas) Verify(ctx context.Context, id, answer string) error {
	if !c.enabled {
		return nil
	}
	if id == "" || answer == "" {
		return ErrCaptcha
	}
	want, err := c.rdb.GetDel(ctx, captchaKey(id)).Result()
	if errors.Is(err, redis.Nil) {
		return ErrCaptcha
	}
	if err != nil {
		return fmt.Errorf("iam: read captcha: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(answer), want) {
		return ErrCaptcha
	}
	return nil
}

func captchaKey(id string) string { return "iam:captcha:" + id }
