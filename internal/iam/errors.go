package iam

import "github.com/gatework/motor/internal/platform/apperr"

// Errors returned by the iam package.
var (
	ErrBadCredentials = apperr.New(apperr.KindUnauthenticated, "iam.bad_credentials", "用户名或密码错误")
	ErrCaptcha        = apperr.New(apperr.KindInvalid, "iam.captcha_invalid", "验证码错误或已过期")
	ErrUserDisabled   = apperr.New(apperr.KindForbidden, "iam.user_disabled", "账号已停用")
	ErrUserNotFound   = apperr.New(apperr.KindNotFound, "iam.user_not_found", "用户不存在")
	ErrMFAChallenge   = apperr.New(apperr.KindUnauthenticated, "iam.mfa_challenge_expired", "二次验证已过期，请重新登录")
	ErrLoginThrottled = apperr.New(apperr.KindTooManyRequests, "iam.login_throttled", "登录尝试过多，请稍后再试")
)
