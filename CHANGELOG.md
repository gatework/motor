# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Project skeleton: configuration, PostgreSQL with goose migrations, Redis,
  asynq worker, structured logging, health, readiness and metrics endpoints.
- Sign-in with captcha and throttling, token refresh, sign-out that revokes
  every token, and `GET /api/v1/me` with roles and permission keys.
- Permission keys enforced through Casbin; `motor seed` synchronises the
  permission tree and creates the admin role and account.
- Users, roles, departments, posts and the permission tree; profile,
  password change and avatar; TOTP multi-factor authentication with
  recovery codes.
- Dictionaries, settings, login and operation audit trail, host monitor and
  route catalogue.
- Scheduled jobs (HTTP or builtin) on the asynq periodic task manager, with
  stored run history.
