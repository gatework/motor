// Package iam owns identity and access: operator accounts, roles,
// departments, posts, the permission tree, sign-in and multi-factor
// authentication.
//
// Roles grant permission keys (see package authz). A user may hold several
// roles. Signing out, changing a password or changing a user's roles bumps
// the user's auth version, which revokes every token issued before.
package iam
