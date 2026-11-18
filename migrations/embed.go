// Package migrations embeds the goose SQL migrations that define the schema.
//
// Applied migrations are never edited; every schema change is a new file.
package migrations

import "embed"

// FS holds every migration file.
//
//go:embed *.sql
var FS embed.FS
