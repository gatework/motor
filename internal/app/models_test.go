package app_test

import (
	"testing"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/app"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

func TestModels_MatchSchema(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	for _, m := range app.Models() {
		parsed := &gorm.Statement{DB: db}
		if err := parsed.Parse(m); err != nil {
			t.Fatalf("parse %T: %v", m, err)
		}
		stmt := parsed.Schema
		if !db.Migrator().HasTable(stmt.Table) {
			t.Errorf("%T: table %s does not exist", m, stmt.Table)
			continue
		}
		cols, err := db.Migrator().ColumnTypes(m)
		if err != nil {
			t.Fatalf("columns of %s: %v", stmt.Table, err)
		}
		have := make(map[string]bool, len(cols))
		for _, c := range cols {
			have[c.Name()] = true
		}
		for _, f := range stmt.Fields {
			if !f.IgnoreMigration && f.DBName != "" && !have[f.DBName] {
				t.Errorf("%T: column %s.%s does not exist", m, stmt.Table, f.DBName)
			}
		}
	}
}
