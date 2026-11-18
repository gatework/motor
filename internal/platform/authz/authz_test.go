package authz_test

import (
	"testing"

	"github.com/gatework/motor/internal/platform/authz"
)

func TestBuild_Matching(t *testing.T) {
	t.Parallel()
	e, err := authz.Build(authz.Policy{
		Grants: []authz.Grant{
			{RoleID: 1, Key: authz.All},
			{RoleID: 2, Key: "network:*"},
			{RoleID: 3, Key: "system:user:list"},
		},
		Memberships: []authz.Membership{
			{UserID: 10, RoleID: 1},
			{UserID: 20, RoleID: 2},
			{UserID: 30, RoleID: 3},
			{UserID: 40, RoleID: 2},
			{UserID: 40, RoleID: 3},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		user string
		key  string
		want bool
	}{
		{"user:10", "system:user:remove", true},
		{"user:20", "network:circuit:edit", true},
		{"user:20", "system:user:list", false},
		{"user:30", "system:user:list", true},
		{"user:30", "system:user:remove", false},
		{"user:40", "system:user:list", true},
		{"user:40", "network:deploy:execute", true},
		{"user:99", "system:user:list", false},
	}
	for _, tt := range tests {
		t.Run(tt.user+" "+tt.key, func(t *testing.T) {
			t.Parallel()
			got, err := e.Enforce(tt.user, tt.key)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("Enforce(%s, %s) = %t, want %t", tt.user, tt.key, got, tt.want)
			}
		})
	}
}
