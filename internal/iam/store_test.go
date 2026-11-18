package iam_test

import (
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/gatework/motor/internal/iam"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

func catalog() []authz.Permission {
	return append([]authz.Permission{iam.RootPermission()}, iam.Permissions()...)
}

func TestSeed_IsIdempotent(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	ctx := t.Context()

	first, err := iam.Seed(ctx, db, catalog(), "123456")
	if err != nil {
		t.Fatal(err)
	}
	second, err := iam.Seed(ctx, db, catalog(), "")
	if err != nil {
		t.Fatalf("second Seed() needs no password once admin exists: %v", err)
	}
	if !first.AdminCreated || second.AdminCreated || first.Permissions != second.Permissions {
		t.Fatalf("Seed() = %+v then %+v", first, second)
	}
}

func TestSeed_PrunesRemovedPermissions(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	ctx := t.Context()
	extra := append(catalog(), authz.Permission{Key: "system:gone", Parent: iam.PermSystem, Name: "gone"})
	if _, err := iam.Seed(ctx, db, extra, "123456"); err != nil {
		t.Fatal(err)
	}
	if _, err := iam.Seed(ctx, db, catalog(), ""); err != nil {
		t.Fatal(err)
	}
	var n int64
	if err := db.Model(&iam.PermissionNode{}).Where("key = ?", "system:gone").Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("a permission removed from the catalogue survived Seed")
	}
}

func TestStore_PolicyAndAuthVersion(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	ctx := t.Context()
	if _, err := iam.Seed(ctx, db, catalog(), "123456"); err != nil {
		t.Fatal(err)
	}
	store := iam.NewStore(db)
	admin, err := store.UserByUsername(ctx, "ADMIN")
	if err != nil {
		t.Fatalf("lookup ignores case: %v", err)
	}

	policy, err := store.Policy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Grants) != 1 || policy.Grants[0].Key != authz.All {
		t.Fatalf("grants = %+v, want the admin role holding *", policy.Grants)
	}
	if diff := cmp.Diff([]authz.Membership{{UserID: admin.ID, RoleID: policy.Grants[0].RoleID}}, policy.Memberships); diff != "" {
		t.Fatalf("memberships (-want +got):\n%s", diff)
	}

	before, _, err := store.AuthState(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BumpAuthVersion(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	after, status, err := store.AuthState(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after != before+1 || status != iam.StatusActive {
		t.Fatalf("auth version %d -> %d (%s)", before, after, status)
	}
	if err := store.BumpAuthVersion(ctx, 999_999); !errors.Is(err, iam.ErrUserNotFound) {
		t.Fatalf("BumpAuthVersion(missing) = %v, want ErrUserNotFound", err)
	}
}
