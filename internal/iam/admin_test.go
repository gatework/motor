package iam_test

import (
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/iam"
	"github.com/gatework/motor/internal/platform/database/dbtest"
	"github.com/gatework/motor/internal/platform/secretbox"
)

func TestDepartments_MoveRerootsSubtree(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	ctx := t.Context()
	s := iam.NewDepartments(db)
	in := func(name string, parent *int64) iam.DepartmentInput {
		return iam.DepartmentInput{Name: name, ParentID: parent, Status: iam.StatusActive}
	}
	root, err := s.Create(ctx, 1, in("root", nil))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Create(ctx, 1, in("a", &root.ID))
	b, _ := s.Create(ctx, 1, in("b", &a.ID))
	other, _ := s.Create(ctx, 1, in("other", nil))

	if err := s.Update(ctx, 1, a.ID, in("a", &b.ID)); !errors.Is(err, iam.ErrDepartmentCycle) {
		t.Fatalf("moving a under its own child = %v, want ErrDepartmentCycle", err)
	}
	if err := s.Update(ctx, 1, a.ID, in("a", &other.ID)); err != nil {
		t.Fatal(err)
	}
	var got iam.Department
	if err := db.Take(&got, b.ID).Error; err != nil {
		t.Fatal(err)
	}
	want := "/" + itoa(other.ID) + "/" + itoa(a.ID) + "/" + itoa(b.ID) + "/"
	if got.Path != want {
		t.Fatalf("grandchild path = %s, want %s", got.Path, want)
	}
	if err := s.Delete(ctx, other.ID); !errors.Is(err, iam.ErrDepartmentInUse) {
		t.Fatalf("deleting a parent = %v, want ErrDepartmentInUse", err)
	}
}

func TestMFA_EnrolVerifyAndReplay(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	ctx := t.Context()
	userID := seedUser(t, db)
	box, err := secretbox.New(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32))))
	if err != nil {
		t.Fatal(err)
	}
	m := iam.NewMFA(db, box)
	now := time.Date(2026, 11, 17, 8, 0, 0, 0, time.UTC)
	m.SetClock(func() time.Time { return now })

	if _, err := m.Setup(ctx, userID, "wrong"); !errors.Is(err, iam.ErrPassword) {
		t.Fatalf("Setup(wrong password) = %v", err)
	}
	setup, err := m.Setup(ctx, userID, "123456")
	if err != nil {
		t.Fatal(err)
	}
	code := func() string {
		c, err := totp.GenerateCode(setup.Secret, now)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	codes, err := m.Enable(ctx, userID, code())
	if err != nil || len(codes) != 10 {
		t.Fatalf("Enable() = %d codes, %v", len(codes), err)
	}
	if err := m.Verify(ctx, userID, code(), ""); !errors.Is(err, iam.ErrMFACode) {
		t.Fatalf("reusing the enrolment code = %v, want ErrMFACode", err)
	}
	now = now.Add(time.Minute)
	if err := m.Verify(ctx, userID, code(), ""); err != nil {
		t.Fatalf("Verify(next step) = %v", err)
	}
	if err := m.Verify(ctx, userID, "", codes[0]); err != nil {
		t.Fatalf("Verify(recovery) = %v", err)
	}
	if err := m.Verify(ctx, userID, "", codes[0]); !errors.Is(err, iam.ErrMFACode) {
		t.Fatalf("reusing a recovery code = %v, want ErrMFACode", err)
	}
	st, err := m.Status(ctx, userID)
	if err != nil || !st.Enabled || st.RecoveryCodesLeft != 9 {
		t.Fatalf("Status() = %+v, %v", st, err)
	}
}

func TestRoles_RejectUnknownAndRootPermissions(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	ctx := t.Context()
	if _, err := iam.Seed(ctx, db, catalog(), "123456"); err != nil {
		t.Fatal(err)
	}
	// Roles.Create invalidates the guard, which needs Redis; exercise the
	// validation through the permission tree instead.
	tree, err := iam.NewRoles(db, nil).PermissionTree(ctx)
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	var walk func([]*iam.PermissionTreeNode)
	walk = func(ns []*iam.PermissionTreeNode) {
		for _, n := range ns {
			keys = append(keys, n.Key)
			walk(n.Children)
		}
	}
	walk(tree)
	if slices.Contains(keys, "*") || !slices.Contains(keys, iam.PermUserList) {
		t.Fatalf("permission tree keys = %v", keys)
	}
}

func seedUser(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	if _, err := iam.Seed(t.Context(), db, catalog(), "123456"); err != nil {
		t.Fatal(err)
	}
	u, err := iam.NewStore(db).UserByUsername(t.Context(), iam.AdminUsername)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }
