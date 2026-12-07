package firemon

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"time"

	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/database"
)

// PolicyContext holds operator-owned scope across all members of one policy namespace.
type PolicyContext struct {
	ZoneNotes          json.RawMessage `gorm:"default:'{}'"`
	ExplicitProtection bool            `json:"-"`
	ZoneExclusions     json.RawMessage `gorm:"default:'{}'"`
	ID                 int64
	ClusterID          *int64
	Context            string
	DomainID           int64
	ProtectedZones     pq.StringArray  `gorm:"type:text[]"`
	ProtectedNetworks  pq.StringArray  `gorm:"type:text[]"`
	ZoneBindings       json.RawMessage `gorm:"default:'{}'"`
	NeedsReview        bool
	Version            int64
}

// TableName implements gorm's tabler.
func (PolicyContext) TableName() string { return "firemon_policy_contexts" }

// Confirmation records a person's selection independently of subsequent role observations.
type Confirmation struct {
	ID             int64     `json:"id"`
	ClusterID      int64     `json:"clusterId"`
	ApplianceID    int64     `json:"applianceId"`
	ActorID        int64     `json:"actorId"`
	ConfirmedAt    time.Time `json:"confirmedAt"`
	ClusterVersion int64     `json:"clusterVersion"`
}

// TableName implements gorm's tabler.
func (Confirmation) TableName() string { return "firemon_confirmations" }

// insertMember links a new evidence stream to its logical context. Member rows
// retain the scope used during their lifetime, including after offboarding.
func insertMember(tx *gorm.DB, inst *Instance, requestedDomain int64) error {
	p := PolicyContext{ClusterID: inst.ClusterID, Context: inst.Context, DomainID: inst.DomainID,
		ProtectedZones: pq.StringArray{}, ProtectedNetworks: pq.StringArray{}, Version: 1}
	err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "cluster_id"}, {Name: "context"}}, DoNothing: true}).Create(&p).Error
	if err != nil {
		return writeError(err, ErrInstanceTaken, ErrDomainNotFound, "create policy context")
	}
	if inst.ClusterID != nil {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&p, "cluster_id = ? AND context = ?", *inst.ClusterID, inst.Context).Error; err != nil {
			return fmt.Errorf("firemon: load policy context: %w", err)
		}
		if requestedDomain > 0 && requestedDomain != p.DomainID {
			return ErrClusterDomain
		}
	}
	inst.ZoneNotes, inst.ExplicitProtection, inst.ZoneExclusions = p.ZoneNotes, p.ExplicitProtection, p.ZoneExclusions
	inst.PolicyContextID, inst.DomainID = p.ID, p.DomainID
	inst.ProtectedZones, inst.ProtectedNetworks, inst.ZoneBindings = p.ProtectedZones, p.ProtectedNetworks, p.ZoneBindings
	if err := tx.Create(inst).Error; err != nil {
		return writeError(err, ErrInstanceTaken, ErrDeviceNotFound, "create member instance")
	}
	return nil
}

// editContext serializes member arrivals and scope changes on the policy context.
// It validates the caller's member version and updates the live member projections
// together. Retired rows keep the last settings that applied to their evidence.
func (s *Service) editContext(ctx context.Context, inst Instance, actor, version int64, scope map[string]any, name *string, routes *ownershipRoutesInput) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockIdleCluster(tx, inst.ClusterID); err != nil {
			return err
		}
		var p PolicyContext
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&p, inst.PolicyContextID).Error; err != nil {
			return fmt.Errorf("firemon: lock policy context: %w", err)
		}
		var current Instance
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&current, inst.ID).Error; err != nil {
			return notFound(err, ErrInstanceNotFound, "lock instance")
		}
		if current.ArchivedAt != nil {
			return ErrArchived
		}
		if current.Version != version || !sameSnapshot(current.CurrentSnapshotID, inst.CurrentSnapshotID) {
			return ErrConflict
		}
		if p.NeedsReview && name != nil {
			return ErrScopeReview
		}
		if routes != nil {
			if err := updateOwnershipRoutes(tx, current.DomainID, *routes); err != nil {
				return err
			}
		}
		projection := maps.Clone(scope)
		if p.NeedsReview {
			// Accept the explicitly reviewed member's domain with its scope.
			scope["domain_id"], projection["domain_id"] = inst.DomainID, inst.DomainID
			scope["needs_review"] = false
		}
		scope["version"] = gorm.Expr("version + 1")
		if err := database.Affected(tx.Model(&PolicyContext{}).Where("id = ? AND version = ?", p.ID, p.Version).Updates(scope), ErrConflict); err != nil {
			return err
		}
		projection["updated_at"], projection["updated_by"], projection["version"] = s.now(), actor, gorm.Expr("version + 1")
		if name != nil {
			projection["name"] = gorm.Expr("CASE WHEN id = ? THEN ? ELSE name END", inst.ID, *name)
		}
		res := tx.Model(&Instance{}).Where("policy_context_id = ? AND archived_at IS NULL", p.ID).Updates(projection)
		if res.Error != nil {
			return writeError(res.Error, ErrInstanceTaken, ErrDomainNotFound, "update member scope")
		}
		return database.Affected(res, ErrConflict)
	})
}

func sameSnapshot(a, b *int64) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func recordConfirmation(tx *gorm.DB, c Cluster, actor int64, at time.Time) error {
	if c.ActiveApplianceID == 0 {
		return nil
	}
	if err := tx.Create(&Confirmation{ClusterID: c.ID, ApplianceID: c.ActiveApplianceID, ClusterVersion: c.Version, ActorID: actor, ConfirmedAt: at}).Error; err != nil {
		return fmt.Errorf("firemon: record representative: %w", err)
	}
	return nil
}

// lockIdleCluster serializes an online scope or membership edit with the
// execution-time representative check. Offline sources have no device lease.
func lockIdleCluster(tx *gorm.DB, id *int64) error {
	if id == nil {
		return nil
	}
	var c Cluster
	if err := tx.Select("id").Clauses(clause.Locking{Strength: "UPDATE"}).Take(&c, *id).Error; err != nil {
		return notFound(err, ErrClusterNotFound, "lock context owner")
	}
	return clusterIdle(tx, c.ID)
}
