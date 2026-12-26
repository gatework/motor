package fabric

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	"github.com/gatework/fabric/observation"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// platformNXOS is the connector profile supported by the Fabric SDK.
const platformNXOS = observation.Platform

var codePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// Config bounds fabric work.
type Config struct {
	// ChangesEnabled allows changes to be executed. Previews work without it.
	ChangesEnabled bool
	// CollectParallel is how many devices one collection reads at once.
	CollectParallel int
	// DeviceTimeout bounds one device's collection or change.
	DeviceTimeout time.Duration
	// MaxChangeTargets bounds the devices of one change.
	MaxChangeTargets int
}

func (c Config) withDefaults() Config {
	if c.CollectParallel <= 0 {
		c.CollectParallel = 4
	}
	if c.DeviceTimeout <= 0 {
		c.DeviceTimeout = 5 * time.Minute
	}
	if c.MaxChangeTargets <= 0 {
		c.MaxChangeTargets = 50
	}
	return c
}

// Inventory reads inventory devices. *device.Service implements it.
type Inventory interface {
	All(ctx context.Context, f device.Filter) ([]device.Device, error)
	Lookup(ctx context.Context, ids []int64) (map[int64]device.Device, error)
}

// Resolver checks that devices are ready for a session.
// *access.Connections implements it.
type Resolver interface {
	Resolve(ctx context.Context, deviceID int64, mode access.Mode) (access.Target, error)
}

// Enqueuer queues tasks. *asynq.Client implements it.
type Enqueuer interface {
	EnqueueContext(ctx context.Context, task *asynq.Task, opts ...asynq.Option) (*asynq.TaskInfo, error)
}

// Canceller interrupts running tasks. *asynq.Inspector implements it.
type Canceller interface {
	CancelProcessing(id string) error
}

// Service manages fabrics, membership, evidence and changes.
type Service struct {
	db        *gorm.DB
	tasks     Enqueuer
	cancel    Canceller
	inventory Inventory
	resolver  Resolver
	cfg       Config
	now       func() time.Time
}

// NewService returns the fabric service.
func NewService(db *gorm.DB, tasks Enqueuer, cancel Canceller, inventory Inventory, resolver Resolver, cfg Config) *Service {
	return &Service{
		db: db, tasks: tasks, cancel: cancel, inventory: inventory, resolver: resolver,
		cfg: cfg.withDefaults(), now: time.Now,
	}
}

// Input is the editable part of a fabric, including its collection settings.
type Input struct {
	Code              string `json:"code" binding:"required,max=32"`
	Name              string `json:"name" binding:"required,max=128"`
	Description       string `json:"description" binding:"max=1000"`
	CollectionEnabled bool   `json:"collectionEnabled"`
	RuntimeMinutes    int    `json:"runtimeMinutes" binding:"required,min=1,max=1440"`
	ConfigMinutes     int    `json:"configMinutes" binding:"required,min=5,max=10080"`
	Version           int64  `json:"version"`
}

// Filter selects fabrics for a list.
type Filter struct {
	page.Query

	Keyword string `form:"keyword"`
}

// Summary is a fabric with its membership, last collection and latest
// assessment.
type Summary struct {
	Fabric

	MemberCount    int                `json:"memberCount"`
	Roles          map[string]int     `json:"roles"`
	LastCollection *Collection        `json:"lastCollection"`
	Assessment     *Assessment        `json:"assessment"`
	ChangeKinds    []ChangeCapability `json:"changeKinds"`
}

// List returns one page of fabrics ordered by code.
func (s *Service) List(ctx context.Context, f Filter) (page.Result[Summary], error) {
	q := s.db.WithContext(ctx).Model(&Fabric{})
	if f.Keyword != "" {
		like := database.Like(f.Keyword)
		q = q.Where("code ILIKE ? OR name ILIKE ?", like, like)
	}
	res, err := database.Paginate[Fabric](q.Order("code"), f.Query)
	if err != nil {
		return page.Result[Summary]{}, fmt.Errorf("fabric: list: %w", err)
	}
	out := page.Map(res, func(f Fabric) Summary { return Summary{Fabric: f, Roles: map[string]int{}} })
	for i := range out.List {
		if err := s.summarize(ctx, &out.List[i]); err != nil {
			return page.Result[Summary]{}, err
		}
	}
	return out, nil
}

func listHistory[T any](ctx context.Context, s *Service, fabricID int64, q page.Query) (page.Result[T], error) {
	if _, err := s.load(ctx, fabricID); err != nil {
		return page.Result[T]{}, err
	}
	model := new(T)
	res, err := database.Paginate[T](s.db.WithContext(ctx).Model(model).
		Where("fabric_id = ?", fabricID).Order("id DESC"), q)
	if err != nil {
		return page.Result[T]{}, fmt.Errorf("fabric: list %T for fabric %d: %w", model, fabricID, err)
	}
	return res, nil
}

// Get returns one fabric with its summary.
func (s *Service) Get(ctx context.Context, id int64) (Summary, error) {
	f, err := s.load(ctx, id)
	if err != nil {
		return Summary{}, err
	}
	out := Summary{Fabric: f, Roles: map[string]int{}}
	if err := s.summarize(ctx, &out); err != nil {
		return Summary{}, err
	}
	return out, nil
}

// Create adds a fabric.
func (s *Service) Create(ctx context.Context, actor int64, in Input) (Fabric, error) {
	if err := normalize(&in); err != nil {
		return Fabric{}, err
	}
	f := Fabric{
		Code: in.Code, Name: in.Name, Description: in.Description, CollectionEnabled: in.CollectionEnabled,
		RuntimeMinutes: in.RuntimeMinutes, ConfigMinutes: in.ConfigMinutes, Version: 1, CreatedBy: &actor, UpdatedBy: &actor,
	}
	if err := s.db.WithContext(ctx).Create(&f).Error; err != nil {
		return Fabric{}, writeError(err)
	}
	return f, nil
}

// Update edits a fabric and its collection settings, checking its version.
func (s *Service) Update(ctx context.Context, actor, id int64, in Input) (Fabric, error) {
	if err := normalize(&in); err != nil {
		return Fabric{}, err
	}
	res := s.db.WithContext(ctx).Model(&Fabric{}).Where("id = ? AND version = ?", id, in.Version).Updates(map[string]any{
		"code": in.Code, "name": in.Name, "description": in.Description, "collection_enabled": in.CollectionEnabled,
		"runtime_minutes": in.RuntimeMinutes, "config_minutes": in.ConfigMinutes,
		"version": gorm.Expr("version + 1"), "updated_by": actor, "updated_at": s.now(),
	})
	if res.Error != nil {
		return Fabric{}, writeError(res.Error)
	}
	if res.RowsAffected == 0 {
		if _, err := s.load(ctx, id); err != nil {
			return Fabric{}, err
		}
		return Fabric{}, ErrConflict
	}
	return s.load(ctx, id)
}

// Delete removes a fabric that no rule or member references, with its
// collections, assessments and changes.
func (s *Service) Delete(ctx context.Context, id, version int64) error {
	res := s.db.WithContext(ctx).Where("id = ? AND version = ?", id, version).Delete(&Fabric{})
	if res.Error != nil {
		if database.IsForeignKey(res.Error) {
			return ErrInUse
		}
		return fmt.Errorf("fabric: delete %d: %w", id, res.Error)
	}
	if res.RowsAffected == 0 {
		if _, err := s.load(ctx, id); err != nil {
			return err
		}
		return ErrConflict
	}
	return nil
}

func (s *Service) load(ctx context.Context, id int64) (Fabric, error) {
	var f Fabric
	err := s.db.WithContext(ctx).Take(&f, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Fabric{}, ErrNotFound
	}
	if err != nil {
		return Fabric{}, fmt.Errorf("fabric: load %d: %w", id, err)
	}
	return f, nil
}

func (s *Service) summarize(ctx context.Context, sum *Summary) error {
	members, err := s.members(ctx, sum.ID)
	if err != nil {
		return err
	}
	sum.ChangeKinds = changeCapabilities()
	sum.MemberCount = len(members)
	for _, d := range members {
		sum.Roles[roleName(d)]++
	}
	db := s.db.WithContext(ctx)
	var c Collection
	err = db.Where("fabric_id = ?", sum.ID).Order("id DESC").Limit(1).Take(&c).Error
	switch {
	case err == nil:
		sum.LastCollection = &c
	case !errors.Is(err, gorm.ErrRecordNotFound):
		return fmt.Errorf("fabric: last collection %d: %w", sum.ID, err)
	}
	a, err := s.latestAssessment(ctx, sum.ID)
	if err != nil {
		return err
	}
	sum.Assessment = a
	return nil
}

// members returns the devices assigned to a fabric, ordered by name.
func (s *Service) members(ctx context.Context, fabricID int64) ([]device.Device, error) {
	var ids []int64
	if err := s.db.WithContext(ctx).Model(&Member{}).Where("fabric_id = ?", fabricID).
		Pluck("device_id", &ids).Error; err != nil {
		return nil, fmt.Errorf("fabric: members %d: %w", fabricID, err)
	}
	byID, err := s.inventory.Lookup(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("fabric: %w", err)
	}
	out := make([]device.Device, 0, len(byID))
	for _, id := range ids {
		if d, ok := byID[id]; ok {
			out = append(out, d)
		}
	}
	sortDevices(out)
	return out, nil
}

func normalize(in *Input) error {
	in.Code = strings.TrimSpace(in.Code)
	in.Name = strings.TrimSpace(in.Name)
	if !codePattern.MatchString(in.Code) {
		return ErrCodeInvalid
	}
	return nil
}

func writeError(err error) error {
	if database.IsDuplicate(err) {
		return ErrCodeTaken
	}
	return fmt.Errorf("fabric: write: %w", err)
}
