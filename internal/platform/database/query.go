package database

import (
	"errors"
	"fmt"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/page"
)

// Paginate counts the rows matched by q and loads one page of them. q must
// carry its filters and order; Paginate adds only offset and limit.
func Paginate[T any](q *gorm.DB, pq page.Query) (page.Result[T], error) {
	pq = pq.Normalize()
	list, total, err := paginate[T](q, pq.Offset(), pq.PageSize)
	if err != nil {
		return page.Result[T]{}, err
	}
	return page.New(list, total, pq), nil
}

func paginate[T any](q *gorm.DB, offset, limit int) ([]T, int64, error) {
	var total int64
	if err := q.Session(&gorm.Session{}).Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("database: count: %w", err)
	}
	var rows []T
	if total == 0 {
		return rows, 0, nil
	}
	if err := q.Offset(offset).Limit(limit).Find(&rows).Error; err != nil {
		return nil, 0, fmt.Errorf("database: page: %w", err)
	}
	return rows, total, nil
}

// Affected converts the result of a conditional update or delete: a
// database error is wrapped, zero affected rows becomes missing.
func Affected(res *gorm.DB, missing error) error {
	if res.Error != nil {
		return fmt.Errorf("database: write: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return missing
	}
	return nil
}

// IsDuplicate reports whether err is a unique-constraint violation.
func IsDuplicate(err error) bool {
	return errors.Is(err, gorm.ErrDuplicatedKey)
}

// IsForeignKey reports whether err is a foreign-key violation.
func IsForeignKey(err error) bool {
	return errors.Is(err, gorm.ErrForeignKeyViolated)
}

// Like escapes s for use inside a LIKE pattern and wraps it in %.
func Like(s string) string {
	r := make([]rune, 0, len(s)+2)
	r = append(r, '%')
	for _, c := range s {
		if c == '%' || c == '_' || c == '\\' {
			r = append(r, '\\')
		}
		r = append(r, c)
	}
	return string(append(r, '%'))
}
