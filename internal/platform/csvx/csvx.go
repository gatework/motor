// Package csvx writes spreadsheet-safe CSV downloads.
package csvx

import (
	"encoding/csv"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// Write encodes header and rows as CSV with a UTF-8 byte-order mark, so
// spreadsheet programs detect the encoding. Cells that a spreadsheet would
// evaluate as a formula are prefixed with an apostrophe.
func Write(w io.Writer, header []string, rows [][]string) error {
	if _, err := io.WriteString(w, "\ufeff"); err != nil {
		return fmt.Errorf("csvx: write bom: %w", err)
	}
	cw := csv.NewWriter(w)
	if err := cw.Write(header); err != nil {
		return fmt.Errorf("csvx: write header: %w", err)
	}
	for _, r := range rows {
		safe := make([]string, len(r))
		for i, cell := range r {
			safe[i] = Neutralize(cell)
		}
		if err := cw.Write(safe); err != nil {
			return fmt.Errorf("csvx: write row: %w", err)
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return fmt.Errorf("csvx: flush: %w", err)
	}
	return nil
}

// Neutralize prevents a cell from being read as a formula.
func Neutralize(cell string) string {
	if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
		return "'" + cell
	}
	return cell
}

// Download sends rows as a CSV attachment named name-<date>.csv.
func Download(c *gin.Context, name string, header []string, rows [][]string) error {
	filename := fmt.Sprintf("%s-%s.csv", name, time.Now().Format("20060102-150405"))
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(filename))
	return Write(c.Writer, header, rows)
}
