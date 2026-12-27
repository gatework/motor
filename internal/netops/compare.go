package netops

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/httpx"
)

// compareConfigurations compares operator-supplied configuration snapshots.
// The snapshots stay in request memory; only the dialect-masked diff is returned.
func compareConfigurations(c *gin.Context) {
	const maxBody = 2 << 20
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBody)
	var in struct {
		Dialect string  `json:"dialect" binding:"required,oneof=cisco comware"`
		Before  *string `json:"before" binding:"required"`
		After   *string `json:"after" binding:"required"`
	}
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	dialect := profiles.Cisco()
	if in.Dialect == "comware" {
		dialect = profiles.Comware()
	}
	result, err := ops.Compare(c.Request.Context(), *in.Before, *in.After, "before", "after", dialect)
	if err != nil {
		httpx.Fail(c, apperr.ErrInvalid.WithMessage("配置内容超过解析限制或无法解析"))
		return
	}
	// ops.Compare masks lines and blocks. Enclosing commands in structural
	// paths can themselves contain credentials.
	for i := range result.Changes {
		for j, parent := range result.Changes[i].Path {
			result.Changes[i].Path[j] = dialect.Mask(parent)
		}
	}
	httpx.OK(c, result)
}
