package httpx

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/go-playground/validator/v10"

	"github.com/gatework/motor/internal/platform/apperr"
)

// IDs is the body of a bulk delete.
type IDs struct {
	IDs []int64 `json:"ids" binding:"required,min=1,max=500,dive,gt=0"`
}

// Version is the expected revision of a versioned resource.
type Version struct {
	Version int64 `json:"version" form:"version" binding:"required,gt=0"`
}

// BindJSON decodes and validates the JSON body into v.
func BindJSON(c *gin.Context, v any) error {
	return bindError(c.ShouldBindJSON(v))
}

// BindQuery decodes and validates the query string into v.
func BindQuery(c *gin.Context, v any) error {
	return bindError(c.ShouldBindQuery(v))
}

// BindIDJSON validates a resource ID before decoding its JSON body.
func BindIDJSON(c *gin.Context, name string, v any) (int64, error) {
	id, err := ParamID(c, name)
	if err != nil {
		return 0, err
	}
	return id, BindJSON(c, v)
}

// BindIDQuery validates a resource ID before decoding its query parameters.
func BindIDQuery(c *gin.Context, name string, v any) (int64, error) {
	id, err := ParamID(c, name)
	if err != nil {
		return 0, err
	}
	return id, BindQuery(c, v)
}

// ParamID parses the positive integer path parameter name.
func ParamID(c *gin.Context, name string) (int64, error) {
	id, err := strconv.ParseInt(c.Param(name), 10, 64)
	if err != nil || id <= 0 {
		return 0, apperr.ErrInvalid.WithMessage("路径参数 " + name + " 必须是正整数")
	}
	return id, nil
}

// UseJSONFieldNames makes validation errors name fields by their JSON or
// form tag, which is what the client sent. Call it once while building the
// HTTP handler.
func UseJSONFieldNames() {
	v, ok := binding.Validator.Engine().(*validator.Validate)
	if !ok {
		return
	}
	v.RegisterTagNameFunc(func(f reflect.StructField) string {
		for _, tag := range []string{"json", "form", "uri"} {
			name, _, _ := strings.Cut(f.Tag.Get(tag), ",")
			if name != "" && name != "-" {
				return name
			}
		}
		return f.Name
	})
}

func bindError(err error) error {
	if err == nil {
		return nil
	}
	if ve, ok := errors.AsType[validator.ValidationErrors](err); ok {
		fields := make([]string, 0, len(ve))
		for _, fe := range ve {
			fields = append(fields, fmt.Sprintf("%s(%s)", fe.Field(), fe.Tag()))
		}
		return fmt.Errorf("bind: %w", apperr.ErrInvalid.WithMessage("参数校验失败: "+strings.Join(fields, ", ")))
	}
	return fmt.Errorf("bind: %w: %w", apperr.ErrInvalid.WithMessage("请求格式不正确"), err)
}
