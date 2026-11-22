package iam

import (
	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
)

// AdminHandler serves user, role, department and post administration.
type AdminHandler struct {
	users       *Users
	roles       *Roles
	departments *Departments
	posts       *Posts
}

// NewAdminHandler returns the administration handler.
func NewAdminHandler(users *Users, roles *Roles, departments *Departments, posts *Posts) *AdminHandler {
	return &AdminHandler{users: users, roles: roles, departments: departments, posts: posts}
}

// Register mounts the administration routes.
func (h *AdminHandler) Register(r gin.IRoutes, z *authz.Guard) {
	r.GET("/users", z.Require(PermUserList), h.listUsers)
	r.GET("/users/:id", z.Require(PermUserQuery), h.getUser)
	r.POST("/users", z.Require(PermUserCreate), h.createUser)
	r.PUT("/users/:id", z.Require(PermUserEdit), h.updateUser)
	r.PUT("/users/:id/status", z.Require(PermUserEdit), h.setUserStatus)
	r.PUT("/users/:id/password", z.Require(PermUserReset), h.resetPassword)
	r.DELETE("/users", z.Require(PermUserRemove), h.deleteUsers)

	r.GET("/roles", z.Require(PermRoleList), h.listRoles)
	r.GET("/roles/options", z.Require(PermUserList), h.roleOptions)
	r.GET("/roles/:id", z.Require(PermRoleQuery), h.getRole)
	r.POST("/roles", z.Require(PermRoleCreate), h.createRole)
	r.PUT("/roles/:id", z.Require(PermRoleEdit), h.updateRole)
	r.PUT("/roles/:id/permissions", z.Require(PermRoleEdit), h.setRolePermissions)
	r.PUT("/roles/:id/status", z.Require(PermRoleEdit), h.setRoleStatus)
	r.DELETE("/roles", z.Require(PermRoleRemove), h.deleteRoles)
	r.GET("/permissions", z.Require(PermPermissionList), h.permissionTree)

	r.GET("/departments", z.Require(PermDepartmentList), h.departmentTree)
	r.POST("/departments", z.Require(PermDepartmentCreate), h.createDepartment)
	r.PUT("/departments/:id", z.Require(PermDepartmentEdit), h.updateDepartment)
	r.DELETE("/departments/:id", z.Require(PermDepartmentRemove), h.deleteDepartment)

	r.GET("/posts", z.Require(PermPostList), h.listPosts)
	r.POST("/posts", z.Require(PermPostCreate), h.createPost)
	r.PUT("/posts/:id", z.Require(PermPostEdit), h.updatePost)
	r.DELETE("/posts", z.Require(PermPostRemove), h.deletePosts)
}

type statusRequest struct {
	Status Status `json:"status" binding:"required,oneof=active disabled"`
}

type passwordRequest struct {
	Password string `json:"password" binding:"required"`
}

func (h *AdminHandler) listUsers(c *gin.Context) {
	var f UserFilter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.users.List(c.Request.Context(), f)
	httpx.Respond(c, res, err)
}

func (h *AdminHandler) getUser(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	v, err := h.users.Get(c.Request.Context(), id)
	httpx.Respond(c, v, err)
}

func (h *AdminHandler) createUser(c *gin.Context) {
	var in NewUser
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	v, err := h.users.Create(c.Request.Context(), auth.Actor(c), in)
	httpx.Respond(c, v, err)
}

func (h *AdminHandler) updateUser(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var in UserInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	v, err := h.users.Update(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, v, err)
}

func (h *AdminHandler) setUserStatus(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var req statusRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.users.SetStatus(c.Request.Context(), auth.Actor(c), id, req.Status))
}

func (h *AdminHandler) resetPassword(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var req passwordRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.users.ResetPassword(c.Request.Context(), auth.Actor(c), id, req.Password))
}

func (h *AdminHandler) deleteUsers(c *gin.Context) {
	var req httpx.IDs
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.users.Delete(c.Request.Context(), auth.Actor(c), req.IDs))
}

func (h *AdminHandler) listRoles(c *gin.Context) {
	var f RoleFilter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.roles.List(c.Request.Context(), f)
	httpx.Respond(c, res, err)
}

func (h *AdminHandler) roleOptions(c *gin.Context) {
	res, err := h.roles.Options(c.Request.Context())
	httpx.Respond(c, res, err)
}

func (h *AdminHandler) getRole(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	v, err := h.roles.Get(c.Request.Context(), id)
	httpx.Respond(c, v, err)
}

func (h *AdminHandler) createRole(c *gin.Context) {
	var in RoleInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	v, err := h.roles.Create(c.Request.Context(), auth.Actor(c), in)
	httpx.Respond(c, v, err)
}

func (h *AdminHandler) updateRole(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var in RoleInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	v, err := h.roles.Update(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, v, err)
}

type rolePermissionsRequest struct {
	Permissions []string `json:"permissions" binding:"required,max=2000"`
}

func (h *AdminHandler) setRolePermissions(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var req rolePermissionsRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.roles.SetPermissions(c.Request.Context(), id, req.Permissions))
}

func (h *AdminHandler) setRoleStatus(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var req statusRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.roles.SetStatus(c.Request.Context(), auth.Actor(c), id, req.Status))
}

func (h *AdminHandler) deleteRoles(c *gin.Context) {
	var req httpx.IDs
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.roles.Delete(c.Request.Context(), req.IDs))
}

func (h *AdminHandler) permissionTree(c *gin.Context) {
	tree, err := h.roles.PermissionTree(c.Request.Context())
	httpx.Respond(c, tree, err)
}

func (h *AdminHandler) departmentTree(c *gin.Context) {
	tree, err := h.departments.Tree(c.Request.Context())
	httpx.Respond(c, tree, err)
}

func (h *AdminHandler) createDepartment(c *gin.Context) {
	var in DepartmentInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	d, err := h.departments.Create(c.Request.Context(), auth.Actor(c), in)
	httpx.Respond(c, gin.H{"id": d.ID}, err)
}

func (h *AdminHandler) updateDepartment(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var in DepartmentInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.departments.Update(c.Request.Context(), auth.Actor(c), id, in))
}

func (h *AdminHandler) deleteDepartment(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.departments.Delete(c.Request.Context(), id))
}

func (h *AdminHandler) listPosts(c *gin.Context) {
	var f PostFilter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.posts.List(c.Request.Context(), f)
	httpx.Respond(c, res, err)
}

func (h *AdminHandler) createPost(c *gin.Context) {
	var in PostInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	p, err := h.posts.Create(c.Request.Context(), auth.Actor(c), in)
	httpx.Respond(c, p, err)
}

func (h *AdminHandler) updatePost(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var in PostInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.posts.Update(c.Request.Context(), auth.Actor(c), id, in))
}

func (h *AdminHandler) deletePosts(c *gin.Context) {
	var req httpx.IDs
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.posts.Delete(c.Request.Context(), req.IDs))
}
