package handler

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"be-crustea-tracer/internal/middleware"
	"be-crustea-tracer/internal/model"
	"be-crustea-tracer/internal/service"

	"github.com/gin-gonic/gin"
)

type UserHandler struct {
	userService service.UserService
}

func NewUserHandler(userService service.UserService) *UserHandler {
	return &UserHandler{
		userService: userService,
	}
}

// ============================================
// REQUEST STRUCTS
// ============================================

type createUserRequest struct {
	Name     string `json:"name" binding:"required,max=100"`
	Email    string `json:"email" binding:"required,email,max=255"`
	Password string `json:"password" binding:"required,min=8,max=72"`
	Role     string `json:"role" binding:"omitempty,max=30"`
}

type updateUserRequest struct {
	Name     string `json:"name" binding:"required,max=100"`
	Email    string `json:"email" binding:"required,email,max=255"`
	Password string `json:"password" binding:"omitempty,min=8,max=72"`
	Role     string `json:"role" binding:"omitempty,max=30"`
}

type updateMyAccountRequest struct {
	Name  string `json:"name" binding:"required,max=100"`
	Email string `json:"email" binding:"required,email,max=255"`
}

type changeMyPasswordRequest struct {
	CurrentPassword string `json:"current_password" binding:"required"`
	NewPassword     string `json:"new_password" binding:"required,min=8,max=72"`
}

// ============================================
// USER ROLE
// ============================================

const (
	RoleSuperAdmin = "super_admin"
	RoleAdmin      = "admin"
	RoleMitra      = "mitra"
)

func isValidRole(role string) bool {
	switch role {
	case RoleSuperAdmin, RoleAdmin, RoleMitra:
		return true
	default:
		return false
	}
}

// ============================================
// ADMIN: USERS
// ============================================

// GET /api/admin/users
func (h *UserHandler) GetAll(c *gin.Context) {
	users, err := h.userService.GetAll(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"message": "failed to get users",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data": users,
	})
}

// GET /api/admin/users/:id
func (h *UserHandler) GetByID(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"message": "invalid user id",
		})
		return
	}

	user, err := h.userService.GetByID(
		c.Request.Context(),
		id,
	)
	if err != nil {
		h.respondUserError(c, err, "failed to get user")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data": user,
	})
}

// POST /api/admin/users
func (h *UserHandler) Create(c *gin.Context) {
	var req createUserRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"message": "invalid request",
			"error":   err.Error(),
		})
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	req.Role = strings.TrimSpace(req.Role)

	if req.Name == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"message": "name is required",
		})
		return
	}

	// Default role untuk user baru adalah mitra.
	if req.Role == "" {
		req.Role = RoleMitra
	}

	if !isValidRole(req.Role) {
		c.JSON(http.StatusBadRequest, gin.H{
			"message": "invalid user role",
		})
		return
	}

	// Hanya super_admin yang boleh membuat akun super_admin.
	actorRole, _ := middleware.GetUserRole(c)

	if req.Role == RoleSuperAdmin && actorRole != RoleSuperAdmin {
		c.JSON(http.StatusForbidden, gin.H{
			"message": "only super admin can assign super_admin role",
		})
		return
	}

	// Admin tidak boleh membuat akun admin.
	if req.Role == RoleAdmin && actorRole != RoleSuperAdmin {
		c.JSON(http.StatusForbidden, gin.H{
			"message": "only super admin can assign admin role",
		})
		return
	}

	user := model.User{
		Name:     req.Name,
		Email:    req.Email,
		Password: req.Password,
		Role:     req.Role,
	}

	if err := h.userService.Create(
		c.Request.Context(),
		&user,
	); err != nil {
		h.respondUserError(c, err, "failed to create user")
		return
	}

	user.Password = ""

	c.JSON(http.StatusCreated, gin.H{
		"message": "user created successfully",
		"data":    user,
	})
}

// PUT /api/admin/users/:id
func (h *UserHandler) Update(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"message": "invalid user id",
		})
		return
	}

	var req updateUserRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"message": "invalid request",
			"error":   err.Error(),
		})
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	req.Role = strings.TrimSpace(req.Role)

	if req.Name == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"message": "name is required",
		})
		return
	}

	existingUser, err := h.userService.GetByID(
		c.Request.Context(),
		id,
	)
	if err != nil {
		h.respondUserError(c, err, "failed to get user")
		return
	}

	// Jika role tidak dikirim, pertahankan role sebelumnya.
	newRole := existingUser.Role

	if req.Role != "" {
		newRole = req.Role
	}

	if !isValidRole(newRole) {
		c.JSON(http.StatusBadRequest, gin.H{
			"message": "invalid user role",
		})
		return
	}

	actorRole, _ := middleware.GetUserRole(c)

	// Hanya super_admin yang boleh memberikan role super_admin.
	if newRole == RoleSuperAdmin && actorRole != RoleSuperAdmin {
		c.JSON(http.StatusForbidden, gin.H{
			"message": "only super admin can assign super_admin role",
		})
		return
	}

	// Hanya super_admin yang boleh memberikan role admin.
	if newRole == RoleAdmin && actorRole != RoleSuperAdmin {
		c.JSON(http.StatusForbidden, gin.H{
			"message": "only super admin can assign admin role",
		})
		return
	}

	user := model.User{
		ID:       id,
		Name:     req.Name,
		Email:    req.Email,
		Password: req.Password,
		Role:     newRole,
	}

	if err := h.userService.Update(
		c.Request.Context(),
		&user,
	); err != nil {
		h.respondUserError(c, err, "failed to update user")
		return
	}

	user.Password = ""

	c.JSON(http.StatusOK, gin.H{
		"message": "user updated successfully",
		"data":    user,
	})
}

// DELETE /api/admin/users/:id
func (h *UserHandler) Delete(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"message": "invalid user id",
		})
		return
	}

	currentUserID, ok := middleware.GetUserID(c)
	if ok && currentUserID == id {
		c.JSON(http.StatusBadRequest, gin.H{
			"message": "you cannot delete your own account",
		})
		return
	}

	_, err = h.userService.GetByID(
		c.Request.Context(),
		id,
	)
	if err != nil {
		h.respondUserError(c, err, "failed to get user")
		return
	}

	if err := h.userService.Delete(
		c.Request.Context(),
		id,
	); err != nil {
		h.respondUserError(c, err, "failed to delete user")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "user deleted successfully",
	})
}

// ============================================
// ACCOUNT SETTINGS
// ============================================

// GET /api/account/me
func (h *UserHandler) GetMyAccount(c *gin.Context) {
	userID, ok := middleware.GetUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{
			"message": "invalid user id",
		})
		return
	}

	user, err := h.userService.GetByID(
		c.Request.Context(),
		userID,
	)
	if err != nil {
		h.respondUserError(c, err, "failed to get account")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data": user,
	})
}

// PUT /api/account/me
// Request: application/json
// Fields: name, email
func (h *UserHandler) UpdateMyAccount(c *gin.Context) {
	userID, ok := middleware.GetUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{
			"message": "invalid user id",
		})
		return
	}

	var req updateMyAccountRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"message": "invalid request",
			"error":   err.Error(),
		})
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))

	if req.Name == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"message": "name is required",
		})
		return
	}

	existingUser, err := h.userService.GetByID(
		c.Request.Context(),
		userID,
	)
	if err != nil {
		h.respondUserError(c, err, "failed to get account")
		return
	}

	// Role dan password tidak boleh diubah melalui endpoint ini.
	user := model.User{
		ID:       userID,
		Name:     req.Name,
		Email:    req.Email,
		Password: "",
		Role:     existingUser.Role,
	}

	if err := h.userService.Update(
		c.Request.Context(),
		&user,
	); err != nil {
		h.respondUserError(c, err, "failed to update account")
		return
	}

	user.Password = ""

	c.JSON(http.StatusOK, gin.H{
		"message": "account updated successfully",
		"data":    user,
	})
}

// ============================================
// CHANGE PASSWORD
// ============================================

// PUT /api/account/me/password
func (h *UserHandler) ChangeMyPassword(c *gin.Context) {
	userID, ok := middleware.GetUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{
			"message": "invalid user id",
		})
		return
	}

	var req changeMyPasswordRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"message": "invalid password request",
			"error":   err.Error(),
		})
		return
	}

	err := h.userService.ChangePassword(
		c.Request.Context(),
		userID,
		req.CurrentPassword,
		req.NewPassword,
	)

	if err != nil {
		switch {
		case errors.Is(err, service.ErrUserNotFound):
			c.JSON(http.StatusNotFound, gin.H{
				"message": "user not found",
			})

		case errors.Is(err, service.ErrInvalidCurrentPassword):
			c.JSON(http.StatusUnprocessableEntity, gin.H{
				"message": "current password is incorrect",
			})

		case errors.Is(err, service.ErrPasswordUnchanged):
			c.JSON(http.StatusBadRequest, gin.H{
				"message": "new password must differ from current password",
			})

		case errors.Is(err, service.ErrInvalidUser):
			c.JSON(http.StatusBadRequest, gin.H{
				"message": err.Error(),
			})

		default:
			c.JSON(http.StatusInternalServerError, gin.H{
				"message": "failed to change password",
			})
		}

		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "password updated successfully",
	})
}

// ============================================
// HELPERS
// ============================================

func (h *UserHandler) respondUserError(
	c *gin.Context,
	err error,
	fallbackMessage string,
) {
	switch {
	case errors.Is(err, service.ErrUserNotFound):
		c.JSON(http.StatusNotFound, gin.H{
			"message": "user not found",
		})

	case errors.Is(err, service.ErrInvalidUser):
		c.JSON(http.StatusBadRequest, gin.H{
			"message": err.Error(),
		})

	case errors.Is(err, service.ErrEmailExists):
		c.JSON(http.StatusConflict, gin.H{
			"message": "email already exists",
		})

	default:
		c.JSON(http.StatusInternalServerError, gin.H{
			"message": fallbackMessage,
		})
	}
}
