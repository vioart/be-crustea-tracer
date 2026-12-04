package router

import (
	"net/http"

	"be-crustea-tracer/internal/handler"
	"be-crustea-tracer/internal/middleware"

	"github.com/gin-gonic/gin"
)

// ============================================
// HANDLERS
// ============================================

type Handlers struct {
	Auth *handler.AuthHandler
	User *handler.UserHandler
}

// ============================================
// ROUTER SETUP
// ============================================

func Setup(h Handlers, jwtSecret string) *gin.Engine {
	r := gin.Default()

	// ============================================
	// MIDDLEWARE
	// ============================================

	// CORS harus terpasang secara global
	// sebelum seluruh route API.
	r.Use(middleware.CORS())

	// ============================================
	// HEALTH CHECK
	// ============================================

	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"status":  "ok",
			"message": "Crustea Tracer API is running",
		})
	})

	// ============================================
	// API
	// ============================================

	api := r.Group("/api")

	// ============================================
	// AUTHENTICATION
	// ============================================

	auth := api.Group("/auth")
	{
		// Public endpoints
		auth.POST("/register", h.Auth.Register)
		auth.POST("/login", h.Auth.Login)

		// Authenticated endpoints
		auth.GET(
			"/me",
			middleware.AuthRequired(jwtSecret),
			h.Auth.Me,
		)
	}

	// ============================================
	// PROTECTED ROUTES
	// ============================================

	protected := api.Group("")
	protected.Use(middleware.AuthRequired(jwtSecret))

	// ============================================
	// ADMIN: USER MANAGEMENT
	// ============================================

	admin := protected.Group("/admin")

	admin.Use(
		middleware.RequireRoles(
			"super_admin",
			"admin",
		),
	)

	{
		admin.GET("/users", h.User.GetAll)
		admin.GET("/users/:id", h.User.GetByID)

		admin.POST("/users", h.User.Create)
		admin.PUT("/users/:id", h.User.Update)
		admin.DELETE("/users/:id", h.User.Delete)
	}

	// ============================================
	// ACCOUNT SETTINGS
	// ============================================

	account := protected.Group("/account")
	{
		// Get authenticated user's profile
		account.GET("/me", h.User.GetMyAccount)

		// Update authenticated user's profile
		account.PUT("/me", h.User.UpdateMyAccount)

		// Change authenticated user's password
		account.PUT("/me/password", h.User.ChangeMyPassword)
	}

	return r
}
