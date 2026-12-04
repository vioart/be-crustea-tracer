package main

import (
	"log"

	"be-crustea-tracer/internal/config"
	"be-crustea-tracer/internal/database"
	"be-crustea-tracer/internal/handler"
	"be-crustea-tracer/internal/repository"
	"be-crustea-tracer/internal/router"
	"be-crustea-tracer/internal/service"
)

func main() {
	// ============================================
	// CONFIGURATION
	// ============================================

	cfg := config.Load()

	if cfg.JWTSecret == "" {
		log.Fatal("JWT_SECRET is not configured")
	}

	if cfg.Port == "" {
		log.Fatal("PORT is not configured")
	}

	log.Println("Starting Crustea Tracer API...")

	// ============================================
	// DATABASE CONNECTION
	// ============================================

	db, err := database.NewPostgresPool(cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("Failed to connect to PostgreSQL: %v", err)
	}
	defer db.Close()

	log.Println("PostgreSQL connected successfully")

	// ============================================
	// REPOSITORY
	// ============================================

	userRepository := repository.NewUserRepository(db)

	// ============================================
	// SERVICES
	// ============================================

	userService := service.NewUserService(userRepository)

	authService := service.NewAuthService(
		userRepository,
		cfg.JWTSecret,
	)

	// ============================================
	// HANDLERS
	// ============================================

	authHandler := handler.NewAuthHandler(authService)
	userHandler := handler.NewUserHandler(userService)

	handlers := router.Handlers{
		Auth: authHandler,
		User: userHandler,
	}

	// ============================================
	// ROUTER
	// ============================================

	r := router.Setup(
		handlers,
		cfg.JWTSecret,
	)

	// ============================================
	// START SERVER
	// ============================================

	address := ":" + cfg.Port

	log.Printf("Crustea Tracer API running on %s", address)
	log.Println("Health check: http://localhost:" + cfg.Port + "/health")

	if err := r.Run(address); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}
