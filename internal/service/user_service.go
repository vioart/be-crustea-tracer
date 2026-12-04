package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"be-crustea-tracer/internal/model"
	"be-crustea-tracer/internal/repository"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

// ============================================
// ERRORS
// ============================================

var (
	ErrUserNotFound           = errors.New("user not found")
	ErrInvalidUser            = errors.New("invalid user data")
	ErrEmailExists            = errors.New("email already exists")
	ErrInvalidCurrentPassword = errors.New("current password is incorrect")
	ErrPasswordUnchanged      = errors.New("new password must differ from current password")
)

// ============================================
// USER ROLES
// ============================================

const (
	RoleSuperAdmin = "super_admin"
	RoleAdmin      = "admin"
	RoleMitra      = "mitra"
)

func isValidUserRole(role string) bool {
	switch role {
	case RoleSuperAdmin, RoleAdmin, RoleMitra:
		return true
	default:
		return false
	}
}

// ============================================
// INTERFACE
// ============================================

type UserService interface {
	GetAll(ctx context.Context) ([]model.User, error)
	GetByID(ctx context.Context, id int64) (*model.User, error)
	Create(ctx context.Context, user *model.User) error
	Update(ctx context.Context, user *model.User) error
	ChangePassword(
		ctx context.Context,
		id int64,
		currentPassword string,
		newPassword string,
	) error
	Delete(ctx context.Context, id int64) error
}

// ============================================
// SERVICE
// ============================================

type userService struct {
	userRepository repository.UserRepository
}

func NewUserService(
	userRepository repository.UserRepository,
) UserService {
	return &userService{
		userRepository: userRepository,
	}
}

// ============================================
// GET ALL USERS
// ============================================

func (s *userService) GetAll(
	ctx context.Context,
) ([]model.User, error) {
	users, err := s.userRepository.GetAll(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get users: %w", err)
	}

	return users, nil
}

// ============================================
// GET USER BY ID
// ============================================

func (s *userService) GetByID(
	ctx context.Context,
	id int64,
) (*model.User, error) {
	if id <= 0 {
		return nil, ErrUserNotFound
	}

	user, err := s.userRepository.GetByID(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}

		return nil, fmt.Errorf("failed to get user: %w", err)
	}

	return user, nil
}

// ============================================
// CREATE USER
// ============================================

func (s *userService) Create(
	ctx context.Context,
	user *model.User,
) error {
	if user == nil {
		return ErrInvalidUser
	}

	user.Name = strings.TrimSpace(user.Name)
	user.Email = strings.ToLower(strings.TrimSpace(user.Email))

	if user.Name == "" {
		return fmt.Errorf("%w: name is required", ErrInvalidUser)
	}

	if len(user.Name) > 100 {
		return fmt.Errorf("%w: name must not exceed 100 characters", ErrInvalidUser)
	}

	if user.Email == "" {
		return fmt.Errorf("%w: email is required", ErrInvalidUser)
	}

	if len(user.Email) > 255 {
		return fmt.Errorf("%w: email must not exceed 255 characters", ErrInvalidUser)
	}

	if strings.TrimSpace(user.Password) == "" {
		return fmt.Errorf("%w: password is required", ErrInvalidUser)
	}

	if len(user.Password) < 8 {
		return fmt.Errorf("%w: password must be at least 8 characters", ErrInvalidUser)
	}

	// bcrypt hanya mendukung password maksimal 72 byte.
	if len([]byte(user.Password)) > 72 {
		return fmt.Errorf("%w: password must not exceed 72 bytes", ErrInvalidUser)
	}

	// Default role adalah mitra.
	if strings.TrimSpace(user.Role) == "" {
		user.Role = RoleMitra
	}

	if !isValidUserRole(user.Role) {
		return fmt.Errorf("%w: invalid user role", ErrInvalidUser)
	}

	// Periksa email yang sudah terdaftar.
	existingUser, err := s.userRepository.GetByEmail(
		ctx,
		user.Email,
	)

	if err == nil && existingUser != nil {
		return ErrEmailExists
	}

	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("failed to check user email: %w", err)
	}

	// Hash password sebelum disimpan.
	hashedPassword, err := bcrypt.GenerateFromPassword(
		[]byte(user.Password),
		bcrypt.DefaultCost,
	)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	user.Password = string(hashedPassword)

	if err := s.userRepository.Create(ctx, user); err != nil {
		return fmt.Errorf("failed to create user: %w", err)
	}

	// Jangan menyimpan hash password di object response.
	user.Password = ""

	return nil
}

// ============================================
// UPDATE USER
// ============================================

func (s *userService) Update(
	ctx context.Context,
	user *model.User,
) error {
	if user == nil || user.ID <= 0 {
		return ErrInvalidUser
	}

	user.Name = strings.TrimSpace(user.Name)
	user.Email = strings.ToLower(strings.TrimSpace(user.Email))

	if user.Name == "" {
		return fmt.Errorf("%w: name is required", ErrInvalidUser)
	}

	if len(user.Name) > 100 {
		return fmt.Errorf("%w: name must not exceed 100 characters", ErrInvalidUser)
	}

	if user.Email == "" {
		return fmt.Errorf("%w: email is required", ErrInvalidUser)
	}

	if len(user.Email) > 255 {
		return fmt.Errorf("%w: email must not exceed 255 characters", ErrInvalidUser)
	}

	// Pastikan user tersedia.
	existingUser, err := s.userRepository.GetByID(
		ctx,
		user.ID,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}

		return fmt.Errorf("failed to get existing user: %w", err)
	}

	// Jika role tidak dikirim, pertahankan role sebelumnya.
	if strings.TrimSpace(user.Role) == "" {
		user.Role = existingUser.Role
	}

	if !isValidUserRole(user.Role) {
		return fmt.Errorf("%w: invalid user role", ErrInvalidUser)
	}

	// Periksa apakah email digunakan user lain.
	emailUser, err := s.userRepository.GetByEmail(
		ctx,
		user.Email,
	)

	if err == nil && emailUser != nil {
		if emailUser.ID != user.ID {
			return ErrEmailExists
		}
	}

	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("failed to check user email: %w", err)
	}

	// Password kosong berarti mempertahankan hash lama.
	if strings.TrimSpace(user.Password) != "" {
		if len(user.Password) < 8 {
			return fmt.Errorf("%w: password must be at least 8 characters", ErrInvalidUser)
		}

		if len([]byte(user.Password)) > 72 {
			return fmt.Errorf("%w: password must not exceed 72 bytes", ErrInvalidUser)
		}

		hashedPassword, err := bcrypt.GenerateFromPassword(
			[]byte(user.Password),
			bcrypt.DefaultCost,
		)
		if err != nil {
			return fmt.Errorf("failed to hash password: %w", err)
		}

		user.Password = string(hashedPassword)
	} else {
		user.Password = ""
	}

	if err := s.userRepository.Update(ctx, user); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}

		return fmt.Errorf("failed to update user: %w", err)
	}

	user.Password = ""

	return nil
}

// ============================================
// CHANGE PASSWORD
// ============================================

// ChangePassword mengganti password pengguna yang sedang login.
// Password lama harus valid sebelum password baru disimpan.

func (s *userService) ChangePassword(
	ctx context.Context,
	id int64,
	currentPassword string,
	newPassword string,
) error {
	if id <= 0 {
		return ErrUserNotFound
	}

	if strings.TrimSpace(currentPassword) == "" ||
		strings.TrimSpace(newPassword) == "" {
		return fmt.Errorf(
			"%w: current and new password are required",
			ErrInvalidUser,
		)
	}

	if len(newPassword) < 8 {
		return fmt.Errorf(
			"%w: new password must be at least 8 characters",
			ErrInvalidUser,
		)
	}

	if len([]byte(newPassword)) > 72 {
		return fmt.Errorf(
			"%w: new password must not exceed 72 bytes",
			ErrInvalidUser,
		)
	}

	// Ambil user beserta hash password untuk verifikasi.
	user, err := s.userRepository.GetByID(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}

		return fmt.Errorf("failed to get user: %w", err)
	}

	// Pastikan hash password tersedia.
	if user.Password == "" {
		return fmt.Errorf("password hash is unavailable")
	}

	// Verifikasi password lama.
	if err := bcrypt.CompareHashAndPassword(
		[]byte(user.Password),
		[]byte(currentPassword),
	); err != nil {
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return ErrInvalidCurrentPassword
		}

		return fmt.Errorf("failed to verify current password: %w", err)
	}

	// Pastikan password baru berbeda dari password lama.
	if err := bcrypt.CompareHashAndPassword(
		[]byte(user.Password),
		[]byte(newPassword),
	); err == nil {
		return ErrPasswordUnchanged
	} else if !errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return fmt.Errorf("failed to verify new password: %w", err)
	}

	// Hash password baru.
	hashedPassword, err := bcrypt.GenerateFromPassword(
		[]byte(newPassword),
		bcrypt.DefaultCost,
	)
	if err != nil {
		return fmt.Errorf("failed to hash new password: %w", err)
	}

	// Update hanya kolom password.
	if err := s.userRepository.UpdatePassword(
		ctx,
		id,
		string(hashedPassword),
	); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}

		return fmt.Errorf("failed to update password: %w", err)
	}

	return nil
}

// ============================================
// DELETE USER
// ============================================

func (s *userService) Delete(
	ctx context.Context,
	id int64,
) error {
	if id <= 0 {
		return ErrUserNotFound
	}

	if err := s.userRepository.Delete(ctx, id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}

		return fmt.Errorf("failed to delete user: %w", err)
	}

	return nil
}
