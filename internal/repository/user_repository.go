package repository

import (
	"context"
	"errors"
	"fmt"

	"be-crustea-tracer/internal/model"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type UserRepository interface {
	GetAll(ctx context.Context) ([]model.User, error)
	GetByID(ctx context.Context, id int64) (*model.User, error)
	GetByEmail(ctx context.Context, email string) (*model.User, error)
	Create(ctx context.Context, user *model.User) error
	Update(ctx context.Context, user *model.User) error
	UpdatePassword(
		ctx context.Context,
		id int64,
		hashedPassword string,
	) error
	Delete(ctx context.Context, id int64) error
}

type postgresUserRepository struct {
	db *pgxpool.Pool
}

func NewUserRepository(db *pgxpool.Pool) UserRepository {
	return &postgresUserRepository{
		db: db,
	}
}

// ============================================
// GET ALL USERS
// ============================================

func (r *postgresUserRepository) GetAll(
	ctx context.Context,
) ([]model.User, error) {
	const query = `
		SELECT
			id,
			name,
			email,
			role,
			created_at,
			updated_at
		FROM users
		ORDER BY id ASC
	`

	rows, err := r.db.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to query users: %w", err)
	}
	defer rows.Close()

	users := make([]model.User, 0)

	for rows.Next() {
		var user model.User

		if err := rows.Scan(
			&user.ID,
			&user.Name,
			&user.Email,
			&user.Role,
			&user.CreatedAt,
			&user.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan user: %w", err)
		}

		users = append(users, user)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate user rows: %w", err)
	}

	return users, nil
}

// ============================================
// GET USER BY ID
// ============================================

func (r *postgresUserRepository) GetByID(
	ctx context.Context,
	id int64,
) (*model.User, error) {
	const query = `
		SELECT
			id,
			name,
			email,
			password,
			role,
			created_at,
			updated_at
		FROM users
		WHERE id = $1
	`

	var user model.User

	err := r.db.QueryRow(
		ctx,
		query,
		id,
	).Scan(
		&user.ID,
		&user.Name,
		&user.Email,
		&user.Password,
		&user.Role,
		&user.CreatedAt,
		&user.UpdatedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, pgx.ErrNoRows
		}

		return nil, fmt.Errorf("failed to get user by id: %w", err)
	}

	return &user, nil
}

// ============================================
// GET USER BY EMAIL
// ============================================

func (r *postgresUserRepository) GetByEmail(
	ctx context.Context,
	email string,
) (*model.User, error) {
	const query = `
		SELECT
			id,
			name,
			email,
			password,
			role,
			created_at,
			updated_at
		FROM users
		WHERE email = $1
	`

	var user model.User

	err := r.db.QueryRow(
		ctx,
		query,
		email,
	).Scan(
		&user.ID,
		&user.Name,
		&user.Email,
		&user.Password,
		&user.Role,
		&user.CreatedAt,
		&user.UpdatedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, pgx.ErrNoRows
		}

		return nil, fmt.Errorf("failed to get user by email: %w", err)
	}

	return &user, nil
}

// ============================================
// CREATE USER
// ============================================

func (r *postgresUserRepository) Create(
	ctx context.Context,
	user *model.User,
) error {
	const query = `
		INSERT INTO users (
			name,
			email,
			password,
			role
		)
		VALUES (
			$1,
			$2,
			$3,
			COALESCE(NULLIF($4, ''), 'mitra')
		)
		RETURNING
			id,
			role,
			created_at,
			updated_at
	`

	err := r.db.QueryRow(
		ctx,
		query,
		user.Name,
		user.Email,
		user.Password,
		user.Role,
	).Scan(
		&user.ID,
		&user.Role,
		&user.CreatedAt,
		&user.UpdatedAt,
	)

	if err != nil {
		return fmt.Errorf("failed to create user: %w", err)
	}

	return nil
}

// ============================================
// UPDATE USER
// ============================================

func (r *postgresUserRepository) Update(
	ctx context.Context,
	user *model.User,
) error {
	const query = `
		UPDATE users
		SET
			name = $1,
			email = $2,
			password = CASE
				WHEN $3 = '' THEN password
				ELSE $3
			END,
			role = COALESCE(NULLIF($4, ''), role),
			updated_at = NOW()
		WHERE id = $5
		RETURNING
			role,
			updated_at
	`

	err := r.db.QueryRow(
		ctx,
		query,
		user.Name,
		user.Email,
		user.Password,
		user.Role,
		user.ID,
	).Scan(
		&user.Role,
		&user.UpdatedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return pgx.ErrNoRows
		}

		return fmt.Errorf("failed to update user: %w", err)
	}

	return nil
}

// ============================================
// UPDATE PASSWORD
// ============================================

// UpdatePassword hanya memperbarui hash password
// dan updated_at. Field profil lain tidak diubah.

func (r *postgresUserRepository) UpdatePassword(
	ctx context.Context,
	id int64,
	hashedPassword string,
) error {
	const query = `
		UPDATE users
		SET
			password = $1,
			updated_at = NOW()
		WHERE id = $2
	`

	result, err := r.db.Exec(
		ctx,
		query,
		hashedPassword,
		id,
	)

	if err != nil {
		return fmt.Errorf("failed to update password: %w", err)
	}

	if result.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}

	return nil
}

// ============================================
// DELETE USER
// ============================================

func (r *postgresUserRepository) Delete(
	ctx context.Context,
	id int64,
) error {
	const query = `
		DELETE FROM users
		WHERE id = $1
	`

	result, err := r.db.Exec(
		ctx,
		query,
		id,
	)

	if err != nil {
		return fmt.Errorf("failed to delete user: %w", err)
	}

	if result.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}

	return nil
}
