
-- ============================================
-- Crustea Tracer Database Initialization
-- Migration: 000001_init.up.sql
-- ============================================

-- ============================================
-- USERS
-- ============================================

CREATE TABLE users (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    name VARCHAR(100) NOT NULL,
    email VARCHAR(255) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,

    -- Role:
    -- super_admin : Administrator utama sistem
    -- admin       : Administrator sistem
    -- mitra       : Pengguna dari mitra kerja sama Crustea
    role VARCHAR(30) NOT NULL DEFAULT 'mitra',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================
-- INDEXES
-- ============================================

CREATE INDEX idx_users_role
    ON users(role);

CREATE INDEX idx_users_created_at
    ON users(created_at);
