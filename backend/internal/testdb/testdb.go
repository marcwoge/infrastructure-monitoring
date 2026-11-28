// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package testdb provides a fresh, migrated PostgreSQL database per test.
// Tests are skipped unless IRONWATCH_TEST_DATABASE_URL points to a server where
// the user may create databases, e.g.
//
//	postgres://postgres:test@localhost:5432/postgres?sslmode=disable
package testdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"ironwatch/internal/store"
)

func New(t *testing.T) *store.Store {
	t.Helper()
	st, _ := NewWithURL(t)
	return st
}

// NewWithURL also returns the connection URL of the test database, for tests that
// prepare rows the store API cannot write (e.g. data of older versions).
func NewWithURL(t *testing.T) (*store.Store, string) {
	t.Helper()
	base := os.Getenv("IRONWATCH_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("IRONWATCH_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "ironwatch_test_" + hex.EncodeToString(b)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(base)
	u.Path = "/" + name
	st, err := store.Open(ctx, u.String(), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		st.Close()
		_, _ = admin.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
		_ = admin.Close(ctx)
	})
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil { // must be idempotent
		t.Fatal(err)
	}
	return st, u.String()
}

// Exec runs SQL on the test database at dbURL.
func Exec(t *testing.T, dbURL, sql string, args ...any) {
	t.Helper()
	ctx := context.Background()
	c, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}
