// Package postgresstore keeps gobrowserlogin's login attempts and sessions in
// PostgreSQL, through database/sql and whichever driver the application
// already uses.
//
// The tables are Schema, which the application applies through its own
// migrations. New checks they are there, so a database missing them fails at
// startup rather than at the first login.
package postgresstore

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/datapointchris/gobrowserlogin"
)

// Schema creates the two tables a Store reads and writes.
//
//go:embed schema.sql
var Schema string

// table names one of Schema's tables and the columns a Store reads and writes
// in it. New's probe and every statement build their column lists from it, so
// a column added here is checked at startup, written and read together.
type table struct {
	name string
	key  string
	// columns follow key, in the order the statements bind and scan them.
	columns []string
}

var (
	loginAttempts = table{
		name:    "browser_login_attempts",
		key:     "state_sha256",
		columns: []string{"nonce", "code_verifier", "return_to", "expires_at"},
	}
	sessions = table{
		name:    "browser_sessions",
		key:     "cookie_sha256",
		columns: []string{"identity", "created_at", "seen_at", "expires_at"},
	}
)

// read lists the columns after the key, in the order a Scan takes them.
func (t table) read() string {
	return strings.Join(t.columns, ", ")
}

// probe selects every column and no row, so it fails where one is missing.
func (t table) probe() string {
	return "SELECT " + t.key + ", " + t.read() + " FROM " + t.name + " WHERE false"
}

// insert writes one row, with the key as $1 and the columns after it.
func (t table) insert() string {
	placeholders := make([]string, 1+len(t.columns))
	for i := range placeholders {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
	}
	return "INSERT INTO " + t.name + " (" + t.key + ", " + t.read() + ") VALUES (" + strings.Join(placeholders, ", ") + ")"
}

// The statements a Store runs, each built once from its table.
var (
	insertLoginAttempt = loginAttempts.insert()
	takeLoginAttempt   = "DELETE FROM " + loginAttempts.name + " WHERE " + loginAttempts.key + " = $1 RETURNING " + loginAttempts.read()
	insertSession      = sessions.insert()
	loadSession        = "SELECT " + sessions.read() + " FROM " + sessions.name + " WHERE " + sessions.key + " = $1"
	touchSession       = "UPDATE " + sessions.name + " SET seen_at = $2, expires_at = $3 WHERE " + sessions.key + " = $1"
	deleteSession      = "DELETE FROM " + sessions.name + " WHERE " + sessions.key + " = $1"
)

// Store is a gobrowserlogin.Store in PostgreSQL.
type Store struct {
	db *sql.DB
}

var _ gobrowserlogin.Store = (*Store)(nil)

// New returns a Store over db, after checking that Schema's tables and columns
// are there. db reaches PostgreSQL through any database/sql driver: pgx's
// stdlib.OpenDBFromPool shares an application's pgxpool.
func New(ctx context.Context, db *sql.DB) (*Store, error) {
	for _, probe := range []string{loginAttempts.probe(), sessions.probe()} {
		_, err := db.ExecContext(ctx, probe)
		switch {
		case err == nil:
		case schemaMissing(err):
			return nil, fmt.Errorf("postgresstore: the database lacks postgresstore.Schema's tables, which the application's migrations create: %w", err)
		default:
			return nil, fmt.Errorf("postgresstore: could not probe the tables: %w", err)
		}
	}
	return &Store{db: db}, nil
}

// schemaMissing reports whether err is PostgreSQL answering that a table or
// column does not exist: SQLSTATE 42P01 undefined_table or 42703
// undefined_column. Any other failure, such as an unreachable server or a
// refused login, says nothing about the schema. Both pgx and lib/pq errors
// carry a SQLState method, so reading it imports no driver.
func schemaMissing(err error) bool {
	var coded interface{ SQLState() string }
	if !errors.As(err, &coded) {
		return false
	}
	switch coded.SQLState() {
	case "42P01", "42703":
		return true
	}
	return false
}

// SaveLoginAttempt implements gobrowserlogin.Store.
func (s *Store) SaveLoginAttempt(ctx context.Context, key gobrowserlogin.Key, attempt gobrowserlogin.LoginAttempt) error {
	_, err := s.db.ExecContext(ctx, insertLoginAttempt,
		key[:], attempt.Nonce, attempt.CodeVerifier, attempt.ReturnTo, attempt.ExpiresAt)
	if err != nil {
		return fmt.Errorf("postgresstore: save a login attempt: %w", err)
	}
	return nil
}

// TakeLoginAttempt implements gobrowserlogin.Store. The row is deleted by the
// statement that returns it, so two callbacks racing on one attempt cannot
// both read it.
func (s *Store) TakeLoginAttempt(ctx context.Context, key gobrowserlogin.Key) (gobrowserlogin.LoginAttempt, error) {
	var attempt gobrowserlogin.LoginAttempt
	err := s.db.QueryRowContext(ctx, takeLoginAttempt,
		key[:]).Scan(&attempt.Nonce, &attempt.CodeVerifier, &attempt.ReturnTo, &attempt.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return gobrowserlogin.LoginAttempt{}, gobrowserlogin.ErrNotFound
	}
	if err != nil {
		return gobrowserlogin.LoginAttempt{}, fmt.Errorf("postgresstore: take a login attempt: %w", err)
	}
	return attempt, nil
}

// SaveSession implements gobrowserlogin.Store.
func (s *Store) SaveSession(ctx context.Context, key gobrowserlogin.Key, session gobrowserlogin.Session) error {
	identity, err := json.Marshal(session.Identity)
	if err != nil {
		return fmt.Errorf("postgresstore: encode an identity: %w", err)
	}
	_, err = s.db.ExecContext(ctx, insertSession,
		key[:], string(identity), session.CreatedAt, session.SeenAt, session.ExpiresAt)
	if err != nil {
		return fmt.Errorf("postgresstore: save a session: %w", err)
	}
	return nil
}

// LoadSession implements gobrowserlogin.Store.
func (s *Store) LoadSession(ctx context.Context, key gobrowserlogin.Key) (gobrowserlogin.Session, error) {
	var (
		session  gobrowserlogin.Session
		identity []byte
	)
	err := s.db.QueryRowContext(ctx, loadSession,
		key[:]).Scan(&identity, &session.CreatedAt, &session.SeenAt, &session.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return gobrowserlogin.Session{}, gobrowserlogin.ErrNotFound
	}
	if err != nil {
		return gobrowserlogin.Session{}, fmt.Errorf("postgresstore: load a session: %w", err)
	}
	if err := json.Unmarshal(identity, &session.Identity); err != nil {
		return gobrowserlogin.Session{}, fmt.Errorf("postgresstore: decode a session's identity: %w", err)
	}
	return session, nil
}

// TouchSession implements gobrowserlogin.Store.
func (s *Store) TouchSession(ctx context.Context, key gobrowserlogin.Key, seenAt, expiresAt time.Time) error {
	_, err := s.db.ExecContext(ctx, touchSession, key[:], seenAt, expiresAt)
	if err != nil {
		return fmt.Errorf("postgresstore: touch a session: %w", err)
	}
	return nil
}

// DeleteSession implements gobrowserlogin.Store.
func (s *Store) DeleteSession(ctx context.Context, key gobrowserlogin.Key) error {
	if _, err := s.db.ExecContext(ctx, deleteSession, key[:]); err != nil {
		return fmt.Errorf("postgresstore: delete a session: %w", err)
	}
	return nil
}

// DeleteExpired implements gobrowserlogin.Store.
func (s *Store) DeleteExpired(ctx context.Context, now time.Time) error {
	for _, t := range []table{loginAttempts, sessions} {
		if _, err := s.db.ExecContext(ctx, "DELETE FROM "+t.name+" WHERE expires_at <= $1", now); err != nil {
			return fmt.Errorf("postgresstore: delete expired rows: %w", err)
		}
	}
	return nil
}
