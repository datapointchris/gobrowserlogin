// Package sqlitestore keeps gobrowserlogin's login attempts and sessions in
// SQLite, through database/sql and whichever SQLite driver the application
// already uses.
//
// SQLite takes one writer at a time, so New takes two handles on the same
// database file:
//
//   - The write handle takes every write. Give it one connection, with
//     SetMaxOpenConns(1), or serialize its writers with immediate
//     transactions. Writers racing on one file otherwise fail with
//     SQLITE_BUSY under load.
//   - The read handle serves LoadSession, which Authenticate calls on every
//     request. It may hold any number of connections. Open it refusing
//     writes, with query_only or mode=ro in its DSN.
//
// In WAL mode the readers never wait on the writer. An application that keeps
// one handle passes it as both.
//
// The tables are Schema, which the application applies. New checks they are
// there, so a database missing them fails at startup rather than at the first
// login.
package sqlitestore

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

// Schema creates the two tables that hold a Store's rows. Each statement is
// IF NOT EXISTS, so it can run on every open.
//
//go:embed schema.sql
var Schema string

// stampLayout is ISO 8601 in UTC to the millisecond, as SQLite's
// strftime('%Y-%m-%dT%H:%M:%fZ') writes it. Every stamp has the same width,
// so comparing two stamps as text compares their times.
const stampLayout = "2006-01-02T15:04:05.000Z"

func stamp(t time.Time) string { return t.UTC().Format(stampLayout) }

func parseStamps(into []*time.Time, from []string) error {
	for i, s := range from {
		t, err := time.Parse(stampLayout, s)
		if err != nil {
			return err
		}
		*into[i] = t
	}
	return nil
}

// table names one of Schema's tables and lists the columns after its key. New's
// probe and every statement build their column lists from it, so a column
// added here is checked at startup, written and read together.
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
		columns: []string{"nonce", "code_verifier", "return_to", "expires_ts"},
	}
	sessions = table{
		name:    "browser_sessions",
		key:     "cookie_sha256",
		columns: []string{"identity", "created_ts", "seen_ts", "expires_ts"},
	}
)

// read lists the columns after the key, in the order a Scan takes them.
func (t table) read() string {
	return strings.Join(t.columns, ", ")
}

// probe selects every column and no row, so it fails where one is missing.
func (t table) probe() string {
	return "SELECT " + t.key + ", " + t.read() + " FROM " + t.name + " LIMIT 0"
}

// insert writes one row, binding the key first and the columns after it.
func (t table) insert() string {
	placeholders := strings.Repeat(", ?", len(t.columns))
	return "INSERT INTO " + t.name + " (" + t.key + ", " + t.read() + ") VALUES (?" + placeholders + ")"
}

// The statements a Store runs, each built once from its table.
var (
	insertLoginAttempt = loginAttempts.insert()
	takeLoginAttempt   = "DELETE FROM " + loginAttempts.name + " WHERE " + loginAttempts.key + " = ? RETURNING " + loginAttempts.read()
	insertSession      = sessions.insert()
	loadSession        = "SELECT " + sessions.read() + " FROM " + sessions.name + " WHERE " + sessions.key + " = ?"
	touchSession       = "UPDATE " + sessions.name + " SET seen_ts = ?, expires_ts = ? WHERE " + sessions.key + " = ?"
	deleteSession      = "DELETE FROM " + sessions.name + " WHERE " + sessions.key + " = ?"
)

// Store is a gobrowserlogin.Store in SQLite.
type Store struct {
	write *sql.DB
	read  *sql.DB
}

var _ gobrowserlogin.Store = (*Store)(nil)

// New returns a Store that writes through write and reads sessions through
// read, after checking that both reach Schema's tables and columns. The
// handles stay the caller's to configure and close.
func New(ctx context.Context, write, read *sql.DB) (*Store, error) {
	for _, db := range []*sql.DB{write, read} {
		for _, probe := range []string{loginAttempts.probe(), sessions.probe()} {
			if _, err := db.ExecContext(ctx, probe); err != nil {
				return nil, fmt.Errorf("sqlitestore: the database lacks sqlitestore.Schema's tables, which the application applies: %w", err)
			}
		}
	}
	return &Store{write: write, read: read}, nil
}

// SaveLoginAttempt implements gobrowserlogin.Store.
func (s *Store) SaveLoginAttempt(ctx context.Context, key gobrowserlogin.Key, attempt gobrowserlogin.LoginAttempt) error {
	_, err := s.write.ExecContext(ctx, insertLoginAttempt,
		key[:], attempt.Nonce, attempt.CodeVerifier, attempt.ReturnTo, stamp(attempt.ExpiresAt))
	if err != nil {
		return fmt.Errorf("sqlitestore: save a login attempt: %w", err)
	}
	return nil
}

// TakeLoginAttempt implements gobrowserlogin.Store. The row is deleted by the
// statement that returns it, so two callbacks racing on one attempt cannot
// both read it.
func (s *Store) TakeLoginAttempt(ctx context.Context, key gobrowserlogin.Key) (gobrowserlogin.LoginAttempt, error) {
	var (
		attempt gobrowserlogin.LoginAttempt
		expires string
	)
	err := s.write.QueryRowContext(ctx, takeLoginAttempt,
		key[:]).Scan(&attempt.Nonce, &attempt.CodeVerifier, &attempt.ReturnTo, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return gobrowserlogin.LoginAttempt{}, gobrowserlogin.ErrNotFound
	}
	if err != nil {
		return gobrowserlogin.LoginAttempt{}, fmt.Errorf("sqlitestore: take a login attempt: %w", err)
	}
	if err := parseStamps([]*time.Time{&attempt.ExpiresAt}, []string{expires}); err != nil {
		return gobrowserlogin.LoginAttempt{}, fmt.Errorf("sqlitestore: decode a login attempt's expiry: %w", err)
	}
	return attempt, nil
}

// SaveSession implements gobrowserlogin.Store.
func (s *Store) SaveSession(ctx context.Context, key gobrowserlogin.Key, session gobrowserlogin.Session) error {
	identity, err := json.Marshal(session.Identity)
	if err != nil {
		return fmt.Errorf("sqlitestore: encode an identity: %w", err)
	}
	_, err = s.write.ExecContext(ctx, insertSession,
		key[:], string(identity), stamp(session.CreatedAt), stamp(session.SeenAt), stamp(session.ExpiresAt))
	if err != nil {
		return fmt.Errorf("sqlitestore: save a session: %w", err)
	}
	return nil
}

// LoadSession implements gobrowserlogin.Store, through the read handle.
func (s *Store) LoadSession(ctx context.Context, key gobrowserlogin.Key) (gobrowserlogin.Session, error) {
	var (
		session                  gobrowserlogin.Session
		identity                 string
		created, seen, expiresAt string
	)
	err := s.read.QueryRowContext(ctx, loadSession,
		key[:]).Scan(&identity, &created, &seen, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return gobrowserlogin.Session{}, gobrowserlogin.ErrNotFound
	}
	if err != nil {
		return gobrowserlogin.Session{}, fmt.Errorf("sqlitestore: load a session: %w", err)
	}
	if err := json.Unmarshal([]byte(identity), &session.Identity); err != nil {
		return gobrowserlogin.Session{}, fmt.Errorf("sqlitestore: decode a session's identity: %w", err)
	}
	if err := parseStamps([]*time.Time{&session.CreatedAt, &session.SeenAt, &session.ExpiresAt},
		[]string{created, seen, expiresAt}); err != nil {
		return gobrowserlogin.Session{}, fmt.Errorf("sqlitestore: decode a session's times: %w", err)
	}
	return session, nil
}

// TouchSession implements gobrowserlogin.Store.
func (s *Store) TouchSession(ctx context.Context, key gobrowserlogin.Key, seenAt, expiresAt time.Time) error {
	_, err := s.write.ExecContext(ctx, touchSession, stamp(seenAt), stamp(expiresAt), key[:])
	if err != nil {
		return fmt.Errorf("sqlitestore: touch a session: %w", err)
	}
	return nil
}

// DeleteSession implements gobrowserlogin.Store.
func (s *Store) DeleteSession(ctx context.Context, key gobrowserlogin.Key) error {
	if _, err := s.write.ExecContext(ctx, deleteSession, key[:]); err != nil {
		return fmt.Errorf("sqlitestore: delete a session: %w", err)
	}
	return nil
}

// DeleteExpired implements gobrowserlogin.Store.
func (s *Store) DeleteExpired(ctx context.Context, now time.Time) error {
	for _, t := range []table{loginAttempts, sessions} {
		if _, err := s.write.ExecContext(ctx, "DELETE FROM "+t.name+" WHERE expires_ts <= ?", stamp(now)); err != nil {
			return fmt.Errorf("sqlitestore: delete expired rows: %w", err)
		}
	}
	return nil
}
