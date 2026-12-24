// Package storetest checks a gobrowserlogin.Store against what Sessions relies
// on. postgresstore and sqlitestore each pass it, and a Store written for
// another database runs it from its own test:
//
//	func TestStore(t *testing.T) {
//		storetest.TestStore(t, func(t *testing.T) gobrowserlogin.Store {
//			return openAnEmptyStore(t)
//		})
//	}
package storetest

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/datapointchris/gobrowserlogin"
)

// TestStore runs the contract against stores that newStore opens. Each
// subtest calls newStore once and expects a store holding nothing, so a store
// that keeps rows between calls needs a fresh database or schema for each.
//
// Times are compared to the second. Sessions counts every timeout in minutes,
// so a store that keeps times to the second keeps what it needs.
func TestStore(t *testing.T, newStore func(t *testing.T) gobrowserlogin.Store) {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	live, ended := gobrowserlogin.Key{1}, gobrowserlogin.Key{2}

	t.Run("a login attempt is taken once", func(t *testing.T) {
		store := newStore(t)
		attempt := gobrowserlogin.LoginAttempt{Nonce: "n", CodeVerifier: "v", ReturnTo: "/trips", ExpiresAt: now.Add(time.Minute)}
		if err := store.SaveLoginAttempt(t.Context(), live, attempt); err != nil {
			t.Fatal(err)
		}
		taken, err := store.TakeLoginAttempt(t.Context(), live)
		if err != nil || taken.Nonce != "n" || taken.CodeVerifier != "v" || taken.ReturnTo != "/trips" || !taken.ExpiresAt.Equal(attempt.ExpiresAt) {
			t.Fatalf("took %+v, %v", taken, err)
		}
		if _, err := store.TakeLoginAttempt(t.Context(), live); !errors.Is(err, gobrowserlogin.ErrNotFound) {
			t.Fatalf("a second take: %v", err)
		}
	})

	t.Run("a session is kept, touched and deleted", func(t *testing.T) {
		store := newStore(t)
		session := gobrowserlogin.Session{
			Identity: gobrowserlogin.Identity{
				Subject: "user-1", Username: "chris", Name: "Chris", Groups: []string{"admins"}, Scopes: []string{"openid", "profile"},
			},
			CreatedAt: now, SeenAt: now, ExpiresAt: now.Add(time.Hour),
		}
		if err := store.SaveSession(t.Context(), live, session); err != nil {
			t.Fatal(err)
		}
		later := now.Add(time.Minute)
		if err := store.TouchSession(t.Context(), live, later, later.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		loaded, err := store.LoadSession(t.Context(), live)
		if err != nil || !reflect.DeepEqual(loaded.Identity, session.Identity) ||
			!loaded.CreatedAt.Equal(now) || !loaded.SeenAt.Equal(later) || !loaded.ExpiresAt.Equal(later.Add(time.Hour)) {
			t.Fatalf("loaded %+v, %v", loaded, err)
		}
		if err := store.DeleteSession(t.Context(), live); err != nil {
			t.Fatal(err)
		}
		if _, err := store.LoadSession(t.Context(), live); !errors.Is(err, gobrowserlogin.ErrNotFound) {
			t.Fatalf("a deleted session: %v", err)
		}
	})

	t.Run("expired rows go and live ones stay", func(t *testing.T) {
		store := newStore(t)
		for key, expiresAt := range map[gobrowserlogin.Key]time.Time{live: now.Add(time.Minute), ended: now} {
			if err := store.SaveLoginAttempt(t.Context(), key, gobrowserlogin.LoginAttempt{ExpiresAt: expiresAt}); err != nil {
				t.Fatal(err)
			}
			if err := store.SaveSession(t.Context(), key, gobrowserlogin.Session{CreatedAt: now, SeenAt: now, ExpiresAt: expiresAt}); err != nil {
				t.Fatal(err)
			}
		}
		if err := store.DeleteExpired(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		if _, err := store.LoadSession(t.Context(), ended); !errors.Is(err, gobrowserlogin.ErrNotFound) {
			t.Fatalf("an expired session: %v", err)
		}
		if _, err := store.TakeLoginAttempt(t.Context(), ended); !errors.Is(err, gobrowserlogin.ErrNotFound) {
			t.Fatalf("an expired attempt: %v", err)
		}
		if _, err := store.LoadSession(t.Context(), live); err != nil {
			t.Fatalf("a live session: %v", err)
		}
		if _, err := store.TakeLoginAttempt(t.Context(), live); err != nil {
			t.Fatalf("a live attempt: %v", err)
		}
	})
}
