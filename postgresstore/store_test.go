package postgresstore_test

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/datapointchris/gobrowserlogin"
	"github.com/datapointchris/gobrowserlogin/postgresstore"
	"github.com/datapointchris/gobrowserlogin/storetest"
)

// startPostgres returns the address of a server whose user can create
// databases: the one TEST_DATABASE_URL names, or a throwaway PostgreSQL where
// it is unset.
func startPostgres(t *testing.T) string {
	t.Helper()
	if server := os.Getenv("TEST_DATABASE_URL"); server != "" {
		return server
	}
	ctx := context.Background()
	container, err := postgres.Run(ctx, "postgres:16-alpine",
		postgres.WithDatabase("app"), postgres.WithUsername("app"), postgres.WithPassword("app"),
		postgres.BasicWaitStrategies())
	testcontainers.CleanupContainer(t, container)
	if err != nil {
		t.Fatal(err)
	}
	dsn, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	return dsn
}

// newDatabase creates a database with no tables on server for this test
// alone, and drops it once the test ends.
func newDatabase(t *testing.T, server string) *sql.DB {
	t.Helper()
	admin := open(t, server)
	name := fmt.Sprintf("store_test_%d", time.Now().UnixNano())
	if _, err := admin.ExecContext(t.Context(), "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	// t.Context() is canceled before cleanups run.
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Errorf("drop the test's database %s: %v", name, err)
		}
	})
	dsn, err := url.Parse(server)
	if err != nil {
		t.Fatal(err)
	}
	dsn.Path = "/" + name
	return open(t, dsn.String())
}

// open opens dsn and closes it once the test ends.
func open(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestStore(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a PostgreSQL container")
	}
	server := startPostgres(t)

	if _, err := postgresstore.New(t.Context(), newDatabase(t, server)); err == nil {
		t.Fatal("New accepted a database without the schema")
	}

	storetest.TestStore(t, func(t *testing.T) gobrowserlogin.Store {
		db := newDatabase(t, server)
		if _, err := db.ExecContext(t.Context(), postgresstore.Schema); err != nil {
			t.Fatal(err)
		}
		store, err := postgresstore.New(t.Context(), db)
		if err != nil {
			t.Fatal(err)
		}
		return store
	})
}
