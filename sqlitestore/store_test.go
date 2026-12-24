package sqlitestore_test

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/datapointchris/gobrowserlogin"
	"github.com/datapointchris/gobrowserlogin/sqlitestore"
	"github.com/datapointchris/gobrowserlogin/storetest"
)

// open returns two handles on a new SQLite file in WAL mode. The write handle
// holds one connection. The read handle refuses writes, so a Store that wrote
// through it would fail the contract.
func open(t *testing.T) (write, read *sql.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store.db")
	write = openDSN(t, "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_txlock=immediate")
	write.SetMaxOpenConns(1)
	var mode string
	if err := write.QueryRowContext(t.Context(), "PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal mode %q, %v", mode, err)
	}
	read = openDSN(t, "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=query_only(1)")
	return write, read
}

// openDSN opens dsn and closes it once the test ends.
func openDSN(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestStore(t *testing.T) {
	write, read := open(t)
	if _, err := sqlitestore.New(t.Context(), write, read); err == nil {
		t.Fatal("New accepted a database without the schema")
	}

	storetest.TestStore(t, func(t *testing.T) gobrowserlogin.Store {
		write, read := open(t)
		if _, err := write.ExecContext(t.Context(), sqlitestore.Schema); err != nil {
			t.Fatal(err)
		}
		store, err := sqlitestore.New(t.Context(), write, read)
		if err != nil {
			t.Fatal(err)
		}
		return store
	})
}
