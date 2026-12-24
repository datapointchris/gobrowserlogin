-- The tables sqlitestore reads and writes. Each statement is IF NOT EXISTS,
-- so the application can apply this on every open as well as through its own
-- migrations. sqlitestore.New refuses a database without the tables.
--
-- SQLite has no time type, so each _ts column holds ISO 8601 text in UTC to
-- the millisecond, the layout strftime('%Y-%m-%dT%H:%M:%fZ') writes. Every
-- stamp has the same width, so text order is time order.

-- Each row is a login that a browser started and has not finished.
-- state_sha256 is the SHA-256 of the OAuth state. A callback deletes the row
-- as it reads it.
CREATE TABLE IF NOT EXISTS browser_login_attempts (
    state_sha256  BLOB PRIMARY KEY,
    nonce         TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    return_to     TEXT NOT NULL,
    expires_ts    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS browser_login_attempts_by_expiry ON browser_login_attempts (expires_ts);

-- Each row is one browser's login. cookie_sha256 is the SHA-256 of the
-- session cookie's value, so a reader holding a copy of this table cannot
-- present any cookie from it. identity is gobrowserlogin.Identity as JSON.
CREATE TABLE IF NOT EXISTS browser_sessions (
    cookie_sha256 BLOB PRIMARY KEY,
    identity      TEXT NOT NULL,
    created_ts    TEXT NOT NULL,
    seen_ts       TEXT NOT NULL,
    expires_ts    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS browser_sessions_by_expiry ON browser_sessions (expires_ts);
