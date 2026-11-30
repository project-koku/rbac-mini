package store_test

import (
	"strings"
	"testing"

	"rbac-go/internal/store"
	"rbac-go/internal/testdb"
)

// TestMigrateSchemaVersionGuard runs the stamp + refuse-newer contract on the
// suite's backend (SQLite by default, Postgres when RBAC_TEST_POSTGRES is
// set), so both dialects of the portable stamping SQL are exercised.
func TestMigrateSchemaVersionGuard(t *testing.T) {
	db := testdb.Open(t) // already migrated once

	read := func() []int { return storedVersions(t, db) }

	if got := read(); len(got) != 1 || got[0] != store.SchemaVersion {
		t.Fatalf("stamp = %v, want [%d]", got, store.SchemaVersion)
	}
	if err := store.Migrate(db); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if got := read(); len(got) != 1 || got[0] != store.SchemaVersion {
		t.Fatalf("stamp after second Migrate = %v, want [%d]", got, store.SchemaVersion)
	}

	if _, err := db.Exec(`UPDATE schema_version SET version = ?`, store.SchemaVersion+1); err != nil {
		t.Fatalf("stamp newer: %v", err)
	}
	err := store.Migrate(db)
	if err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("Migrate against newer schema: err = %v, want 'newer' error", err)
	}
	if got := read(); len(got) != 1 || got[0] != store.SchemaVersion+1 {
		t.Errorf("stamp after refusal = %v, want [%d]", got, store.SchemaVersion+1)
	}
}

func storedVersions(t *testing.T, db *store.DB) []int {
	t.Helper()
	rows, err := db.Query(`SELECT version FROM schema_version ORDER BY id`)
	if err != nil {
		t.Fatalf("select schema_version: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var out []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate schema_version: %v", err)
	}
	return out
}

// TestStampNeverLowersNewerVersion: an older binary that passed the guard,
// then lost a race to a newer binary's stamp, must neither lower the stamp
// nor report success.
func TestStampNeverLowersNewerVersion(t *testing.T) {
	db := testdb.Open(t)
	if _, err := db.Exec(`UPDATE schema_version SET version = ?`, store.SchemaVersion+1); err != nil {
		t.Fatalf("stamp newer: %v", err)
	}
	err := store.StampSchemaVersion(db)
	if err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("stamp against newer version: err = %v, want 'newer' error", err)
	}
	if got := storedVersions(t, db); len(got) != 1 || got[0] != store.SchemaVersion+1 {
		t.Errorf("stamp after refusal = %v, want [%d] (never lowered)", got, store.SchemaVersion+1)
	}
}

// TestMigrateCreatesAccessJoinIndexes: the multi-org load-test stage
// (COST-8626) showed that without indexes on the three join columns
// access.Query filters through, every request sequential-scans whole tables
// on a multi-tenant database (about 2.5x throughput loss at 1000 orgs).
// Migrate must create them on both dialects.
func TestMigrateCreatesAccessJoinIndexes(t *testing.T) {
	db := testdb.Open(t) // already migrated

	var query string
	switch db.Driver {
	case store.DriverSQLite:
		query = `SELECT name FROM sqlite_master WHERE type = 'index'`
	case store.DriverPostgres:
		query = `SELECT indexname FROM pg_indexes`
	default:
		t.Fatalf("unsupported driver %q", db.Driver)
	}
	rows, err := db.Query(query)
	if err != nil {
		t.Fatalf("list indexes: %v", err)
	}
	defer func() { _ = rows.Close() }()
	have := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		have[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"idx_group_principals_principal",
		"idx_policies_group",
		"idx_access_role",
	} {
		if !have[want] {
			t.Errorf("index %s missing after Migrate", want)
		}
	}
}

// TestStampRaisesOlderVersion: the monotonic UPDATE still converges an older
// stamp (and a stray duplicate row) up to this binary's version.
func TestStampRaisesOlderVersion(t *testing.T) {
	db := testdb.Open(t)
	if _, err := db.Exec(`UPDATE schema_version SET version = 0`); err != nil {
		t.Fatalf("stamp older: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO schema_version (version) VALUES (0)`); err != nil {
		t.Fatalf("duplicate row: %v", err)
	}
	if err := store.StampSchemaVersion(db); err != nil {
		t.Fatalf("stamp: %v", err)
	}
	got := storedVersions(t, db)
	if len(got) != 2 {
		t.Fatalf("schema_version rows = %v, want exactly 2 (stamp must not delete rows)", got)
	}
	for i, v := range got {
		if v != store.SchemaVersion {
			t.Errorf("row %d version = %d, want %d", i, v, store.SchemaVersion)
		}
	}
}
