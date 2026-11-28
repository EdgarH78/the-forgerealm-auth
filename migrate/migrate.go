// Package migrate applies the SQL scripts in scripts/ to the auth database and
// records each one in forgerealm_auth.schema_migrations.
package migrate

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	"github.com/jackc/pgx/v5"
)

// lockKey serialises concurrent runs (two deploys at once) on one database.
const lockKey int64 = 0x666f7267656d6967 // "forgemig"

// baselineVersions were applied by hand in production before this runner
// existed. 004 created forgerealm_auth.roles, so that table marks them done.
var baselineVersions = []string{"001", "002", "003", "004"}

var scriptName = regexp.MustCompile(`^(\d{3})_.+\.sql$`)

type script struct {
	version string
	file    string
}

// Run takes an advisory lock, creates the tracking table (baselining a
// hand-migrated database), then applies every unrecorded script in dir in
// filename order. It stops at the first failure.
func Run(ctx context.Context, conn *pgx.Conn, dir string, logger *log.Logger) error {
	scripts, err := listScripts(dir)
	if err != nil {
		return err
	}

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", lockKey); err != nil {
		return fmt.Errorf("take advisory lock: %w", err)
	}
	defer func() {
		if _, err := conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", lockKey); err != nil {
			logger.Printf("release advisory lock: %v", err)
		}
	}()

	if err := ensureTrackingTable(ctx, conn, logger); err != nil {
		return err
	}

	applied, err := appliedVersions(ctx, conn)
	if err != nil {
		return err
	}

	for _, s := range scripts {
		if applied[s.version] {
			logger.Printf("skipped %s", s.file)
			continue
		}
		if err := apply(ctx, conn, dir, s); err != nil {
			return err
		}
		logger.Printf("applied %s", s.file)
	}
	return nil
}

func listScripts(dir string) ([]script, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read scripts dir %s: %w", dir, err)
	}
	var scripts []script
	seen := map[string]string{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		m := scriptName.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		if other, dup := seen[m[1]]; dup {
			return nil, fmt.Errorf("scripts %s and %s share version %s", other, e.Name(), m[1])
		}
		seen[m[1]] = e.Name()
		scripts = append(scripts, script{version: m[1], file: e.Name()})
	}
	sort.Slice(scripts, func(i, j int) bool { return scripts[i].file < scripts[j].file })
	return scripts, nil
}

// ensureTrackingTable creates the tracking table if it is missing. A database
// with forgerealm_auth.roles was migrated by hand, so 001-004 are recorded
// without running. A database without the schema is fresh and records nothing.
// Anything else is unrecognised: fail and change nothing.
func ensureTrackingTable(ctx context.Context, conn *pgx.Conn, logger *log.Logger) error {
	var trackingExists, schemaExists, rolesExists bool
	err := conn.QueryRow(ctx, `SELECT
		to_regclass('forgerealm_auth.schema_migrations') IS NOT NULL,
		EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'forgerealm_auth'),
		to_regclass('forgerealm_auth.roles') IS NOT NULL`).
		Scan(&trackingExists, &schemaExists, &rolesExists)
	if err != nil {
		return fmt.Errorf("inspect database: %w", err)
	}
	if trackingExists {
		return nil
	}
	if schemaExists && !rolesExists {
		return errors.New("forgerealm_auth exists without a tracking table or the roles table: unrecognised partial state, refusing to migrate")
	}

	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS forgerealm_auth`); err != nil {
			return fmt.Errorf("create schema: %w", err)
		}
		if _, err := tx.Exec(ctx, `CREATE TABLE forgerealm_auth.schema_migrations (
			version    TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`); err != nil {
			return fmt.Errorf("create tracking table: %w", err)
		}
		if !rolesExists {
			return nil
		}
		for _, v := range baselineVersions {
			if _, err := tx.Exec(ctx, `INSERT INTO forgerealm_auth.schema_migrations (version) VALUES ($1)`, v); err != nil {
				return fmt.Errorf("baseline %s: %w", v, err)
			}
			logger.Printf("baselined %s", v)
		}
		return nil
	})
}

func appliedVersions(ctx context.Context, conn *pgx.Conn) (map[string]bool, error) {
	rows, err := conn.Query(ctx, `SELECT version FROM forgerealm_auth.schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("read tracking table: %w", err)
	}
	versions, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("read tracking table: %w", err)
	}
	applied := make(map[string]bool, len(versions))
	for _, v := range versions {
		applied[v] = true
	}
	return applied, nil
}

// apply sends the script and its tracking insert as one simple-protocol query.
// Without explicit transaction commands the server runs the whole string as one
// implicit transaction, so the script and its row commit together. A script
// with its own BEGIN/COMMIT (003, 004, 005) commits itself, and the insert runs
// after it. Either way an error skips everything after it, including the insert.
func apply(ctx context.Context, conn *pgx.Conn, dir string, s script) error {
	body, err := os.ReadFile(filepath.Join(dir, s.file))
	if err != nil {
		return fmt.Errorf("read %s: %w", s.file, err)
	}
	// The version is three digits (scriptName), so the literal is safe.
	sql := string(body) + "\n;\nINSERT INTO forgerealm_auth.schema_migrations (version) VALUES ('" + s.version + "');\n"
	if _, err := conn.PgConn().Exec(ctx, sql).ReadAll(); err != nil {
		// A failure inside a script's own BEGIN leaves the session in an
		// aborted transaction; clear it so the lock release still works.
		if _, rbErr := conn.Exec(context.Background(), "ROLLBACK"); rbErr != nil {
			return fmt.Errorf("apply %s: %w (rollback: %v)", s.file, err, rbErr)
		}
		return fmt.Errorf("apply %s: %w", s.file, err)
	}
	return nil
}
