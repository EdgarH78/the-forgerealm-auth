package migrate

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

const scriptsDir = "../scripts"

// adminURL points at the container's default database. Each test creates its
// own database from it so the tests share one container but no state.
var adminURL string

func TestMain(m *testing.M) {
	ctx := context.Background()
	container, err := postgres.Run(ctx, "postgres:15-alpine",
		postgres.WithDatabase("postgres"),
		postgres.WithUsername("testuser"),
		postgres.WithPassword("testpass"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		log.Fatalf("start postgres: %v", err)
	}
	adminURL, err = container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		log.Fatalf("connection string: %v", err)
	}
	code := m.Run()
	if err := testcontainers.TerminateContainer(container); err != nil {
		log.Printf("terminate postgres: %v", err)
	}
	os.Exit(code)
}

// newDatabase creates an empty database for one test and returns a connection to it.
func newDatabase(t *testing.T) *pgx.Conn {
	t.Helper()
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, adminURL)
	require.NoError(t, err)
	defer func() { _ = admin.Close(ctx) }()

	name := "t_" + strings.ToLower(strings.NewReplacer("/", "_", "-", "_").Replace(t.Name()))
	_, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize())
	require.NoError(t, err)

	cfg, err := pgx.ParseConfig(adminURL)
	require.NoError(t, err)
	cfg.Database = name
	conn, err := pgx.ConnectConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

func recordedVersions(t *testing.T, conn *pgx.Conn) []string {
	t.Helper()
	rows, err := conn.Query(context.Background(),
		"SELECT version FROM forgerealm_auth.schema_migrations ORDER BY version")
	require.NoError(t, err)
	versions, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	return versions
}

func tableExists(t *testing.T, conn *pgx.Conn, name string) bool {
	t.Helper()
	var exists bool
	err := conn.QueryRow(context.Background(), "SELECT to_regclass($1) IS NOT NULL", name).Scan(&exists)
	require.NoError(t, err)
	return exists
}

func run(t *testing.T, conn *pgx.Conn, dir string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := Run(context.Background(), conn, dir, log.New(&out, "", 0))
	return out.String(), err
}

// AC1: a fresh database gets every script applied in order and one row each.
func TestFreshDatabaseAppliesAllScripts(t *testing.T) {
	conn := newDatabase(t)

	out, err := run(t, conn, scriptsDir)
	require.NoError(t, err)

	require.Equal(t, []string{"001", "002", "003", "004", "005"}, recordedVersions(t, conn))
	require.True(t, tableExists(t, conn, "forgerealm_auth.roles"))
	require.True(t, tableExists(t, conn, "forgerealm_auth.credit_outbox"))
	require.Contains(t, out, "applied 001_create_tables.sql")
	require.Contains(t, out, "applied 004_roles.sql")
	require.Contains(t, out, "applied 005_token_app.sql")
	require.NotContains(t, out, "baselined")
}

// AC2: a database migrated by hand to 004, with no tracking table (production
// before the runner), is baselined at 001-004 without re-running them, and
// the later scripts are applied.
func TestHandMigratedDatabaseIsBaselined(t *testing.T) {
	conn := newDatabase(t)
	ctx := context.Background()
	for _, f := range []string{"001_create_tables.sql", "002_add_jwt_consumed_field.sql", "003_credit_outbox.sql", "004_roles.sql"} {
		sql, err := os.ReadFile(filepath.Join(scriptsDir, f))
		require.NoError(t, err)
		_, err = conn.PgConn().Exec(ctx, string(sql)).ReadAll()
		require.NoError(t, err, f)
	}

	out, err := run(t, conn, scriptsDir)
	require.NoError(t, err)

	require.Equal(t, []string{"001", "002", "003", "004", "005"}, recordedVersions(t, conn))
	for _, v := range []string{"001", "002", "003", "004"} {
		require.Contains(t, out, "baselined "+v)
	}
	for _, f := range []string{"001_create_tables.sql", "002_add_jwt_consumed_field.sql", "003_credit_outbox.sql", "004_roles.sql"} {
		require.NotContains(t, out, "applied "+f)
	}
	require.Contains(t, out, "applied 005_token_app.sql")
}

// AC3: a second run applies nothing.
func TestSecondRunAppliesNothing(t *testing.T) {
	conn := newDatabase(t)
	_, err := run(t, conn, scriptsDir)
	require.NoError(t, err)

	out, err := run(t, conn, scriptsDir)
	require.NoError(t, err)

	require.Equal(t, []string{"001", "002", "003", "004", "005"}, recordedVersions(t, conn))
	require.NotContains(t, out, "applied")
	require.NotContains(t, out, "baselined")
	require.Contains(t, out, "skipped 001_create_tables.sql")
}

// AC4: the schema without roles is a state the runner doesn't recognise; it
// fails and leaves no tracking table.
func TestPartialSchemaFailsWithoutChanges(t *testing.T) {
	conn := newDatabase(t)
	_, err := conn.Exec(context.Background(), "CREATE SCHEMA forgerealm_auth")
	require.NoError(t, err)

	_, err = run(t, conn, scriptsDir)
	require.Error(t, err)

	require.False(t, tableExists(t, conn, "forgerealm_auth.schema_migrations"))
}

// AC5: a failing script records nothing for its version and rolls back its
// own statements.
func TestFailingScriptLeavesNoRow(t *testing.T) {
	conn := newDatabase(t)
	dir := t.TempDir()
	write := func(name, sql string) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(sql), 0o600))
	}
	write("001_ok.sql", "CREATE SCHEMA IF NOT EXISTS forgerealm_auth; CREATE TABLE forgerealm_auth.ok (id INT);")
	write("002_bad.sql", "CREATE TABLE forgerealm_auth.half (id INT);\nSELECT 1/0;")
	write("003_never.sql", "CREATE TABLE forgerealm_auth.never (id INT);")

	_, err := run(t, conn, dir)
	require.Error(t, err)

	require.Equal(t, []string{"001"}, recordedVersions(t, conn))
	require.True(t, tableExists(t, conn, "forgerealm_auth.ok"))
	require.False(t, tableExists(t, conn, "forgerealm_auth.half"))
	require.False(t, tableExists(t, conn, "forgerealm_auth.never"))
}

// A script with its own BEGIN/COMMIT (003, 004 and 005) still gets
// its row, and a failure inside it records nothing.
func TestScriptWithOwnTransaction(t *testing.T) {
	conn := newDatabase(t)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "001_tx.sql"),
		[]byte("BEGIN;\nCREATE SCHEMA IF NOT EXISTS forgerealm_auth;\nCREATE TABLE forgerealm_auth.tx (id INT);\nCOMMIT;\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "002_tx_bad.sql"),
		[]byte("BEGIN;\nCREATE TABLE forgerealm_auth.tx_bad (id INT);\nSELECT 1/0;\nCOMMIT;\n"), 0o600))

	_, err := run(t, conn, dir)
	require.Error(t, err)

	require.Equal(t, []string{"001"}, recordedVersions(t, conn))
	require.False(t, tableExists(t, conn, "forgerealm_auth.tx_bad"))
	// The failed transaction must not leave the connection unusable.
	var one int
	require.NoError(t, conn.QueryRow(context.Background(), "SELECT 1").Scan(&one))
}

func TestIgnoresFilesThatAreNotMigrations(t *testing.T) {
	conn := newDatabase(t)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "001_a.sql"),
		[]byte("CREATE SCHEMA IF NOT EXISTS forgerealm_auth;"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "notes.sql"), []byte("SELECT 1/0;"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "002_b.txt"), []byte("SELECT 1/0;"), 0o600))

	_, err := run(t, conn, dir)
	require.NoError(t, err)
	require.Equal(t, []string{"001"}, recordedVersions(t, conn))
}
