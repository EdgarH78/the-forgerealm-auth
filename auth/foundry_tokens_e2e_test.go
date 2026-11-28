package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

// The statements the release before PR-6 runs, copied verbatim. They prove the
// old binary keeps working once 005 is applied, and they create the rows it
// leaves behind (no app column value).
const (
	preAppSaveTokenLogin = `
		INSERT INTO forgerealm_auth.token_logins (token, expires_at)
		VALUES ($1, $2)
	`
	preAppCheckTokenLogin   = `SELECT fulfilled, user_id, jwt_consumed FROM forgerealm_auth.token_logins WHERE token = $1 AND expires_at > now()`
	preAppStoreRefreshToken = `
		INSERT INTO forgerealm_auth.refresh_tokens (patreon_id, id, expires_at)
		VALUES ($1, $2, CURRENT_TIMESTAMP + INTERVAL '30 days')
		ON CONFLICT (id) DO UPDATE
		SET id = $2, expires_at = CURRENT_TIMESTAMP + INTERVAL '30 days'
	`
	preAppRotateRefreshToken = `
		UPDATE forgerealm_auth.refresh_tokens SET revoked = true
		WHERE id = $1 AND NOT revoked AND expires_at > CURRENT_TIMESTAMP
		RETURNING patreon_id
	`
)

// storedTokenID is how refresh_tokens.id stores a refresh token (db.hashToken).
func storedTokenID(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func saveE2EUser(t *testing.T, tc *TestContainer, patreonID string) string {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, tc.db.SaveUser(ctx, patreonID, patreonID+"@example.com", "Test", "User", "master", "active_patron",
		"access", "refresh", pgtype.Timestamp{Time: time.Now().Add(24 * time.Hour), Valid: true}))
	userID, err := tc.db.GetUserIDForPatreon(ctx, patreonID)
	require.NoError(t, err)
	return userID
}

// refreshTokenApp reads the stored app of a refresh token; valid is false for NULL.
func refreshTokenApp(t *testing.T, tc *TestContainer, refreshToken string) pgtype.Text {
	t.Helper()
	var app pgtype.Text
	require.NoError(t, tc.db.GetPool().QueryRow(context.Background(),
		`SELECT app FROM forgerealm_auth.refresh_tokens WHERE id = $1`, storedTokenID(refreshToken)).Scan(&app))
	return app
}

func tokenLoginApp(t *testing.T, tc *TestContainer, token string) pgtype.Text {
	t.Helper()
	var app pgtype.Text
	require.NoError(t, tc.db.GetPool().QueryRow(context.Background(),
		`SELECT app FROM forgerealm_auth.token_logins WHERE token = $1`, token).Scan(&app))
	return app
}

func e2eStart(t *testing.T, tl *TokenLogin, query string) string {
	t.Helper()
	w := httptest.NewRecorder()
	tl.StartTokenLogin(w, httptest.NewRequest("POST", "/auth/token/start"+query, nil))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp map[string]string
	require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))
	require.NotEmpty(t, resp["token"])
	return resp["token"]
}

func e2eStatus(t *testing.T, tl *TokenLogin, token string) TokenStatusResponse {
	t.Helper()
	w := httptest.NewRecorder()
	tl.CheckTokenStatus(w, httptest.NewRequest("GET", "/auth/token/status?token="+token, nil))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp TokenStatusResponse
	require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))
	return resp
}

func e2eRefresh(a *PatreonAuth, refreshToken string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"refresh_token": refreshToken})
	w := httptest.NewRecorder()
	a.HandleRefresh(w, httptest.NewRequest("POST", "/auth/refresh", bytes.NewBuffer(body)))
	return w
}

func e2eRefreshOK(t *testing.T, a *PatreonAuth, refreshToken string) AuthResponse {
	t.Helper()
	w := e2eRefresh(a, refreshToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp AuthResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	return resp
}

func TestE2E_FoundryTokenLogin(t *testing.T) {
	tc := setupTestContainer(t)
	defer tc.cleanup()
	tl := NewTokenLogin(tc.db)
	a := NewPatreonAuth(tc.db, &oauth2.Config{})
	userID := saveE2EUser(t, tc, "foundry_gm")

	token := e2eStart(t, tl, "?app=foundry")
	assert.Equal(t, pgtype.Text{String: "foundry", Valid: true}, tokenLoginApp(t, tc, token))
	assert.False(t, e2eStatus(t, tl, token).Fulfilled)

	require.NoError(t, tc.db.FulfillTokenLogin(context.Background(), token, "foundry_gm"))
	status := e2eStatus(t, tl, token)
	require.True(t, status.Fulfilled)
	assertFoundryTokenShape(t, status.Token, userID, "master", "active_patron")
	assert.Equal(t, pgtype.Text{String: "foundry", Valid: true}, refreshTokenApp(t, tc, status.RefreshToken))

	// The JWT is handed out once.
	assert.Empty(t, e2eStatus(t, tl, token).Token)

	// Refresh keeps the Foundry audience and scope, and so does the next one.
	first := e2eRefreshOK(t, a, status.RefreshToken)
	assertFoundryTokenShape(t, first.Token, userID, "master", "active_patron")
	assert.Equal(t, pgtype.Text{String: "foundry", Valid: true}, refreshTokenApp(t, tc, first.RefreshToken))
	second := e2eRefreshOK(t, a, first.RefreshToken)
	assertFoundryTokenShape(t, second.Token, userID, "master", "active_patron")

	// A spent refresh token stays spent.
	assert.Equal(t, http.StatusUnauthorized, e2eRefresh(a, status.RefreshToken).Code)

	// The refresh token still lasts 30 days.
	var days float64
	require.NoError(t, tc.db.GetPool().QueryRow(context.Background(),
		`SELECT EXTRACT(EPOCH FROM expires_at - issued_at) / 86400 FROM forgerealm_auth.refresh_tokens WHERE id = $1`,
		storedTokenID(second.RefreshToken)).Scan(&days))
	assert.InDelta(t, 30, days, 0.01)
}

func TestE2E_SessionTokenLoginUnchanged(t *testing.T) {
	tc := setupTestContainer(t)
	defer tc.cleanup()
	tl := NewTokenLogin(tc.db)
	a := NewPatreonAuth(tc.db, &oauth2.Config{})
	userID := saveE2EUser(t, tc, "session_user")

	token := e2eStart(t, tl, "")
	assert.False(t, tokenLoginApp(t, tc, token).Valid, "a session login stores NULL, like every row before 005")

	require.NoError(t, tc.db.FulfillTokenLogin(context.Background(), token, "session_user"))
	status := e2eStatus(t, tl, token)
	assertSessionTokenShape(t, status.Token, userID, "master", "active_patron")
	assert.False(t, refreshTokenApp(t, tc, status.RefreshToken).Valid)

	refreshed := e2eRefreshOK(t, a, status.RefreshToken)
	assertSessionTokenShape(t, refreshed.Token, userID, "master", "active_patron")
	assert.False(t, refreshTokenApp(t, tc, refreshed.RefreshToken).Valid)

	// An unknown app is refused and writes nothing.
	w := httptest.NewRecorder()
	tl.StartTokenLogin(w, httptest.NewRequest("POST", "/auth/token/start?app=nope", nil))
	assert.Equal(t, http.StatusBadRequest, w.Code)
	var logins int
	require.NoError(t, tc.db.GetPool().QueryRow(context.Background(), `SELECT count(*) FROM forgerealm_auth.token_logins`).Scan(&logins))
	assert.Equal(t, 1, logins)
}

// Rows the previous release wrote, with no app value, keep behaving as session
// tokens after the upgrade (MC2).
func TestE2E_PreAppRowsStaySessions(t *testing.T) {
	tc := setupTestContainer(t)
	defer tc.cleanup()
	ctx := context.Background()
	pool := tc.db.GetPool()
	tl := NewTokenLogin(tc.db)
	a := NewPatreonAuth(tc.db, &oauth2.Config{})
	userID := saveE2EUser(t, tc, "old_user")

	// A refresh token issued by the old release.
	_, err := pool.Exec(ctx, preAppStoreRefreshToken, "old_user", storedTokenID("old-refresh-token"))
	require.NoError(t, err)
	refreshed := e2eRefreshOK(t, a, "old-refresh-token")
	assertSessionTokenShape(t, refreshed.Token, userID, "master", "active_patron")
	assert.False(t, refreshTokenApp(t, tc, refreshed.RefreshToken).Valid)
	assert.Equal(t, http.StatusUnauthorized, e2eRefresh(a, "old-refresh-token").Code)

	// A token login started by the old release and finished by the new one.
	_, err = pool.Exec(ctx, preAppSaveTokenLogin, "old-login", time.Now().Add(10*time.Minute))
	require.NoError(t, err)
	require.NoError(t, tc.db.FulfillTokenLogin(ctx, "old-login", "old_user"))
	status := e2eStatus(t, tl, "old-login")
	assertSessionTokenShape(t, status.Token, userID, "master", "active_patron")
	assert.False(t, refreshTokenApp(t, tc, status.RefreshToken).Valid)
}

// 005 applies to a database with existing rows, leaves them NULL, can run
// twice, and the previous release's statements still work after it, so 005
// can be applied before the new code deploys and the old code rolled back to.
func TestE2E_Migration005BackwardCompatible(t *testing.T) {
	tc := setupTestContainerWith(t, migrationFiles[:4]...)
	defer tc.cleanup()
	ctx := context.Background()
	pool := tc.db.GetPool()
	saveE2EUser(t, tc, "before_005")

	_, err := pool.Exec(ctx, preAppStoreRefreshToken, "before_005", storedTokenID("rt-before"))
	require.NoError(t, err)
	_, err = pool.Exec(ctx, preAppSaveTokenLogin, "login-before", time.Now().Add(10*time.Minute))
	require.NoError(t, err)

	// The new release refuses to start on this schema instead of failing sign-ins.
	err = tc.db.RequireSchema(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "token_logins.app")

	require.NoError(t, applyMigrations(pool, migrationFiles[4]))
	require.NoError(t, applyMigrations(pool, migrationFiles[4]), "005 is re-runnable")
	require.NoError(t, tc.db.RequireSchema(ctx))

	assert.False(t, refreshTokenApp(t, tc, "rt-before").Valid)
	assert.False(t, tokenLoginApp(t, tc, "login-before").Valid)

	// The old release's statements after 005.
	_, err = pool.Exec(ctx, preAppStoreRefreshToken, "before_005", storedTokenID("rt-after"))
	require.NoError(t, err)
	var patreonID string
	require.NoError(t, pool.QueryRow(ctx, preAppRotateRefreshToken, storedTokenID("rt-after")).Scan(&patreonID))
	assert.Equal(t, "before_005", patreonID)
	_, err = pool.Exec(ctx, preAppSaveTokenLogin, "login-after", time.Now().Add(10*time.Minute))
	require.NoError(t, err)
	var fulfilled, consumed bool
	var user *string
	require.NoError(t, pool.QueryRow(ctx, preAppCheckTokenLogin, "login-after").Scan(&fulfilled, &user, &consumed))
	assert.False(t, fulfilled)

	// And the new code reads the old rows as sessions.
	patreonID, app, err := tc.db.RotateRefreshToken(ctx, "rt-before")
	require.NoError(t, err)
	assert.Equal(t, "before_005", patreonID)
	assert.Equal(t, "", app)
}
