package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"forgerealm-auth/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// assertFoundryTokenShape checks a Foundry token: the session token's header
// and claims plus exactly aud and scope from the plan's contract (plan §4).
func assertFoundryTokenShape(t *testing.T, token, userID, tier, patronStatus string) {
	t.Helper()
	header, claims := decodeTokenParts(t, token)
	assert.Equal(t, sessionTokenHeader, header)
	assert.Equal(t, []string{"aud", "exp", "iat", "iss", "patron_status", "scope", "sub", "tier"}, claimKeys(claims))
	assert.Equal(t, "atlasforge-foundry", claims["aud"])
	assert.Equal(t, []any{"maps:list", "export"}, claims["scope"])
	assert.Equal(t, userID, claims["sub"])
	assert.Equal(t, tier, claims["tier"])
	assert.Equal(t, patronStatus, claims["patron_status"])
	assert.Equal(t, "forgerealm-auth", claims["iss"])
	assert.Equal(t, float64(4*60*60), claims["exp"].(float64)-claims["iat"].(float64))
}

func TestStartTokenLogin_Foundry(t *testing.T) {
	mockDB := new(MockTokenDatabase)
	mockDB.On("SaveTokenLogin", mock.Anything, mock.Anything, mock.Anything, "foundry").Return(nil)

	w := httptest.NewRecorder()
	(&TokenLogin{db: mockDB}).StartTokenLogin(w, httptest.NewRequest("POST", "/auth/token/start?app=foundry", nil))

	require.Equal(t, http.StatusOK, w.Code)
	var resp map[string]string
	require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))
	assert.NotEmpty(t, resp["token"])
	mockDB.AssertExpectations(t)
}

func TestStartTokenLogin_UnknownAppRefused(t *testing.T) {
	for _, app := range []string{"atlasforge", "Foundry", "admin"} {
		t.Run(app, func(t *testing.T) {
			mockDB := new(MockTokenDatabase)
			w := httptest.NewRecorder()
			(&TokenLogin{db: mockDB}).StartTokenLogin(w, httptest.NewRequest("POST", "/auth/token/start?app="+app, nil))
			assert.Equal(t, http.StatusBadRequest, w.Code)
			mockDB.AssertNotCalled(t, "SaveTokenLogin", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A body, as older clients may send ({client_name}), is ignored: no app.
func TestStartTokenLogin_BodyIgnored(t *testing.T) {
	mockDB := new(MockTokenDatabase)
	mockDB.On("SaveTokenLogin", mock.Anything, mock.Anything, mock.Anything, "").Return(nil)

	w := httptest.NewRecorder()
	(&TokenLogin{db: mockDB}).StartTokenLogin(w, httptest.NewRequest("POST", "/auth/token/start", strings.NewReader(`{"client_name":"ScryForge","app":"foundry"}`)))

	assert.Equal(t, http.StatusOK, w.Code)
	mockDB.AssertExpectations(t)
}

func TestCheckTokenStatus_FoundryLoginIssuesFoundryToken(t *testing.T) {
	mockDB := new(MockTokenDatabase)
	mockDB.On("CheckTokenLogin", mock.Anything, "sometoken").Return(true, "uuid-1", "foundry", nil)
	mockDB.On("GetPatreonIDFromUserID", mock.Anything, "uuid-1").Return("p1", nil)
	mockDB.On("GetUserAccount", mock.Anything, "p1").Return(db.UserAccount{ID: "uuid-1", PatreonID: "p1", TierID: "master", PatronStatus: "active_patron"}, nil)
	mockDB.On("StoreRefreshToken", mock.Anything, "p1", mock.Anything, "foundry").Return(nil)

	w := httptest.NewRecorder()
	(&TokenLogin{db: mockDB}).CheckTokenStatus(w, httptest.NewRequest("GET", "/auth/token/status?token=sometoken", nil))

	require.Equal(t, http.StatusOK, w.Code)
	var resp TokenStatusResponse
	require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))
	assertFoundryTokenShape(t, resp.Token, "uuid-1", "master", "active_patron")
	assert.NotEmpty(t, resp.RefreshToken)
	mockDB.AssertExpectations(t)
}

func TestHandleRefresh_FoundryRefreshKeepsAudience(t *testing.T) {
	mockDB := new(MockDatabase)
	mockDB.On("RotateRefreshToken", mock.Anything, "old-refresh").Return("p1", "foundry", nil)
	mockDB.On("GetUserAccount", mock.Anything, "p1").Return(db.UserAccount{ID: "uuid-1", PatreonID: "p1", TierID: "journeyman", PatronStatus: "declined_patron"}, nil)
	mockDB.On("StoreRefreshToken", mock.Anything, "p1", mock.Anything, "foundry").Return(nil)

	w := httptest.NewRecorder()
	NewPatreonAuth(mockDB, &MockOAuth2Config{}).HandleRefresh(w, httptest.NewRequest("POST", "/auth/refresh", strings.NewReader(`{"refresh_token":"old-refresh"}`)))

	require.Equal(t, http.StatusOK, w.Code)
	var resp AuthResponse
	require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))
	assertFoundryTokenShape(t, resp.Token, "uuid-1", "journeyman", "declined_patron")
	mockDB.AssertExpectations(t)
}

// A stored app this build doesn't know never becomes a session token (D6).
func TestHandleRefresh_UnknownStoredAppRefused(t *testing.T) {
	mockDB := new(MockDatabase)
	mockDB.On("RotateRefreshToken", mock.Anything, "old-refresh").Return("p1", "something-else", nil)
	mockDB.On("GetUserAccount", mock.Anything, "p1").Return(db.UserAccount{ID: "uuid-1", PatreonID: "p1", TierID: "master"}, nil)

	w := httptest.NewRecorder()
	NewPatreonAuth(mockDB, &MockOAuth2Config{}).HandleRefresh(w, httptest.NewRequest("POST", "/auth/refresh", strings.NewReader(`{"refresh_token":"old-refresh"}`)))

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.NotContains(t, w.Body.String(), "eyJ")
	mockDB.AssertNotCalled(t, "StoreRefreshToken", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}
