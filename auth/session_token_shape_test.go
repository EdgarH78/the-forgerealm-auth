package auth

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"forgerealm-auth/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// sessionTokenHeader is the JOSE header every token from this service has
// carried since before Foundry tokens (MC2).
const sessionTokenHeader = `{"alg":"HS256","typ":"JWT"}`

// decodeTokenParts returns a JWT's raw header JSON and its payload claims,
// without verifying it, so a test can compare the exact shape.
func decodeTokenParts(t *testing.T, token string) (string, map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	return string(header), claims
}

func claimKeys(claims map[string]any) []string {
	keys := make([]string, 0, len(claims))
	for k := range claims {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// assertSessionTokenShape checks a session token is exactly what the service
// issued before Foundry tokens existed: same header, the same six claims and
// no others (no aud, no scope), issuer forgerealm-auth, 4-hour lifetime (MC2).
func assertSessionTokenShape(t *testing.T, token, userID, tier, patronStatus string) {
	t.Helper()
	header, claims := decodeTokenParts(t, token)
	assert.Equal(t, sessionTokenHeader, header)
	assert.Equal(t, []string{"exp", "iat", "iss", "patron_status", "sub", "tier"}, claimKeys(claims))
	assert.Equal(t, userID, claims["sub"])
	assert.Equal(t, tier, claims["tier"])
	assert.Equal(t, patronStatus, claims["patron_status"])
	assert.Equal(t, "forgerealm-auth", claims["iss"])
	assert.Equal(t, float64(4*60*60), claims["exp"].(float64)-claims["iat"].(float64))
	_, err := validateJWT(token)
	assert.NoError(t, err)
}

// Characterization: these shape assertions passed against the pre-Foundry
// code (only the mock signatures changed since), so a session login's token is
// proven identical in shape after PR-6.
func TestSessionTokenShape_TokenStatus(t *testing.T) {
	mockDB := new(MockTokenDatabase)
	tokenLogin := &TokenLogin{db: mockDB}
	mockDB.On("CheckTokenLogin", mock.Anything, "sometoken").Return(true, "uuid-1", "", nil)
	mockDB.On("GetPatreonIDFromUserID", mock.Anything, "uuid-1").Return("p1", nil)
	mockDB.On("GetUserAccount", mock.Anything, "p1").Return(db.UserAccount{ID: "uuid-1", PatreonID: "p1", TierID: "journeyman", PatronStatus: "active_patron"}, nil)
	mockDB.On("StoreRefreshToken", mock.Anything, "p1", mock.Anything, "").Return(nil)

	w := httptest.NewRecorder()
	tokenLogin.CheckTokenStatus(w, httptest.NewRequest("GET", "/auth/token/status?token=sometoken", nil))

	require.Equal(t, http.StatusOK, w.Code)
	var resp TokenStatusResponse
	require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))
	assertSessionTokenShape(t, resp.Token, "uuid-1", "journeyman", "active_patron")
	assert.NotEmpty(t, resp.RefreshToken)
	mockDB.AssertExpectations(t)
}

func TestSessionTokenShape_Refresh(t *testing.T) {
	mockDB := new(MockDatabase)
	a := NewPatreonAuth(mockDB, &MockOAuth2Config{})
	mockDB.On("RotateRefreshToken", mock.Anything, "old-refresh").Return("p1", "", nil)
	mockDB.On("GetUserAccount", mock.Anything, "p1").Return(db.UserAccount{ID: "uuid-1", PatreonID: "p1", TierID: "apprentice", PatronStatus: ""}, nil)
	mockDB.On("StoreRefreshToken", mock.Anything, "p1", mock.Anything, "").Return(nil)

	w := httptest.NewRecorder()
	a.HandleRefresh(w, httptest.NewRequest("POST", "/auth/refresh", strings.NewReader(`{"refresh_token":"old-refresh"}`)))

	require.Equal(t, http.StatusOK, w.Code)
	var resp AuthResponse
	require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))
	assertSessionTokenShape(t, resp.Token, "uuid-1", "apprentice", "non_patron")
	mockDB.AssertExpectations(t)
}
