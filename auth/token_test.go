package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"forgerealm-auth/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

type MockTokenDatabase struct {
	mock.Mock
}

func (m *MockTokenDatabase) SaveTokenLogin(ctx context.Context, token string, expiresAt time.Time, app string) error {
	args := m.Called(ctx, token, expiresAt, app)
	return args.Error(0)
}

func (m *MockTokenDatabase) CheckTokenLogin(ctx context.Context, token string) (bool, string, string, error) {
	args := m.Called(ctx, token)
	return args.Bool(0), args.String(1), args.String(2), args.Error(3)
}

func (m *MockTokenDatabase) StoreRefreshToken(ctx context.Context, patreonID, token, app string) error {
	args := m.Called(ctx, patreonID, token, app)
	return args.Error(0)
}

func (m *MockTokenDatabase) GetPatreonIDFromUserID(ctx context.Context, userID string) (string, error) {
	args := m.Called(ctx, userID)
	return args.String(0), args.Error(1)
}

func (m *MockTokenDatabase) GetUserAccount(ctx context.Context, patreonID string) (db.UserAccount, error) {
	args := m.Called(ctx, patreonID)
	return args.Get(0).(db.UserAccount), args.Error(1)
}

func TestStartTokenLogin_Success(t *testing.T) {
	mockDB := new(MockTokenDatabase)
	tokenLogin := &TokenLogin{db: mockDB}

	// We don't know the token value in advance, so use mock.Anything
	mockDB.On("SaveTokenLogin", mock.Anything, mock.Anything, mock.Anything, "").Return(nil)

	req := httptest.NewRequest("POST", "/auth/token/start", nil)
	w := httptest.NewRecorder()

	tokenLogin.StartTokenLogin(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	var resp map[string]string
	err := json.NewDecoder(w.Body).Decode(&resp)
	assert.NoError(t, err)
	assert.NotEmpty(t, resp["token"])
	mockDB.AssertCalled(t, "SaveTokenLogin", mock.Anything, mock.Anything, mock.Anything, "")
}

func TestStartTokenLogin_DBError(t *testing.T) {
	mockDB := new(MockTokenDatabase)
	tokenLogin := &TokenLogin{db: mockDB}
	mockDB.On("SaveTokenLogin", mock.Anything, mock.Anything, mock.Anything, "").Return(errors.New("db error"))

	req := httptest.NewRequest("POST", "/auth/token/start", nil)
	w := httptest.NewRecorder()

	tokenLogin.StartTokenLogin(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Contains(t, w.Body.String(), "Failed to create login token")
}

func TestCheckTokenStatus_Success(t *testing.T) {
	mockDB := new(MockTokenDatabase)
	tokenLogin := &TokenLogin{db: mockDB}
	mockDB.On("CheckTokenLogin", mock.Anything, "sometoken").Return(true, "test_user_123", "", nil)
	mockDB.On("GetPatreonIDFromUserID", mock.Anything, "test_user_123").Return("test_patreon_123", nil)
	mockDB.On("GetUserAccount", mock.Anything, "test_patreon_123").Return(db.UserAccount{ID: "test_user_123", PatreonID: "test_patreon_123", TierID: "journeyman", PatronStatus: "former_patron"}, nil)
	mockDB.On("StoreRefreshToken", mock.Anything, "test_patreon_123", mock.Anything, "").Return(nil)

	req := httptest.NewRequest("GET", "/auth/token/status?token=sometoken", nil)
	w := httptest.NewRecorder()

	tokenLogin.CheckTokenStatus(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	var resp TokenStatusResponse
	err := json.NewDecoder(w.Body).Decode(&resp)
	assert.NoError(t, err)
	assert.Equal(t, true, resp.Fulfilled)
	assert.NotEmpty(t, resp.Token)        // Should have JWT token when fulfilled
	assert.NotEmpty(t, resp.RefreshToken) // Should have refresh token when fulfilled
}

func TestCheckTokenStatus_MissingToken(t *testing.T) {
	mockDB := new(MockTokenDatabase)
	tokenLogin := &TokenLogin{db: mockDB}

	req := httptest.NewRequest("GET", "/auth/token/status", nil)
	w := httptest.NewRecorder()

	tokenLogin.CheckTokenStatus(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "Missing token")
}

func TestCheckTokenStatus_DBError(t *testing.T) {
	mockDB := new(MockTokenDatabase)
	tokenLogin := &TokenLogin{db: mockDB}
	mockDB.On("CheckTokenLogin", mock.Anything, "badtoken").Return(false, "", "", errors.New("not found"))

	req := httptest.NewRequest("GET", "/auth/token/status?token=badtoken", nil)
	w := httptest.NewRecorder()

	tokenLogin.CheckTokenStatus(w, req)

	assert.Equal(t, http.StatusNotFound, w.Code)
	assert.Contains(t, w.Body.String(), "Invalid or expired token")
}

func TestCheckTokenStatus_NotFulfilled(t *testing.T) {
	mockDB := new(MockTokenDatabase)
	tokenLogin := &TokenLogin{db: mockDB}
	mockDB.On("CheckTokenLogin", mock.Anything, "unfulfilledtoken").Return(false, "", "", nil)

	req := httptest.NewRequest("GET", "/auth/token/status?token=unfulfilledtoken", nil)
	w := httptest.NewRecorder()

	tokenLogin.CheckTokenStatus(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	var resp TokenStatusResponse
	err := json.NewDecoder(w.Body).Decode(&resp)
	assert.NoError(t, err)
	assert.Equal(t, false, resp.Fulfilled)
	assert.Empty(t, resp.Token)        // Should not have JWT token when not fulfilled
	assert.Empty(t, resp.RefreshToken) // Should not have refresh token when not fulfilled
}

func TestCheckTokenStatus_IssuesCurrentAccount(t *testing.T) {
	mockDB := new(MockTokenDatabase)
	tokenLogin := &TokenLogin{db: mockDB}
	mockDB.On("CheckTokenLogin", mock.Anything, "sometoken").Return(true, "uuid-1", "", nil)
	mockDB.On("GetPatreonIDFromUserID", mock.Anything, "uuid-1").Return("p1", nil)
	mockDB.On("GetUserAccount", mock.Anything, "p1").Return(db.UserAccount{ID: "uuid-1", PatreonID: "p1", TierID: "journeyman", PatronStatus: "former_patron"}, nil)
	mockDB.On("StoreRefreshToken", mock.Anything, "p1", mock.Anything, "").Return(nil)

	w := httptest.NewRecorder()
	tokenLogin.CheckTokenStatus(w, httptest.NewRequest("GET", "/auth/token/status?token=sometoken", nil))

	assert.Equal(t, http.StatusOK, w.Code)
	var resp TokenStatusResponse
	assert.NoError(t, json.NewDecoder(w.Body).Decode(&resp))
	claims, err := validateJWT(resp.Token)
	assert.NoError(t, err)
	assert.Equal(t, "journeyman", claims["tier"])
	assert.Equal(t, "former_patron", claims["patron_status"])
}

func TestCheckTokenStatus_RefusesClosedAccount(t *testing.T) {
	mockDB := new(MockTokenDatabase)
	tokenLogin := &TokenLogin{db: mockDB}
	mockDB.On("CheckTokenLogin", mock.Anything, "sometoken").Return(true, "uuid-1", "", nil)
	mockDB.On("GetPatreonIDFromUserID", mock.Anything, "uuid-1").Return("p1", nil)
	mockDB.On("GetUserAccount", mock.Anything, "p1").Return(db.UserAccount{ID: "uuid-1", PatreonID: "p1", Closed: true}, nil)

	w := httptest.NewRecorder()
	tokenLogin.CheckTokenStatus(w, httptest.NewRequest("GET", "/auth/token/status?token=sometoken", nil))

	assert.Equal(t, http.StatusForbidden, w.Code)
	mockDB.AssertNotCalled(t, "StoreRefreshToken", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}
