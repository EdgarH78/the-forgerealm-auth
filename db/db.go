package db

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"crypto/sha256"
	"encoding/hex"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

type PostgresDB struct {
	pool *pgxpool.Pool
}

// InitDB initializes the database connection pool
func (db *PostgresDB) InitDB() error {
	connString := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if connString == "" {
		log.Printf("ERROR: DATABASE_URL environment variable is not set")
		return fmt.Errorf("DATABASE_URL environment variable is not set")
	}

	var err error
	db.pool, err = pgxpool.New(context.Background(), connString)
	if err != nil {
		log.Printf("ERROR: Failed to create database connection pool: %v", err)
		return fmt.Errorf("unable to create connection pool: %v", err)
	}

	// Test the connection
	if err := db.pool.Ping(context.Background()); err != nil {
		log.Printf("ERROR: Failed to ping database: %v", err)
		return fmt.Errorf("unable to ping database: %v", err)
	}

	log.Printf("INFO: Successfully initialized database connection pool")
	return nil
}

// requiredColumns are columns this release reads and writes that a migration
// added after the table was created. There is no migration runner, so a
// release deployed before its migration was applied by hand would fail every
// sign-in; checking at startup fails the deploy instead.
var requiredColumns = []struct{ table, column string }{
	{"token_logins", "app"},   // 005_token_app.sql
	{"refresh_tokens", "app"}, // 005_token_app.sql
}

// RequireSchema returns an error naming the first required column missing
// from the forgerealm_auth schema.
func (db *PostgresDB) RequireSchema(ctx context.Context) error {
	for _, c := range requiredColumns {
		var present bool
		err := db.pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = 'forgerealm_auth' AND table_name = $1 AND column_name = $2
			)
		`, c.table, c.column).Scan(&present)
		if err != nil {
			return fmt.Errorf("check schema: %w", err)
		}
		if !present {
			return fmt.Errorf("column forgerealm_auth.%s.%s is missing: apply the scripts/ migrations first", c.table, c.column)
		}
	}
	return nil
}

// CloseDB closes the database connection pool
func (db *PostgresDB) CloseDB() {
	if db.pool != nil {
		db.pool.Close()
	}
}

// GetPool returns the database connection pool
func (db *PostgresDB) GetPool() *pgxpool.Pool {
	return db.pool
}

// SaveUser saves or updates a user in the database
func (db *PostgresDB) SaveUser(ctx context.Context, patreonID, email, givenName, surName, tierID, patronStatus, accessToken, refreshToken string, tokenExpiry pgtype.Timestamp) error {
	query := `
		INSERT INTO forgerealm_auth.users (
			patreon_id, email, given_name, sur_name, tier_id, 
			patron_status, access_token, refresh_token, token_expiry
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (patreon_id) DO UPDATE
		SET email = COALESCE(NULLIF($2, ''), users.email),
			given_name = COALESCE(NULLIF($3, ''), users.given_name),
			sur_name = COALESCE(NULLIF($4, ''), users.sur_name),
			tier_id = COALESCE(NULLIF($5, ''), users.tier_id),
			patron_status = COALESCE(NULLIF($6, ''), users.patron_status),
			access_token = COALESCE(NULLIF($7, ''), users.access_token),
			refresh_token = COALESCE(NULLIF($8, ''), users.refresh_token),
			token_expiry = $9,
			updated_at = CURRENT_TIMESTAMP
	`

	log.Printf("INFO: Saving user to database (Patreon ID: %s, Email: %s, Given Name: %s, Sur Name: %s, Tier ID: %s, Patron Status: %s)", patreonID, email, givenName, surName, tierID, patronStatus)
	_, err := db.pool.Exec(ctx, query, patreonID, email, givenName, surName, tierID,
		patronStatus, accessToken, refreshToken, tokenExpiry)
	if err != nil {
		log.Printf("ERROR: Failed to save user to database (Patreon ID: %s): %v", patreonID, err)
		return err
	}

	log.Printf("INFO: Successfully saved user to database (Patreon ID: %s)", patreonID)
	return nil
}

// SaveWebhookEvent saves a webhook event to the database
func (db *PostgresDB) SaveWebhookEvent(ctx context.Context, eventTypeID, patreonID, tierID, patronStatus string, rawPayload []byte) error {
	query := `
		INSERT INTO forgerealm_auth.webhook_events (
			event_type_id, patreon_id, tier_id, patron_status, raw_payload
		)
		VALUES ($1, $2, $3, $4, $5)
	`

	_, err := db.pool.Exec(ctx, query, eventTypeID, patreonID, tierID, patronStatus, rawPayload)
	if err != nil {
		log.Printf("ERROR: Failed to save webhook event to database (Event: %s, Patreon ID: %s): %v", eventTypeID, patreonID, err)
		return err
	}

	log.Printf("INFO: Successfully saved webhook event to database (Event: %s, Patreon ID: %s)", eventTypeID, patreonID)
	return nil
}

// VerifyRefreshToken verifies a refresh token and returns the associated Patreon ID
func (db *PostgresDB) VerifyRefreshToken(ctx context.Context, token string) (string, error) {
	query := `
		SELECT patreon_id
		FROM forgerealm_auth.refresh_tokens
		WHERE expires_at > CURRENT_TIMESTAMP AND NOT revoked AND id = $1
	`

	var patreonID string
	err := db.pool.QueryRow(ctx, query, hashToken(token)).Scan(&patreonID)
	if err != nil {
		log.Printf("ERROR: Failed to query refresh token: %v", err)
		return "", fmt.Errorf("invalid refresh token")
	}

	log.Printf("INFO: Successfully verified refresh token for Patreon ID: %s", patreonID)
	return patreonID, nil
}

// StoreRefreshToken stores a hashed refresh token for a user and the app it was
// issued for. A session token (app "") stores NULL, as before apps existed.
func (db *PostgresDB) StoreRefreshToken(ctx context.Context, patreonID, token, app string) error {
	// Hash the token before storing
	tokenHash := hashToken(token)

	query := `
		INSERT INTO forgerealm_auth.refresh_tokens (patreon_id, id, expires_at, app)
		VALUES ($1, $2, CURRENT_TIMESTAMP + INTERVAL '30 days', NULLIF($3, ''))
		ON CONFLICT (id) DO UPDATE
		SET id = $2, expires_at = CURRENT_TIMESTAMP + INTERVAL '30 days', app = NULLIF($3, '')
	`

	_, err := db.pool.Exec(ctx, query, patreonID, string(tokenHash), app)
	if err != nil {
		log.Printf("ERROR: Failed to store refresh token for Patreon ID %s: %v", patreonID, err)
		return err
	}

	log.Printf("INFO: Successfully stored hashed refresh token for Patreon ID: %s", patreonID)
	return nil
}

// GetTierCodeForUser retrieves the tier code for a user
func (db *PostgresDB) GetTierCodeForUser(ctx context.Context, patreonID string) (string, error) {
	query := `
		SELECT tier_id 
		FROM forgerealm_auth.users 
		WHERE patreon_id = $1
	`

	var tierID string
	err := db.pool.QueryRow(ctx, query, patreonID).Scan(&tierID)
	if err != nil {
		log.Printf("ERROR: Failed to get tier code for Patreon ID %s: %v", patreonID, err)
		return "", err
	}

	log.Printf("INFO: Successfully retrieved tier code '%s' for Patreon ID: %s", tierID, patreonID)
	return tierID, nil
}

// SaveTokenLogin starts a token login for app ("" for a session login, stored
// as NULL).
func (db *PostgresDB) SaveTokenLogin(ctx context.Context, token string, expiresAt time.Time, app string) error {
	query := `
		INSERT INTO forgerealm_auth.token_logins (token, expires_at, app)
		VALUES ($1, $2, NULLIF($3, ''))
	`

	_, err := db.pool.Exec(ctx, query, token, expiresAt, app)
	if err != nil {
		log.Printf("ERROR: Failed to save token login: %v", err)
		return err
	}

	log.Printf("INFO: Successfully saved token login for token: %s", token)
	return nil
}

// CheckTokenLogin returns whether the login is fulfilled, the user id the
// first time a fulfilled login is checked ("" after that), and the app the
// login was started for ("" for a session login).
func (db *PostgresDB) CheckTokenLogin(ctx context.Context, token string) (bool, string, string, error) {
	var fulfilled bool
	var userID *string
	var jwtConsumed bool
	var app string
	err := db.pool.QueryRow(ctx,
		`SELECT fulfilled, user_id, jwt_consumed, COALESCE(app, '') FROM forgerealm_auth.token_logins WHERE token = $1 AND expires_at > now()`,
		token,
	).Scan(&fulfilled, &userID, &jwtConsumed, &app)
	if err != nil {
		log.Printf("ERROR: Failed to check token login: %v", err)
		return false, "", "", err
	}

	var userIDStr string
	if userID != nil {
		userIDStr = *userID
	}

	// If token is fulfilled and JWT hasn't been consumed yet, mark it as consumed
	if fulfilled && !jwtConsumed && userIDStr != "" {
		_, updateErr := db.pool.Exec(ctx,
			`UPDATE forgerealm_auth.token_logins SET jwt_consumed = true WHERE token = $1`,
			token,
		)
		if updateErr != nil {
			log.Printf("ERROR: Failed to mark JWT as consumed for token %s: %v", token, updateErr)
			// Don't fail the request, just log the error
		} else {
			log.Printf("INFO: Marked JWT as consumed for token: %s", token)
		}
	} else if fulfilled && jwtConsumed {
		// JWT has already been consumed, return empty string
		userIDStr = ""
	}

	log.Printf("INFO: Successfully checked token login for token: %s", token)
	return fulfilled, userIDStr, app, nil
}

func (db *PostgresDB) FulfillTokenLogin(ctx context.Context, token string, userID string) error {
	query := `
		UPDATE forgerealm_auth.token_logins
		SET fulfilled = true, user_id = (
			SELECT id FROM forgerealm_auth.users WHERE patreon_id = $2
		)
		WHERE token = $1 AND fulfilled = false
	`
	_, err := db.pool.Exec(ctx, query, token, userID)
	if err != nil {
		log.Printf("ERROR: Failed to fulfill token login: %v", err)
		return err
	}

	log.Printf("INFO: Successfully fulfilled token login for token: %s", token)
	return nil
}

func hashToken(token string) string {
	h := sha256.New()
	h.Write([]byte(token))
	return hex.EncodeToString(h.Sum(nil))
}

// GetUserIDForPatreon retrieves the database UUID for a given Patreon ID
func (db *PostgresDB) GetUserIDForPatreon(ctx context.Context, patreonID string) (string, error) {
	query := `
		SELECT id::text
		FROM forgerealm_auth.users
		WHERE patreon_id = $1
	`

	var userID string
	err := db.pool.QueryRow(ctx, query, patreonID).Scan(&userID)
	if err != nil {
		log.Printf("ERROR: Failed to get user ID for Patreon ID %s: %v", patreonID, err)
		return "", err
	}

	log.Printf("INFO: Successfully retrieved user ID '%s' for Patreon ID: %s", userID, patreonID)
	return userID, nil
}

// GetPatreonIDFromUserID retrieves the Patreon ID for a given database user ID
func (db *PostgresDB) GetPatreonIDFromUserID(ctx context.Context, userID string) (string, error) {
	query := `
		SELECT patreon_id 
		FROM forgerealm_auth.users 
		WHERE id = $1
	`

	var patreonID string
	err := db.pool.QueryRow(ctx, query, userID).Scan(&patreonID)
	if err != nil {
		log.Printf("ERROR: Failed to get Patreon ID for user ID %s: %v", userID, err)
		return "", err
	}

	log.Printf("INFO: Successfully retrieved Patreon ID '%s' for user ID: %s", patreonID, userID)
	return patreonID, nil
}
