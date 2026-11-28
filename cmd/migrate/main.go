// Command migrate applies the auth service's SQL scripts to DATABASE_URL.
//
//	DATABASE_URL=postgres://... go run ./cmd/migrate [scripts-dir]
//
// The scripts directory defaults to "scripts".
package main

import (
	"context"
	"log"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"forgerealm-auth/migrate"
)

func main() {
	logger := log.New(os.Stdout, "migrate: ", log.LstdFlags)

	url := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if url == "" {
		logger.Fatal("DATABASE_URL is not set")
	}
	dir := "scripts"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		// pgx connect errors don't include the password.
		logger.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()

	if err := migrate.Run(ctx, conn, dir, logger); err != nil {
		_ = conn.Close(context.Background())
		cancel()
		logger.Fatalf("failed: %v", err)
	}
	logger.Print("done")
}
