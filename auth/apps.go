package auth

import "fmt"

// These apps choose a token kind. They are not the app of /auth/login?app=,
// which chooses where the browser is redirected (appRedirectURL).

// FoundryApp is the app value a Foundry module sign-in passes to
// /auth/token/start (AtlasForge for Foundry AD10).
const FoundryApp = "foundry"

// Foundry tokens carry their own audience and scope so AtlasForge's API can
// refuse them outside its allowlist (AD11, C1). Session tokens carry neither.
const foundryAudience = "atlasforge-foundry"

var foundryScope = []string{"maps:list", "export"}

// appClaims returns the claims a token for app adds to the session claims.
// The empty app is a session login and adds none, so its token is exactly what
// was issued before apps existed (MC2). An unknown app is an error, never a session token.
func appClaims(app string) (map[string]any, error) {
	switch app {
	case "":
		return nil, nil
	case FoundryApp:
		return map[string]any{"aud": foundryAudience, "scope": foundryScope}, nil
	default:
		return nil, fmt.Errorf("unknown token app %q", app)
	}
}
