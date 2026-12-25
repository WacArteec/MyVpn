// Package setting loads the infrastructure configuration from the environment.
// Only infrastructure lives here: the database, the identity provider, the
// session key. Everything an operator changes at runtime — bot token, room
// links, protocol keys — is stored in the database instead.
package setting

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/joho/godotenv"
)

// AppName is the binary and metric prefix.
const AppName = "vpn"

// Version is stamped at build time with -ldflags "-X ...setting.Version=...".
var Version = "dev"

// Infrastructure configuration, filled by Load.
var (
	// AppURL is the public origin, e.g. https://vpn.cu3rd.ru.
	AppURL string
	// HTTPAddr is the listen address of the web server.
	HTTPAddr string
	// SecretKey signs session cookies; rotating it logs everyone out.
	SecretKey string

	// DBType is "sqlite" or "postgres".
	DBType string
	// DBDSN is the driver-specific connection string.
	DBDSN string

	// SuperAdminLogin is the account that always keeps the owner role.
	SuperAdminLogin string

	// TrustedProxyHeader names the header carrying the client IP behind the
	// ingress; empty means RemoteAddr is used as is.
	TrustedProxyHeader string

	// EncKeys are the master keys that seal stored secrets, as "id:base64key"
	// pairs. The first one seals new values; the others only open old ones, so
	// a rotation is: prepend the new key, re-seal, drop the old one.
	EncKeys []string
)

// OIDC is the identity provider configuration.
var OIDC struct {
	ClientID     string
	ClientSecret string
	AuthURL      string
	TokenURL     string
	UserInfoURL  string
	RedirectURL  string
	Scopes       []string
}

// Load reads the environment (and .env in development) and validates it.
func Load() error {
	_ = godotenv.Load()

	AppURL = strings.TrimRight(env("VPN_APP_URL", "http://localhost:3000"), "/")
	HTTPAddr = env("VPN_HTTP_ADDR", "0.0.0.0:3000")
	SecretKey = env("VPN_SECRET_KEY", "")
	DBType = env("VPN_DB_TYPE", "sqlite")
	DBDSN = env("VPN_DB_DSN", "data/vpn.db")
	SuperAdminLogin = env("VPN_SUPERADMIN", "")
	TrustedProxyHeader = env("VPN_TRUSTED_PROXY_HEADER", "")
	EncKeys = splitList(env("VPN_ENC_KEYS", ""))

	OIDC.ClientID = env("VPN_OIDC_CLIENT_ID", "")
	OIDC.ClientSecret = env("VPN_OIDC_CLIENT_SECRET", "")
	OIDC.AuthURL = env("VPN_OIDC_AUTH_URL", "")
	OIDC.TokenURL = env("VPN_OIDC_TOKEN_URL", "")
	OIDC.UserInfoURL = env("VPN_OIDC_USERINFO_URL", "")
	OIDC.RedirectURL = env("VPN_OIDC_REDIRECT_URL", AppURL+"/auth/callback")
	OIDC.Scopes = strings.Fields(env("VPN_OIDC_SCOPES", "openid profile email"))

	return validate()
}

func validate() error {
	var missing []string
	for name, value := range map[string]string{
		"VPN_SECRET_KEY":         SecretKey,
		"VPN_SUPERADMIN":         SuperAdminLogin,
		"VPN_OIDC_CLIENT_ID":     OIDC.ClientID,
		"VPN_OIDC_CLIENT_SECRET": OIDC.ClientSecret,
		"VPN_OIDC_AUTH_URL":      OIDC.AuthURL,
		"VPN_OIDC_TOKEN_URL":     OIDC.TokenURL,
		"VPN_OIDC_USERINFO_URL":  OIDC.UserInfoURL,
		"VPN_ENC_KEYS":           strings.Join(EncKeys, ","),
	} {
		if value == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required environment: %s", strings.Join(missing, ", "))
	}
	if len(SecretKey) < 32 {
		return fmt.Errorf("VPN_SECRET_KEY must be at least 32 characters")
	}
	if DBType != "sqlite" && DBType != "postgres" {
		return fmt.Errorf("VPN_DB_TYPE must be sqlite or postgres, got %q", DBType)
	}
	return nil
}

// IsProduction reports whether the panel runs behind TLS on a real host.
func IsProduction() bool { return strings.HasPrefix(AppURL, "https://") }

// splitList splits a comma separated environment value, dropping blanks.
func splitList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

// EnvInt reads an integer environment value.
func EnvInt(key string, def int64) int64 {
	raw := env(key, "")
	if raw == "" {
		return def
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return def
	}
	return v
}
