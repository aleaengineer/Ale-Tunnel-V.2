package app

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
)

// envOr returns the value of the environment variable key if set, otherwise fallback.
func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// resolveDataDir returns the data directory (env DATA_DIR or "/data").
func resolveDataDir() string {
	return envOr("DATA_DIR", "/data")
}

// resolveDBPath returns the DB path (env DB_PATH or DATA_DIR/ale_tunnel.db).
func resolveDBPath() string {
	if v := envOr("DB_PATH", ""); v != "" {
		return v
	}
	return filepath.Join(resolveDataDir(), "ale_tunnel.db")
}

var DATA_DIR = resolveDataDir()

var DB_PATH = resolveDBPath()

var ADMIN_USERNAME = envOr("ADMIN_USERNAME", "admin")
var ADMIN_PASSWORD = envOr("ADMIN_PASSWORD", "")

// getSecretKey mirrors the Python get_secret_key(): env SECRET_KEY, else
// DATA_DIR/.secret_key (generating and saving a random key if missing).
func getSecretKey() (string, error) {
	if env := os.Getenv("SECRET_KEY"); env != "" {
		return env, nil
	}
	keyFile := filepath.Join(DATA_DIR, ".secret_key")
	data, err := os.ReadFile(keyFile)
	if err == nil && len(data) > 0 {
		return string(data), nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	keyStr := hex.EncodeToString(key)
	if err := os.MkdirAll(DATA_DIR, 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(keyFile, []byte(keyStr), 0o600); err != nil {
		return "", err
	}
	return keyStr, nil
}

func initSecretKey() string {
	key, err := getSecretKey()
	if err != nil {
		panic(err)
	}
	return key
}

var SECRET_KEY = initSecretKey()
