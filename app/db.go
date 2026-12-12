package app

import (
	"strings"
	"os"
	"database/sql"
	"fmt"
	"time"
)

// DEFAULT_SETTINGS mirrors the Python DEFAULT_SETTINGS.
var DEFAULT_SETTINGS = []struct {
	Key   string
	Value string
}{
	{"brand_name", "Ale Tunnel"},
	{"tagline", "Server VPN Remote MikroTik L2TP/IPsec & SSTP tanpa IP Publik"},
	{"server_host", "192.168.90.242"},
	{"chr_host", "mikrotik-chr"},
	{"chr_api_port", "8728"},
	{"chr_api_user", "admin"},
	{"chr_api_pass", ""},
	{"l2tp_ipsec_secret", "ChrVpn-d0dc86810053"},
	{"l2tp_port", "1701"},
	{"sstp_port", "443"},
	{"port_range_start", "10000"},
	{"port_range_end", "10049"},
	{"price_per_port_30d", "2000"},
	{"bank_info", "BCA 1234567890 a.n. Ale Tunnel | DANA/OVO 0812-0000-0000"},
	{"admin_whatsapp", "6281200000000"},
	{"pay_bri", "BRI 0000000000 a.n. Nama Pemilik"},
	{"pay_mandiri", "MANDIRI 0000000000 a.n. Nama Pemilik"},
	{"pay_dana", "DANA 08xxxxxxxxxx a.n. Nama Pemilik"},
	{"pay_gopay", "GOPAY 08xxxxxxxxxx a.n. Nama Pemilik"},
	{"pay_linkaja", "LINK AJA 08xxxxxxxxxx a.n. Nama Pemilik"},
	{"pay_qris_image", ""},
	{"trial_enabled", "0"},
	{"trial_days", "1"},
	{"vpn_account_days", "30"},
	{"vpn_port_limit", "3"},
	{"telegram_enabled", "0"},
	{"telegram_bot_token", ""},
	{"telegram_chat_id", ""},
	{"telegram_last_chr_alert", ""},
	{"admin_totp_enabled", "0"},
	{"admin_totp_secret", ""},
	{"turnstile_enabled", "0"},
	{"turnstile_site_key", ""},
	{"turnstile_secret_key", ""},
}

var appLocation = time.FixedZone("Asia/Jakarta", 7*3600)

func appNow() time.Time {
	return time.Now().In(appLocation)
}

// utcNowISO returns current time in WIB (Asia/Jakarta) formatted as "%Y-%m-%d %H:%M:%S".
// Name kept for compatibility across codebase.
func utcNowISO() string {
	return appNow().Format("2006-01-02 15:04:05")
}

func parseAppTime(s string) (time.Time, error) {
	return time.ParseInLocation("2006-01-02 15:04:05", strings.TrimSpace(s), appLocation)
}

// OpenDB opens (or creates) the SQLite database and initializes the schema.
func OpenDB() (*sql.DB, error) {
	_ = osMkdirAll(DATA_DIR, 0o755)
	db, err := sql.Open("sqlite", DB_PATH)
	if err != nil {
		return nil, err
	}
	db.Exec("PRAGMA journal_mode=WAL")
	db.Exec("PRAGMA foreign_keys=ON")
	if err := initSchema(db); err != nil {
		db.Close()
		return nil, err
	}
	// lightweight migrations
	db.Exec("ALTER TABLE deposits ADD COLUMN proof_image TEXT NOT NULL DEFAULT ''")
	db.Exec("ALTER TABLE users ADD COLUMN trial_used INTEGER NOT NULL DEFAULT 0")
	db.Exec(`CREATE TABLE IF NOT EXISTS notification_events (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		event_key  TEXT NOT NULL UNIQUE,
		created_at TEXT NOT NULL
	)`)
	db.Exec(`CREATE TABLE IF NOT EXISTS traffic_samples (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		vpn_account_id INTEGER NOT NULL,
		ppp_username TEXT NOT NULL,
		rx_bytes     INTEGER NOT NULL DEFAULT 0,
		tx_bytes     INTEGER NOT NULL DEFAULT 0,
		sampled_at   TEXT NOT NULL
	)`)
	db.Exec(`CREATE INDEX IF NOT EXISTS idx_traffic_samples_acc_time ON traffic_samples(vpn_account_id, sampled_at)`)
	db.Exec(`CREATE TABLE IF NOT EXISTS login_attempts (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		ip         TEXT NOT NULL,
		username   TEXT NOT NULL,
		success    INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL
	)`)
	db.Exec(`CREATE TABLE IF NOT EXISTS password_resets (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id    INTEGER NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		expires_at TEXT NOT NULL,
		used_at    TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL
	)`)
	db.Exec(`CREATE INDEX IF NOT EXISTS idx_password_resets_token ON password_resets(token_hash)`)
	db.Exec(`CREATE TABLE IF NOT EXISTS audit_logs (
		id             INTEGER PRIMARY KEY AUTOINCREMENT,
		admin_user_id  INTEGER NOT NULL DEFAULT 0,
		admin_username TEXT NOT NULL DEFAULT '',
		action         TEXT NOT NULL,
		target_type    TEXT NOT NULL DEFAULT '',
		target_id      TEXT NOT NULL DEFAULT '',
		detail         TEXT NOT NULL DEFAULT '',
		ip             TEXT NOT NULL DEFAULT '',
		created_at     TEXT NOT NULL
	)`)
	db.Exec(`CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC)`)
	// vpn account expiry/quota
	db.Exec("ALTER TABLE vpn_accounts ADD COLUMN expires_at TEXT NOT NULL DEFAULT ''")
	db.Exec("ALTER TABLE vpn_accounts ADD COLUMN port_limit INTEGER NOT NULL DEFAULT 0")
	// backfill existing vpn accounts with no expiry (30 days from now) to avoid sudden lockout
	db.Exec("UPDATE vpn_accounts SET expires_at = datetime('now', '+30 days') WHERE expires_at = ''")
	return db, nil
}

func initSchema(db *sql.DB) error {
	schema := `
CREATE TABLE IF NOT EXISTS users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	email TEXT NOT NULL UNIQUE,
	full_name TEXT NOT NULL,
	whatsapp TEXT NOT NULL DEFAULT '',
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'user',
	balance INTEGER NOT NULL DEFAULT 0,
	is_active INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS deposits (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	amount INTEGER NOT NULL,
	payment_method TEXT NOT NULL,
	sender_name TEXT NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'pending',
	admin_note TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	verified_at TEXT
);

CREATE TABLE IF NOT EXISTS vpn_accounts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	label TEXT NOT NULL,
	ppp_username TEXT NOT NULL UNIQUE,
	ppp_password TEXT NOT NULL,
	protocol TEXT NOT NULL DEFAULT 'any',
	vpn_ip TEXT NOT NULL UNIQUE,
	status TEXT NOT NULL DEFAULT 'active',
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS port_forwards (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	vpn_account_id INTEGER NOT NULL REFERENCES vpn_accounts(id) ON DELETE CASCADE,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	service_name TEXT NOT NULL,
	public_port INTEGER NOT NULL UNIQUE,
	target_port INTEGER NOT NULL,
	protocol TEXT NOT NULL DEFAULT 'tcp',
	status TEXT NOT NULL DEFAULT 'active',
	auto_renew INTEGER NOT NULL DEFAULT 1,
	price_paid INTEGER NOT NULL DEFAULT 0,
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS transactions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	tx_type TEXT NOT NULL,
	amount INTEGER NOT NULL,
	description TEXT NOT NULL,
	created_at TEXT NOT NULL
);
`
	if _, err := db.Exec(schema); err != nil {
		return err
	}

	for _, s := range DEFAULT_SETTINGS {
		db.Exec("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", s.Key, s.Value)
	}

	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM users WHERE role = 'admin'").Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		pwd := ADMIN_PASSWORD
		if pwd == "" {
			pwd = "change-me"
		}
		hash := hashPassword(pwd)
		_, err := db.Exec(
			"INSERT INTO users (username, email, full_name, whatsapp, password_hash, role, balance, created_at) VALUES (?, ?, ?, ?, ?, 'admin', 0, ?)",
			ADMIN_USERNAME,
			"admin@aletunnel.local",
			"Administrator",
			ADMIN_USERNAME,
			hash,
			utcNowISO(),
		)
		if err != nil {
			return err
		}
	}
	return nil
}

func getSettings(db *sql.DB) (map[string]string, error) {
	rows, err := db.Query("SELECT key, value FROM settings")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]string{}
	for _, s := range DEFAULT_SETTINGS {
		result[s.Key] = s.Value
	}
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		result[key] = value
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// env overrides (useful for running outside docker network)
	if v := os.Getenv("CHR_HOST"); v != "" { result["chr_host"] = v }
	if v := os.Getenv("CHR_API_PORT"); v != "" { result["chr_api_port"] = v }
	if v := os.Getenv("CHR_API_USER"); v != "" { result["chr_api_user"] = v }
	if v := os.Getenv("CHR_API_PASS"); v != "" { result["chr_api_pass"] = v }
	return result, nil
}

func allocateVPNIP(db *sql.DB) (string, error) {
	rows, err := db.Query("SELECT vpn_ip FROM vpn_accounts")
	if err != nil {
		return "", err
	}
	used := map[string]bool{}
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			rows.Close()
			return "", err
		}
		used[ip] = true
	}
	rows.Close()
	for third := 10; third <= 15; third++ {
		for fourth := 10; fourth <= 250; fourth++ {
			candidate := fmt.Sprintf("10.128.%d.%d", third, fourth)
			if !used[candidate] {
				return candidate, nil
			}
		}
	}
	return "", fmt.Errorf("Stok IP VPN penuh")
}

func allocatePublicPort(db *sql.DB, start, end int) (int, error) {
	rows, err := db.Query("SELECT public_port FROM port_forwards")
	if err != nil {
		return 0, err
	}
	used := map[int]bool{}
	for rows.Next() {
		var p int
		if err := rows.Scan(&p); err != nil {
			rows.Close()
			return 0, err
		}
		used[p] = true
	}
	rows.Close()
	for p := start; p <= end; p++ {
		if !used[p] {
			return p, nil
		}
	}
	return 0, fmt.Errorf("Semua port forward (%d-%d) sudah terpakai", start, end)
}

// User is the users table row.
type User struct {
	ID           int
	Username     string
	Email        string
	FullName     string
	Whatsapp     string
	PasswordHash string
	Role         string
	Balance      int
	IsActive     int
	CreatedAt    string
}


func GetSettings(db *sql.DB) (map[string]string, error) { return getSettings(db) }


func osMkdirAll(path string, perm os.FileMode) error { return os.MkdirAll(path, perm) }
