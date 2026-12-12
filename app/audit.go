package app

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"net/http"
)

func logAudit(db *sql.DB, r *http.Request, admin *User, action, targetType, targetID, detail string) {
	if admin == nil { return }
	ip := ""
	if r != nil { ip = clientIP(r) }
	_, _ = db.Exec(`INSERT INTO audit_logs (admin_user_id, admin_username, action, target_type, target_id, detail, ip, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, admin.ID, admin.Username, action, targetType, targetID, detail, ip, utcNowISO())
}

func newTokenHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil { return "", err }
	return hex.EncodeToString(b), nil
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
