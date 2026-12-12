package app

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func forgotPasswordHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		forgotPasswordSubmit(w, r)
		return
	}
	forgotPasswordPage(w, r)
}

func forgotPasswordPage(w http.ResponseWriter, r *http.Request) {
	// if logged in, go to dashboard
	if _, ok := getCurrentUser(w, r); ok {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings, _ := getSettings(db)
	msg, errMsg := readFlash(w, r)
	renderTemplate(w, "forgot_password.html", map[string]any{
		"settings": settings, "msg": msg, "err": errMsg,
	})
}

func forgotPasswordSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil { http.Redirect(w,r,"/forgot-password",http.StatusSeeOther); return }
	identity := strings.TrimSpace(r.FormValue("identity"))
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings, _ := getSettings(db)

	// always show generic response to avoid user enumeration; but also show link if found (practical for no-email setup)
	genericMsg := "Jika akun ditemukan, link reset password telah dibuat. Silakan gunakan link di bawah."
	var resetURL string
	var foundUserID int
	var foundUsername string
	err = db.QueryRow("SELECT id, username FROM users WHERE (username = ? OR email = ?) AND is_active = 1", identity, identity).Scan(&foundUserID, &foundUsername)
	if err == nil && foundUserID > 0 {
		token, errTok := newTokenHex(24)
		if errTok == nil {
			tokenHash := sha256Hex(token)
			expiresAt := time.Now().UTC().Add(30 * time.Minute).Format("2006-01-02 15:04:05")
			_, _ = db.Exec("DELETE FROM password_resets WHERE user_id = ? AND used_at = ''", foundUserID)
			_, _ = db.Exec("INSERT INTO password_resets (user_id, token_hash, expires_at, used_at, created_at) VALUES (?, ?, ?, '', ?)", foundUserID, tokenHash, expiresAt, utcNowISO())
			// build absolute-ish URL
			scheme := "https"
			if r.TLS == nil && !strings.Contains(r.Host, "localhost") && !strings.HasPrefix(r.Host, "127.") && !strings.HasPrefix(r.Host, "192.168.") {
				// behind proxy usually https; keep https
			}
			if r.Header.Get("X-Forwarded-Proto") != "" { scheme = r.Header.Get("X-Forwarded-Proto") }
			if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") == "" { scheme = "http" }
			resetURL = fmt.Sprintf("%s://%s/reset-password?token=%s", scheme, r.Host, token)
			_ = genericMsg
		}
	}

	// Render same page with result (no flash redirect so we can show link)
	renderTemplate(w, "forgot_password.html", map[string]any{
		"settings": settings,
		"msg": "Jika akun ditemukan, link reset password berhasil dibuat (berlaku 30 menit).",
		"reset_url": resetURL,
		"identity": identity,
	})
}

func resetPasswordHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		resetPasswordSubmit(w, r)
		return
	}
	resetPasswordPage(w, r)
}

func resetPasswordPage(w http.ResponseWriter, r *http.Request) {
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings, _ := getSettings(db)
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	msg, errMsg := readFlash(w, r)

	valid := false
	if token != "" {
		var id int
		var expiresAt string
		err = db.QueryRow("SELECT id, expires_at FROM password_resets WHERE token_hash = ? AND used_at = ''", sha256Hex(token)).Scan(&id, &expiresAt)
		if err == nil {
			if t, e := time.Parse("2006-01-02 15:04:05", expiresAt); e == nil && time.Now().UTC().Before(t) {
				valid = true
			} else {
				errMsg = "Link reset password sudah kadaluarsa."
			}
		} else if err == sql.ErrNoRows {
			errMsg = "Link reset password tidak valid atau sudah digunakan."
		}
	}
	renderTemplate(w, "reset_password.html", map[string]any{
		"settings": settings, "token": token, "valid": valid, "msg": msg, "err": errMsg,
	})
}

func resetPasswordSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil { http.Redirect(w,r,"/login",http.StatusSeeOther); return }
	token := strings.TrimSpace(r.FormValue("token"))
	password := r.FormValue("password")
	confirm := r.FormValue("confirm_password")
	if password == "" || len(password) < 6 {
		renderResetErr(w, r, token, "Password minimal 6 karakter.")
		return
	}
	if password != confirm {
		renderResetErr(w, r, token, "Konfirmasi password tidak sama.")
		return
	}
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	var id int
	var userID int
	var expiresAt string
	err = db.QueryRow("SELECT id, user_id, expires_at FROM password_resets WHERE token_hash = ? AND used_at = ''", sha256Hex(token)).Scan(&id, &userID, &expiresAt)
	if err != nil {
		renderResetErr(w, r, token, "Link reset password tidak valid atau sudah digunakan.")
		return
	}
	if t, e := time.Parse("2006-01-02 15:04:05", expiresAt); e != nil || time.Now().UTC().After(t) {
		renderResetErr(w, r, token, "Link reset password sudah kadaluarsa.")
		return
	}
	hash := hashPassword(password)
	if hash == "" { renderResetErr(w, r, token, "Gagal memproses password."); return }
	_, _ = db.Exec("UPDATE users SET password_hash = ? WHERE id = ?", hash, userID)
	_, _ = db.Exec("UPDATE password_resets SET used_at = ? WHERE id = ?", utcNowISO(), id)
	_, _ = db.Exec("UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at = ''", utcNowISO(), userID)
	redirectWithMsg(w, r, "/login", "Password berhasil direset. Silakan login.", "")
}

func renderResetErr(w http.ResponseWriter, r *http.Request, token, msg string) {
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings, _ := getSettings(db)
	renderTemplate(w, "reset_password.html", map[string]any{
		"settings": settings, "token": token, "valid": token != "", "err": msg,
	})
}
