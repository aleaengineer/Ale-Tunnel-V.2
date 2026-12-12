package app

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const COOKIE_NAME = "ale_session_v2"

// formatIDR mirrors format_idr().
func formatIDR(value int) string {
	s := fmt.Sprintf("%d", value)
	out := ""
	count := 0
	for i := len(s) - 1; i >= 0; i-- {
		out = string(s[i]) + out
		count++
		if count > 0 && count%3 == 0 && i > 0 {
			out = "." + out
		}
	}
	return "Rp " + out
}

// parseUTC parses stored app time (WIB/Asia-Jakarta). Name kept for compatibility.
func parseUTC(dtStr string) (time.Time, error) {
	t, err := time.ParseInLocation("2006-01-02 15:04:05", strings.TrimSpace(dtStr), appLocation)
	if err != nil {
		return time.Time{}, err
	}
	return t, nil
}

// addDaysISO mirrors add_days_iso().
func addDaysISO(baseStr string, days int) string {
	now := appNow()
	start := now
	if baseStr != "" {
		if base, err := parseUTC(baseStr); err == nil {
			if base.After(now) {
				start = base
			}
		}
	}
	return start.AddDate(0, 0, days).Format("2006-01-02 15:04:05")
}

func getCurrentUser(w http.ResponseWriter, r *http.Request) (*User, bool) {
	cookie, err := r.Cookie(COOKIE_NAME)
	if err != nil {
		return nil, false
	}
	token := cookie.Value
	uid, _, ok := verifySession(token)
	if !ok {
		return nil, false
	}
	db, err := OpenDB()
	if err != nil {
		return nil, false
	}
	defer db.Close()
	var u User
	err = db.QueryRow("SELECT id, username, email, full_name, whatsapp, password_hash, role, balance, is_active, created_at FROM users WHERE id = ? AND is_active = 1", uid).Scan(
		&u.ID, &u.Username, &u.Email, &u.FullName, &u.Whatsapp, &u.PasswordHash, &u.Role, &u.Balance, &u.IsActive, &u.CreatedAt,
	)
	if err != nil {
		return nil, false
	}
	// Sliding session: refresh cookie on activity (idle timeout 1 hour)
	setSessionCookie(w, &u)
	return &u, true
}

func setSessionCookie(w http.ResponseWriter, user *User) {
	token := signSession(user.ID, user.Role)
	http.SetCookie(w, &http.Cookie{
		Name:     COOKIE_NAME,
		Value:    token,
		Path:     "/",
		MaxAge:   1 * 60 * 60,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

type flashPayload struct {
	Msg string `json:"msg,omitempty"`
	Err string `json:"err,omitempty"`
}

func setFlash(w http.ResponseWriter, msg string, errMsg string) {
	if msg == "" && errMsg == "" { return }
	b, _ := json.Marshal(flashPayload{Msg: msg, Err: errMsg})
	http.SetCookie(w, &http.Cookie{
		Name:     "ale_flash",
		Value:    base64.RawURLEncoding.EncodeToString(b),
		Path:     "/",
		MaxAge:   60,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func readFlash(w http.ResponseWriter, r *http.Request) (string, string) {
	c, err := r.Cookie("ale_flash")
	if err != nil || c.Value == "" {
		return "", ""
	}
	// clear cookie
	http.SetCookie(w, &http.Cookie{Name: "ale_flash", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	b, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil { return "", "" }
	var p flashPayload
	if json.Unmarshal(b, &p) != nil { return "", "" }
	return p.Msg, p.Err
}

func redirectWithMsg(w http.ResponseWriter, r *http.Request, path string, msg string, errMsg string) {
	setFlash(w, msg, errMsg)
	http.Redirect(w, r, path, http.StatusSeeOther)
}

// renderHTML is a placeholder until templates are ported.
func renderHTML(w http.ResponseWriter, status int, title string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<html><head><title>%s</title></head><body>%s</body></html>", title, title)
}

// atoi converts a string to int, returning 0 on error.
func atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func landingPage(w http.ResponseWriter, r *http.Request) {
	user, _ := getCurrentUser(w, r)
	db, err := OpenDB()
	if err != nil { http.Error(w, "db error", 500); return }
	defer db.Close()
	settings, err := getSettings(db)
	if err != nil { http.Error(w, "db error", 500); return }
	portCount := atoi(settings["port_range_end"]) - atoi(settings["port_range_start"]) + 1
	price := atoi(settings["price_per_port_30d"])
	var userMap any
	if user != nil { userMap = userToMap(user) }
	trialEnabled := settings["trial_enabled"] == "1"
	trialDays := atoi(settings["trial_days"])
	if trialDays <= 0 { trialDays = 1 }
	renderTemplate(w, "index.html", map[string]any{
		"user": userMap, "settings": settings, "port_count": portCount, "price": price,
		"trial_enabled": trialEnabled, "trial_days": trialDays,
	})
}

func newLoginCaptcha(w http.ResponseWriter) (string, string) {
	a := 2 + time.Now().UnixNano()%8
	b := 1 + time.Now().UnixNano()%7
	ans := fmt.Sprintf("%d", a+b)
	exp := time.Now().Add(10 * time.Minute).Unix()
	payload := ans + ":" + fmt.Sprintf("%d", exp)
	mac := hmac.New(sha256.New, []byte(SECRET_KEY))
	mac.Write([]byte("captcha:" + payload))
	sig := fmt.Sprintf("%x", mac.Sum(nil))
	token := base64.RawURLEncoding.EncodeToString([]byte(payload + ":" + sig))
	http.SetCookie(w, &http.Cookie{Name:"ale_captcha", Value:token, Path:"/", MaxAge:600, HttpOnly:true, SameSite:http.SameSiteLaxMode})
	return fmt.Sprintf("%d + %d = ?", a, b), token
}

func verifyLoginCaptcha(r *http.Request, answer string) bool {
	c, err := r.Cookie("ale_captcha")
	if err != nil || c.Value == "" { return false }
	b, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil { return false }
	parts := strings.Split(string(b), ":")
	if len(parts) != 3 { return false }
	ans, expS, sig := parts[0], parts[1], parts[2]
	payload := ans + ":" + expS
	mac := hmac.New(sha256.New, []byte(SECRET_KEY))
	mac.Write([]byte("captcha:" + payload))
	expected := fmt.Sprintf("%x", mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(expected)) { return false }
	exp, err := strconv.ParseInt(expS, 10, 64)
	if err != nil || time.Now().Unix() > exp { return false }
	return strings.TrimSpace(answer) == ans
}

func loginPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getCurrentUser(w, r)
	if ok {
		target := "/admin"
		if user.Role != "admin" { target = "/dashboard" }
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings, _ := getSettings(db)
	msg, errMsg := readFlash(w, r)
	captchaQ := ""
	if !turnstileEnabled(settings) {
		captchaQ, _ = newLoginCaptcha(w)
	}
	renderTemplate(w, "login.html", map[string]any{"settings": settings, "msg": msg, "err": errMsg, "captcha_q": captchaQ, "turnstile_enabled": turnstileEnabled(settings)})
}

func loginSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "parse error", 400)
		return
	}
	ident := strings.TrimSpace(r.PostFormValue("identity"))
	password := r.PostFormValue("password")
	captchaAns := r.PostFormValue("captcha")
	turnstileToken := r.PostFormValue("cf-turnstile-response")
	ip := clientIP(r)
	rateKey := ip + "|" + strings.ToLower(ident)
	if blocked, rem := loginBlocked(rateKey); blocked {
		redirectWithMsg(w, r, "/login", "", fmt.Sprintf("Terlalu banyak percobaan login. Coba lagi dalam %d menit.", int(rem.Minutes())+1))
		return
	}
	db, err := OpenDB()
	if err != nil {
		http.Error(w, "db error", 500)
		return
	}
	defer db.Close()
	settings, _ := getSettings(db)
	if turnstileEnabled(settings) {
		if !verifyTurnstile(settings, turnstileToken, ip) {
			recordLoginAttempt(rateKey, false)
			redirectWithMsg(w, r, "/login", "", "Verifikasi Cloudflare Turnstile gagal. Coba lagi.")
			return
		}
	} else {
		if !verifyLoginCaptcha(r, captchaAns) {
			redirectWithMsg(w, r, "/login", "", "Jawaban captcha salah.")
			return
		}
	}
	var u User
	err = db.QueryRow("SELECT id, username, email, full_name, whatsapp, password_hash, role, balance, is_active, created_at FROM users WHERE username = ? OR email = ? LIMIT 1", ident, ident).Scan(
		&u.ID, &u.Username, &u.Email, &u.FullName, &u.Whatsapp, &u.PasswordHash, &u.Role, &u.Balance, &u.IsActive, &u.CreatedAt,
	)
	if err != nil || !verifyPassword(password, u.PasswordHash) {
		recordLoginAttempt(rateKey, false)
		// alert failed admin login attempt (if identity matches admin username/email hint)
		if strings.EqualFold(ident, "admin") || strings.Contains(strings.ToLower(ident), "admin") {
			sendTelegram(settings, fmt.Sprintf("⚠️ Login admin gagal\nIdentitas: %s\nIP: %s\nWaktu: %s WIB", ident, ip, utcNowISO()))
		}
		redirectWithMsg(w, r, "/login", "", "Username/email atau password salah.")
		return
	}
	if u.IsActive != 1 {
		recordLoginAttempt(rateKey, false)
		redirectWithMsg(w, r, "/login", "", "Akun Anda sedang dinonaktifkan oleh admin.")
		return
	}
	// Admin 2FA
	if u.Role == "admin" {
		if settings["admin_totp_enabled"] == "1" && strings.TrimSpace(settings["admin_totp_secret"]) != "" {
			// set pending 2FA cookie
			pending := signSession(u.ID, "2fa")
			http.SetCookie(w, &http.Cookie{Name: "ale_2fa_pending", Value: pending, Path: "/", MaxAge: 5 * 60, HttpOnly: true, SameSite: http.SameSiteLaxMode})
			recordLoginAttempt(rateKey, true)
			http.Redirect(w, r, "/login/2fa", http.StatusSeeOther)
			return
		}
		sendTelegram(settings, fmt.Sprintf("🔐 Login admin berhasil\nUser: %s\nIP: %s\nWaktu: %s WIB", u.Username, ip, utcNowISO()))
	}
	recordLoginAttempt(rateKey, true)
	setSessionCookie(w, &u)
	target := "/admin"
	if u.Role != "admin" {
		target = "/dashboard"
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func registerPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := getCurrentUser(w, r); ok {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings, _ := getSettings(db)
	msg, errMsg := readFlash(w, r)
	renderTemplate(w, "register.html", map[string]any{"settings": settings, "msg": msg, "err": errMsg})
}

func registerSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "parse error", 400)
		return
	}
	uname := strings.TrimSpace(r.PostFormValue("username"))
	mail := strings.TrimSpace(r.PostFormValue("email"))
	fname := strings.TrimSpace(r.PostFormValue("full_name"))
	wa := strings.TrimSpace(r.PostFormValue("whatsapp"))
	password := r.PostFormValue("password")
	if !regexp.MustCompile(`^[a-z0-9_]{3,24}$`).MatchString(uname) {
		redirectWithMsg(w, r, "/register", "", "Username harus 3-24 karakter huruf kecil, angka, atau underscore.")
		return
	}
	if !strings.Contains(mail, "@") || !strings.Contains(mail, ".") {
		redirectWithMsg(w, r, "/register", "", "Format email tidak valid.")
		return
	}
	if len(password) < 6 {
		redirectWithMsg(w, r, "/register", "", "Password minimal 6 karakter.")
		return
	}
	db, err := OpenDB()
	if err != nil {
		http.Error(w, "db error", 500)
		return
	}
	defer db.Close()
	var count int
	db.QueryRow("SELECT COUNT(*) FROM users WHERE username = ? OR email = ?", uname, mail).Scan(&count)
	if count > 0 {
		redirectWithMsg(w, r, "/register", "", "Username atau email sudah terdaftar.")
		return
	}
	hash := hashPassword(password)
	res, err := db.Exec("INSERT INTO users (username, email, full_name, whatsapp, password_hash, role, balance, created_at) VALUES (?, ?, ?, ?, ?, 'user', 0, ?)",
		uname, mail, fname, wa, hash, utcNowISO())
	if err != nil {
		http.Error(w, "db error", 500)
		return
	}
	id64,_ := res.LastInsertId()
	u := User{ID: int(id64), Username: uname, Role: "user"}
	setSessionCookie(w, &u)
	http.Redirect(w, r, "/dashboard?msg=Selamat+datang+di+Ale+Tunnel!", http.StatusSeeOther)
}

func login2FAPage(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("ale_2fa_pending")
	if err != nil || c.Value == "" { http.Redirect(w,r,"/login",http.StatusSeeOther); return }
	uid, role, ok := verifySession(c.Value)
	if !ok || role != "2fa" || uid <= 0 { http.Redirect(w,r,"/login",http.StatusSeeOther); return }
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings, _ := getSettings(db)
	msg, errMsg := readFlash(w, r)
	renderTemplate(w, "login_2fa.html", map[string]any{"settings": settings, "msg": msg, "err": errMsg})
}

func login2FASubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil { http.Error(w,"bad",400); return }
	c, err := r.Cookie("ale_2fa_pending")
	if err != nil || c.Value == "" { http.Redirect(w,r,"/login",http.StatusSeeOther); return }
	uid, role, ok := verifySession(c.Value)
	if !ok || role != "2fa" || uid <= 0 { http.Redirect(w,r,"/login",http.StatusSeeOther); return }
	code := strings.TrimSpace(r.PostFormValue("code"))
	ip := clientIP(r)
	rateKey := "2fa|" + ip + "|" + fmt.Sprintf("%d", uid)
	if blocked, rem := loginBlocked(rateKey); blocked {
		redirectWithMsg(w,r,"/login/2fa","",fmt.Sprintf("Terlalu banyak percobaan. Coba lagi dalam %d menit.", int(rem.Minutes())+1)); return
	}
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings, _ := getSettings(db)
	secret := strings.TrimSpace(settings["admin_totp_secret"])
	if settings["admin_totp_enabled"] != "1" || secret == "" || !verifyTOTP(secret, code) {
		recordLoginAttempt(rateKey, false)
		sendTelegram(settings, fmt.Sprintf("⚠️ 2FA admin gagal\nIP: %s\nWaktu: %s WIB", ip, utcNowISO()))
		redirectWithMsg(w,r,"/login/2fa","","Kode 2FA salah."); return
	}
	var u User
	err = db.QueryRow("SELECT id, username, email, full_name, whatsapp, password_hash, role, balance, is_active, created_at FROM users WHERE id = ? AND is_active = 1", uid).Scan(
		&u.ID, &u.Username, &u.Email, &u.FullName, &u.Whatsapp, &u.PasswordHash, &u.Role, &u.Balance, &u.IsActive, &u.CreatedAt,
	)
	if err != nil { http.Redirect(w,r,"/login",http.StatusSeeOther); return }
	recordLoginAttempt(rateKey, true)
	http.SetCookie(w, &http.Cookie{Name:"ale_2fa_pending", Value:"", Path:"/", MaxAge:-1, HttpOnly:true, SameSite:http.SameSiteLaxMode})
	setSessionCookie(w, &u)
	sendTelegram(settings, fmt.Sprintf("🔐 Login admin berhasil (2FA)\nUser: %s\nIP: %s\nWaktu: %s WIB", u.Username, ip, utcNowISO()))
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: COOKIE_NAME, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

