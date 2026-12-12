package app

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const SESSION_TTL_SECONDS = 1 * 60 * 60

func hashPassword(password string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	digest, err := pbkdf2.Key(sha256.New, password, salt, 200_000, 32)
	if err != nil {
		// fallback (should not happen)
		h := sha256.Sum256([]byte(password))
		digest = h[:]
	}
	return "pbkdf2_sha256$" + base64.StdEncoding.EncodeToString(salt) + "$" + base64.StdEncoding.EncodeToString(digest)
}

func verifyPassword(password, stored string) bool {
	parts := strings.SplitN(stored, "$", 3)
	if len(parts) != 3 || parts[0] != "pbkdf2_sha256" {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil { return false }
	expected, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil { return false }
	actual, err := pbkdf2.Key(sha256.New, password, salt, 200_000, len(expected))
	if err != nil { return false }
	return hmac.Equal(actual, expected)
}

func signSession(userID int, role string) string {
	exp := time.Now().Unix() + SESSION_TTL_SECONDS
	payload := fmt.Sprintf("%d:%s:%d", userID, role, exp)
	mac := hmac.New(sha256.New, []byte(SECRET_KEY))
	mac.Write([]byte(payload))
	sig := fmt.Sprintf("%x", mac.Sum(nil))
	return payload + ":" + sig
}

func verifySession(token string) (int, string, bool) {
	if token == "" { return 0, "", false }
	parts := strings.Split(token, ":")
	if len(parts) != 4 { return 0, "", false }
	uidS, role, expS, sig := parts[0], parts[1], parts[2], parts[3]
	payload := uidS + ":" + role + ":" + expS
	mac := hmac.New(sha256.New, []byte(SECRET_KEY))
	mac.Write([]byte(payload))
	expected := fmt.Sprintf("%x", mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(expected)) {
		return 0, "", false
	}
	exp, err := strconv.ParseInt(expS, 10, 64)
	if err != nil || exp < time.Now().Unix() {
		return 0, "", false
	}
	uid, err := strconv.Atoi(uidS)
	if err != nil { return 0, "", false }
	return uid, role, true
}

// ---- login rate limit ----

type loginRate struct {
	Count        int
	WindowAt     time.Time
	BlockedUntil time.Time
}

var (
	loginRateMu sync.Mutex
	loginRates  = map[string]*loginRate{}
)

func clientIP(r *http.Request) string {
	xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For"))
	if xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}
	host := r.RemoteAddr
	if i := strings.LastIndex(host, ":"); i > -1 {
		return host[:i]
	}
	return host
}

func loginBlocked(key string) (bool, time.Duration) {
	loginRateMu.Lock()
	defer loginRateMu.Unlock()
	lr := loginRates[key]
	if lr == nil { return false, 0 }
	now := time.Now()
	if now.Before(lr.BlockedUntil) {
		return true, time.Until(lr.BlockedUntil)
	}
	return false, 0
}

func recordLoginAttempt(key string, success bool) {
	loginRateMu.Lock()
	defer loginRateMu.Unlock()
	now := time.Now()
	lr := loginRates[key]
	if lr == nil || now.Sub(lr.WindowAt) > 15*time.Minute {
		lr = &loginRate{WindowAt: now}
		loginRates[key] = lr
	}
	if success {
		delete(loginRates, key)
		return
	}
	lr.Count++
	if lr.Count >= 5 {
		lr.BlockedUntil = now.Add(10 * time.Minute)
		lr.Count = 0
		lr.WindowAt = now
	}
}

// ---- TOTP (admin 2FA) ----

func totpSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil { return "", err }
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

func totpCode(secret string, t time.Time) (string, error) {
	secret = strings.TrimSpace(strings.ToUpper(secret))
	secret = strings.ReplaceAll(secret, " ", "")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		key, err = base32.StdEncoding.DecodeString(secret)
		if err != nil { return "", err }
	}
	counter := uint64(t.Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[off])&0x7f)<<24 | (uint32(sum[off+1])&0xff)<<16 | (uint32(sum[off+2])&0xff)<<8 | (uint32(sum[off+3]) & 0xff)
	otp := code % 1000000
	return fmt.Sprintf("%06d", otp), nil
}

func verifyTOTP(secret, code string) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 { return false }
	now := time.Now()
	for _, offset := range []int{-1, 0, 1} {
		c, err := totpCode(secret, now.Add(time.Duration(offset)*30*time.Second))
		if err == nil && c == code { return true }
	}
	return false
}

func totpOTPAuthURL(secret, account, issuer string) string {
	label := issuer + ":" + account
	return fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&digits=6&period=30&algorithm=SHA1", label, secret, issuer)
}

func turnstileEnabled(settings map[string]string) bool {
	return settings["turnstile_enabled"] == "1" && strings.TrimSpace(settings["turnstile_site_key"]) != "" && strings.TrimSpace(settings["turnstile_secret_key"]) != ""
}

func verifyTurnstile(settings map[string]string, token, remoteIP string) bool {
	secret := strings.TrimSpace(settings["turnstile_secret_key"])
	token = strings.TrimSpace(token)
	if secret == "" || token == "" { return false }
	form := url.Values{}
	form.Set("secret", secret)
	form.Set("response", token)
	if strings.TrimSpace(remoteIP) != "" { form.Set("remoteip", remoteIP) }
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post("https://challenges.cloudflare.com/turnstile/v0/siteverify", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil { return false }
	defer resp.Body.Close()
	var out struct { Success bool `json:"success"` }
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil { return false }
	return out.Success
}
