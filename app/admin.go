package app

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func adminPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getCurrentUser(w, r)
	if !ok { http.Redirect(w,r,"/login",http.StatusSeeOther); return }
	if user.Role != "admin" { http.Redirect(w,r,"/dashboard",http.StatusSeeOther); return }
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings,_ := getSettings(db)

	var usersCount, accountsCount, forwardsCount, pendingDeposits, revenue int
	db.QueryRow("SELECT COUNT(*) FROM users WHERE role = 'user'").Scan(&usersCount)
	db.QueryRow("SELECT COUNT(*) FROM vpn_accounts WHERE status = 'active'").Scan(&accountsCount)
	db.QueryRow("SELECT COUNT(*) FROM port_forwards WHERE status = 'active'").Scan(&forwardsCount)
	db.QueryRow("SELECT COUNT(*) FROM deposits WHERE status = 'pending'").Scan(&pendingDeposits)
	db.QueryRow("SELECT COALESCE(SUM(amount), 0) FROM deposits WHERE status = 'approved'").Scan(&revenue)

	pending, _ := queryMaps(db, `SELECT d.*, u.username, u.email, u.whatsapp FROM deposits d JOIN users u ON u.id = d.user_id WHERE d.status = 'pending' ORDER BY d.id ASC`)
	recent, _ := queryMaps(db, `SELECT d.*, u.username FROM deposits d JOIN users u ON u.id = d.user_id WHERE d.status != 'pending' ORDER BY d.id DESC LIMIT 25`)
	users, _ := queryMaps(db, "SELECT * FROM users ORDER BY id DESC")
	accounts, _ := queryMaps(db, `SELECT va.*, u.username FROM vpn_accounts va JOIN users u ON u.id = va.user_id ORDER BY va.id DESC`)
	forwards, _ := queryMaps(db, `SELECT pf.*, u.username, va.ppp_username, va.vpn_ip FROM port_forwards pf JOIN users u ON u.id = pf.user_id JOIN vpn_accounts va ON va.id = pf.vpn_account_id ORDER BY pf.id DESC`)

	chrStatus := map[string]any{"online": false, "active_sessions": map[string]map[string]string{}, "resource": map[string]string{}}
	if live, err := getLiveStatus(settings); err == nil { chrStatus = live }
	activeSessions, _ := chrStatus["active_sessions"].(map[string]map[string]string)
	for _, acc := range accounts {
		sess, ok2 := activeSessions[asStr(acc["ppp_username"])]
		acc["is_online"] = ok2
		if ok2 { acc["uptime"] = sess["uptime"] } else { acc["uptime"] = "-" }
	}

	msg, errMsg := readFlash(w, r)
	renderTemplate(w, "admin.html", map[string]any{
		"user": userToMap(user), "settings": settings,
		"stats": map[string]any{"users": usersCount, "accounts": accountsCount, "forwards": forwardsCount, "pending_deposits": pendingDeposits, "revenue": revenue},
		"pending_deposits": pending, "recent_deposits": recent, "users": users, "accounts": accounts, "forwards": forwards,
		"chr_status": chrStatus, "msg": msg, "err": errMsg,
	})
}

func saveQRISUpload(src io.Reader, filename string) (string, error) {
	ext := strings.ToLower(filepath.Ext(filename))
	if ext == "" { ext = ".png" }
	switch ext {
	case ".png", ".jpg", ".jpeg", ".webp", ".gif":
	default:
		ext = ".png"
	}
	dir := filepath.Join(DATA_DIR, "uploads")
	if err := os.MkdirAll(dir, 0o755); err != nil { return "", err }
	name := "qris" + ext
	dst, err := os.Create(filepath.Join(dir, name))
	if err != nil { return "", err }
	defer dst.Close()
	if _, err := io.Copy(dst, src); err != nil { return "", err }
	return name, nil
}


func formatBytes(b int64) string {
	const unit = 1024
	if b < unit { return fmt.Sprintf("%d B", b) }
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

func buildHealthData(settings map[string]string) map[string]any {
	health := map[string]any{"online": false}
	live, err := getLiveStatus(settings)
	if err != nil {
		health["error"] = err.Error()
		return health
	}
	health = live
	resource, _ := live["resource"].(map[string]string)
	freeMem := int64(atoiSafe(resource["free-memory"], 0))
	totalMem := int64(atoiSafe(resource["total-memory"], 0))
	usedMem := totalMem - freeMem
	memPct := 0
	if totalMem > 0 { memPct = int((usedMem * 100) / totalMem) }
	health["mem_free"] = formatBytes(freeMem)
	health["mem_total"] = formatBytes(totalMem)
	health["mem_used"] = formatBytes(usedMem)
	health["mem_pct"] = memPct
	health["uptime"] = resource["uptime"]
	health["version"] = resource["version"]
	health["board_name"] = resource["board-name"]
	health["cpu"] = resource["cpu"]
	health["cpu_count"] = resource["cpu-count"]
	health["cpu_load"] = resource["cpu-load"]
	health["architecture"] = resource["architecture-name"]
	health["platform"] = resource["platform"]

	ifaces, _ := live["interfaces"].([]map[string]string)
	var ifaceRows []map[string]any
	for _, it := range ifaces {
		rx := int64(atoiSafe(it["rx-byte"], 0))
		tx := int64(atoiSafe(it["tx-byte"], 0))
		ifaceRows = append(ifaceRows, map[string]any{
			"name": it["name"], "type": it["type"], "running": it["running"], "disabled": it["disabled"],
			"rx": formatBytes(rx), "tx": formatBytes(tx), "rx_raw": rx, "tx_raw": tx,
			"mtu": it["mtu"], "mac_address": it["mac-address"], "comment": it["comment"],
		})
	}
	health["interfaces"] = ifaceRows
	return health
}

func adminAuditPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getCurrentUser(w, r)
	if !ok { http.Redirect(w, r, "/login", http.StatusSeeOther); return }
	if user.Role != "admin" { http.Error(w, "forbidden", 403); return }
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings, _ := getSettings(db)
	logs, _ := queryMaps(db, "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200")
	msg, errMsg := readFlash(w, r)
	renderTemplate(w, "admin_audit.html", map[string]any{
		"user": userToMap(user), "settings": settings, "logs": logs, "msg": msg, "err": errMsg,
	})
}

func adminHealthPage(w http.ResponseWriter, r *http.Request, user *User) {
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings,_ := getSettings(db)
	health := buildHealthData(settings)
	msg, errMsg := readFlash(w, r)
	renderTemplate(w, "admin_health.html", map[string]any{
		"user": userToMap(user), "settings": settings, "health": health, "msg": msg, "err": errMsg,
	})
}
func adminAction(w http.ResponseWriter, r *http.Request) {
	user, ok := getCurrentUser(w, r)
	if !ok { http.Redirect(w,r,"/login",http.StatusSeeOther); return }
	if user.Role != "admin" { http.Error(w,"forbidden",403); return }
	path := strings.TrimPrefix(r.URL.Path, "/admin/")
	parts := strings.Split(strings.Trim(path,"/"), "/")

	// GET /admin/health
	if r.Method == http.MethodGet && len(parts) == 1 && parts[0] == "health" {
		adminHealthPage(w, r, user)
		return
	}
	// GET /admin/health/data
	if r.Method == http.MethodGet && len(parts) == 2 && parts[0] == "health" && parts[1] == "data" {
		db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }
		settings,_ := getSettings(db); db.Close()
		health := buildHealthData(settings)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(health)
		return
	}
	// GET /admin/settings
	if r.Method == http.MethodGet && len(parts) == 1 && parts[0] == "settings" {
		db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
		settings,_ := getSettings(db)
		msg, errMsg := readFlash(w, r)
		totpURL := ""
		if sec := strings.TrimSpace(settings["admin_totp_secret"]); sec != "" {
			totpURL = totpOTPAuthURL(sec, "admin", settings["brand_name"])
		}
		renderTemplate(w, "admin_settings.html", map[string]any{"user": userToMap(user), "settings": settings, "msg": msg, "err": errMsg, "totp_url": totpURL})
		return
	}

	if r.Method != http.MethodPost { http.Redirect(w,r,"/admin",http.StatusSeeOther); return }
	r.ParseForm()

	// /admin/deposits/{id}/approve|reject
	if len(parts) == 3 && parts[0] == "deposits" {
		id := atoiSafe(parts[1],0); action := parts[2]
		db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }
		dep, err := queryMap(db, "SELECT * FROM deposits WHERE id = ?", id)
		if err != nil { db.Close(); redirectWithMsg(w,r,"/admin","","Data deposit tidak ditemukan."); return }
		nowISO := utcNowISO()
		if action == "approve" {
			if asStr(dep["status"]) != "pending" { db.Close(); redirectWithMsg(w,r,"/admin","","Deposit ini sudah diproses sebelumnya."); return }
			note := strings.TrimSpace(r.PostFormValue("admin_note")); if note=="" { note="Transfer diverifikasi" }
			db.Exec("UPDATE deposits SET status = 'approved', admin_note = ?, verified_at = ? WHERE id = ?", note, nowISO, id)
			db.Exec("UPDATE users SET balance = balance + ? WHERE id = ?", asInt(dep["amount"]), asInt(dep["user_id"]))
			db.Exec("INSERT INTO transactions (user_id, tx_type, amount, description, created_at) VALUES (?, 'deposit', ?, ?, ?)", asInt(dep["user_id"]), asInt(dep["amount"]), fmt.Sprintf("Top-up disetujui (#%d via %s)", id, asStr(dep["payment_method"])), nowISO)
			settings, _ := getSettings(db)
			u, _ := queryMap(db, "SELECT username FROM users WHERE id = ?", asInt(dep["user_id"]))
			sendTelegram(settings, fmt.Sprintf("✅ Top-up disetujui\nOrder: TRX-%d-%s\nUser: %s\nNominal: %s\nMetode: %s", id, depositDateCode(asStr(dep["created_at"])), asStr(u["username"]), formatIDR(asInt(dep["amount"])), asStr(dep["payment_method"])) )
			logAudit(db, r, user, "deposit_approve", "deposit", fmt.Sprint(id), fmt.Sprintf("user=%s amount=%s", asStr(u["username"]), formatIDR(asInt(dep["amount"]))))
			db.Close()
			redirectWithMsg(w,r,"/admin", fmt.Sprintf("Top-up #%d (%s) disetujui.", id, formatIDR(asInt(dep["amount"]))), ""); return
		}
		if action == "reject" {
			if asStr(dep["status"]) != "pending" { db.Close(); redirectWithMsg(w,r,"/admin","","Deposit tidak valid atau sudah diproses."); return }
			note := strings.TrimSpace(r.PostFormValue("admin_note")); if note=="" { note="Bukti/dana tidak ditemukan" }
			db.Exec("UPDATE deposits SET status = 'rejected', admin_note = ?, verified_at = ? WHERE id = ?", note, nowISO, id)
			settings, _ := getSettings(db)
			u, _ := queryMap(db, "SELECT username FROM users WHERE id = ?", asInt(dep["user_id"]))
			sendTelegram(settings, fmt.Sprintf("❌ Top-up ditolak\nOrder: TRX-%d-%s\nUser: %s\nNominal: %s\nAlasan: %s", id, depositDateCode(asStr(dep["created_at"])), asStr(u["username"]), formatIDR(asInt(dep["amount"])), note))
			logAudit(db, r, user, "deposit_reject", "deposit", fmt.Sprint(id), fmt.Sprintf("user=%s amount=%s reason=%s", asStr(u["username"]), formatIDR(asInt(dep["amount"])), note))
			db.Close()
			redirectWithMsg(w,r,"/admin", fmt.Sprintf("Top-up #%d ditolak.", id), ""); return
		}
		db.Close(); http.NotFound(w,r); return
	}

	// /admin/users/{id}/balance|toggle
	if len(parts) == 3 && parts[0] == "users" {
		id := atoiSafe(parts[1],0); action := parts[2]
		db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }
		urow, err := queryMap(db, "SELECT * FROM users WHERE id = ?", id)
		if err != nil { db.Close(); redirectWithMsg(w,r,"/admin","","User tidak ditemukan."); return }
		if action == "balance" {
			delta := atoiSafe(r.PostFormValue("delta"), 0)
			reason := strings.TrimSpace(r.PostFormValue("reason")); if reason=="" { reason="Penyesuaian admin" }
			if delta == 0 { db.Close(); redirectWithMsg(w,r,"/admin","","Nominal perubahan saldo tidak boleh 0."); return }
			newBal := asInt(urow["balance"]) + delta; if newBal < 0 { newBal = 0 }
			actualDelta := newBal - asInt(urow["balance"])
			db.Exec("UPDATE users SET balance = ? WHERE id = ?", newBal, id)
			db.Exec("INSERT INTO transactions (user_id, tx_type, amount, description, created_at) VALUES (?, 'admin_adjust', ?, ?, ?)", id, actualDelta, reason, utcNowISO())
			logAudit(db, r, user, "user_balance_adjust", "user", fmt.Sprint(id), fmt.Sprintf("username=%s delta=%d new_balance=%d reason=%s", asStr(urow["username"]), actualDelta, newBal, reason))
			db.Close()
			redirectWithMsg(w,r,"/admin", fmt.Sprintf("Saldo %s diperbarui menjadi %s.", asStr(urow["username"]), formatIDR(newBal)), ""); return
		}
		if action == "toggle" {
			if user.ID == id { db.Close(); redirectWithMsg(w,r,"/admin","","Tidak dapat menonaktifkan akun admin sendiri."); return }
			newState := 0; if asInt(urow["is_active"]) == 0 { newState = 1 }
			db.Exec("UPDATE users SET is_active = ? WHERE id = ?", newState, id)
			logAudit(db, r, user, "user_toggle_active", "user", fmt.Sprint(id), fmt.Sprintf("username=%s is_active=%d", asStr(urow["username"]), newState))
			db.Close()
			redirectWithMsg(w,r,"/admin", fmt.Sprintf("Status user %s diperbarui.", asStr(urow["username"])), ""); return
		}
		db.Close(); http.NotFound(w,r); return
	}

	// /admin/2fa/generate|enable|disable
	if len(parts) == 2 && parts[0] == "2fa" {
		action := parts[1]
		db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }
		settings, _ := getSettings(db)
		switch action {
		case "generate":
			sec, err := totpSecret()
			if err != nil { db.Close(); redirectWithMsg(w,r,"/admin/settings","","Gagal generate secret 2FA."); return }
			db.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", "admin_totp_secret", sec)
			db.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", "admin_totp_enabled", "0")
			db.Close()
			redirectWithMsg(w,r,"/admin/settings","Secret 2FA baru dibuat. Scan/masukkan secret ke authenticator lalu masukkan kode untuk mengaktifkan.",""); return
		case "enable":
			code := strings.TrimSpace(r.PostFormValue("code"))
			sec := strings.TrimSpace(settings["admin_totp_secret"])
			if sec == "" { db.Close(); redirectWithMsg(w,r,"/admin/settings","","Generate secret 2FA dulu."); return }
			if !verifyTOTP(sec, code) { db.Close(); redirectWithMsg(w,r,"/admin/settings","","Kode 2FA tidak valid. Pastikan waktu server/HP sinkron."); return }
			db.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", "admin_totp_enabled", "1")
			logAudit(db, r, user, "admin_2fa_enable", "admin", fmt.Sprint(user.ID), "2FA enabled")
			db.Close()
			sendTelegram(settings, fmt.Sprintf("🔐 2FA admin diaktifkan\nWaktu: %s WIB", utcNowISO()))
			redirectWithMsg(w,r,"/admin/settings","2FA admin berhasil diaktifkan.",""); return
		case "disable":
			code := strings.TrimSpace(r.PostFormValue("code"))
			sec := strings.TrimSpace(settings["admin_totp_secret"])
			if settings["admin_totp_enabled"] == "1" && sec != "" && !verifyTOTP(sec, code) {
				db.Close(); redirectWithMsg(w,r,"/admin/settings","","Kode 2FA tidak valid untuk menonaktifkan."); return
			}
			db.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", "admin_totp_enabled", "0")
			logAudit(db, r, user, "admin_2fa_disable", "admin", fmt.Sprint(user.ID), "2FA disabled")
			db.Close()
			sendTelegram(settings, fmt.Sprintf("⚠️ 2FA admin dinonaktifkan\nWaktu: %s WIB", utcNowISO()))
			redirectWithMsg(w,r,"/admin/settings","2FA admin dinonaktifkan.",""); return
		}
		db.Close(); http.NotFound(w,r); return
	}

	// /admin/telegram/test
	if len(parts) == 2 && parts[0] == "telegram" && parts[1] == "test" {
		db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }
		settings, _ := getSettings(db)
		db.Close()
		if !telegramEnabled(settings) {
			redirectWithMsg(w,r,"/admin/settings","","Telegram belum aktif / token/chat ID kosong."); return
		}
		sendTelegram(settings, fmt.Sprintf("🔔 Test notifikasi Ale Tunnel\nWaktu: %s WIB\nStatus: Telegram terhubung.", utcNowISO()))
		db2, _ := OpenDB(); if db2 != nil { logAudit(db2, r, user, "telegram_test", "settings", "telegram", "Test notification sent"); db2.Close() }
		redirectWithMsg(w,r,"/admin/settings","Test notifikasi Telegram dikirim (cek bot/group).",""); return
	}

	// /admin/settings
	if len(parts) == 1 && parts[0] == "settings" {
		_ = r.ParseMultipartForm(10 << 20)
		db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }
		updates := map[string]string{
			"brand_name": strings.TrimSpace(r.FormValue("brand_name")),
			"server_host": strings.TrimSpace(r.FormValue("server_host")),
			"l2tp_ipsec_secret": strings.TrimSpace(r.FormValue("l2tp_ipsec_secret")),
			"l2tp_port": strings.TrimSpace(r.FormValue("l2tp_port")),
			"sstp_port": strings.TrimSpace(r.FormValue("sstp_port")),
			"port_range_start": strings.TrimSpace(r.FormValue("port_range_start")),
			"port_range_end": strings.TrimSpace(r.FormValue("port_range_end")),
			"price_per_port_30d": strings.TrimSpace(r.FormValue("price_per_port_30d")),
			"vpn_account_days": strings.TrimSpace(r.FormValue("vpn_account_days")),
			"vpn_port_limit": strings.TrimSpace(r.FormValue("vpn_port_limit")),
			"bank_info": strings.TrimSpace(r.FormValue("bank_info")),
			"admin_whatsapp": strings.TrimSpace(r.FormValue("admin_whatsapp")),
			"chr_host": strings.TrimSpace(r.FormValue("chr_host")),
			"chr_api_port": strings.TrimSpace(r.FormValue("chr_api_port")),
			"chr_api_user": strings.TrimSpace(r.FormValue("chr_api_user")),
			"chr_api_pass": r.FormValue("chr_api_pass"),
			"pay_bri": strings.TrimSpace(r.FormValue("pay_bri")),
			"pay_mandiri": strings.TrimSpace(r.FormValue("pay_mandiri")),
			"pay_dana": strings.TrimSpace(r.FormValue("pay_dana")),
			"pay_gopay": strings.TrimSpace(r.FormValue("pay_gopay")),
			"pay_linkaja": strings.TrimSpace(r.FormValue("pay_linkaja")),
			"trial_enabled": strings.TrimSpace(r.FormValue("trial_enabled")),
			"trial_days": strings.TrimSpace(r.FormValue("trial_days")),
			"telegram_enabled": strings.TrimSpace(r.FormValue("telegram_enabled")),
			"telegram_bot_token": strings.TrimSpace(r.FormValue("telegram_bot_token")),
			"telegram_chat_id": strings.TrimSpace(r.FormValue("telegram_chat_id")),
			"turnstile_enabled": strings.TrimSpace(r.FormValue("turnstile_enabled")),
			"turnstile_site_key": strings.TrimSpace(r.FormValue("turnstile_site_key")),
			"turnstile_secret_key": strings.TrimSpace(r.FormValue("turnstile_secret_key")),
		}
		for k,v := range updates {
			if k=="brand_name" && v=="" { v="Ale Tunnel" }
			db.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", k, v)
		}
		// QRIS image upload (optional)
		if file, header, err := r.FormFile("qris_image"); err == nil {
			defer file.Close()
			_ = header
			fn, err := saveQRISUpload(file, header.Filename)
			if err == nil && fn != "" {
				db.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", "pay_qris_image", fn)
			}
		}
		logAudit(db, r, user, "settings_update", "settings", "main", "Admin updated settings")
		db.Close()
		redirectWithMsg(w,r,"/admin/settings","Pengaturan server & harga berhasil disimpan.",""); return
	}

	// /admin/chr/sync-all
	if len(parts) == 2 && parts[0] == "chr" && parts[1] == "sync-all" {
		db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }
		settings,_ := getSettings(db)
		accounts, _ := queryMaps(db, "SELECT * FROM vpn_accounts")
		forwards, _ := queryMaps(db, "SELECT pf.*, va.vpn_ip FROM port_forwards pf JOIN vpn_accounts va ON va.id = pf.vpn_account_id")
		if err := ensureCHRBaseConfig(settings); err != nil { db.Close(); redirectWithMsg(w,r,"/admin","",fmt.Sprintf("Sync CHR gagal: %v", err)); return }
		for _, acc := range accounts {
			var activeCount int
			_ = db.QueryRow("SELECT COUNT(*) FROM port_forwards WHERE vpn_account_id = ? AND status = 'active'", asInt(acc["id"])).Scan(&activeCount)
			syncPppSecret(settings, asInt(acc["id"]), asStr(acc["ppp_username"]), asStr(acc["ppp_password"]), asStr(acc["vpn_ip"]), asStr(acc["protocol"]), activeCount > 0)
		}
		for _, pf := range forwards {
			syncPortForward(settings, asInt(pf["id"]), asInt(pf["public_port"]), asStr(pf["vpn_ip"]), asInt(pf["target_port"]), asStr(pf["protocol"]), asStr(pf["status"])=="active")
		}
		db.Close()
		redirectWithMsg(w,r,"/admin","Seluruh akun VPN dan port forward berhasil di-sync ke CHR.",""); return
	}

	http.NotFound(w,r)
}
