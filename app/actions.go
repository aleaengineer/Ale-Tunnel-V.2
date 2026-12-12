package app

import (
	crand "crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func atoiSafe(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil { return def }
	return n
}

func saveDepositProof(src io.Reader, filename string) (string, error) {
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".png", ".jpg", ".jpeg", ".webp", ".gif":
	default:
		ext = ".jpg"
	}
	dir := filepath.Join(DATA_DIR, "uploads")
	if err := os.MkdirAll(dir, 0o755); err != nil { return "", err }
	name := fmt.Sprintf("deposit_%d%s", time.Now().UnixNano(), ext)
	dst, err := os.Create(filepath.Join(dir, name))
	if err != nil { return "", err }
	defer dst.Close()
	if _, err := io.Copy(dst, src); err != nil { return "", err }
	return name, nil
}

func createDeposit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { http.Redirect(w,r,"/dashboard",http.StatusSeeOther); return }
	user, ok := getCurrentUser(w, r); if !ok { http.Redirect(w,r,"/login",http.StatusSeeOther); return }
	// block if there is still a pending deposit
	{
		db, err := OpenDB(); if err == nil {
			var pendingID int
			errPend := db.QueryRow("SELECT id FROM deposits WHERE user_id = ? AND status = 'pending' ORDER BY id DESC LIMIT 1", user.ID).Scan(&pendingID)
			db.Close()
			if errPend == nil && pendingID > 0 {
				http.Redirect(w, r, fmt.Sprintf("/deposits/%d/wait", pendingID), http.StatusSeeOther)
				return
			}
		}
	}
	if err := r.ParseMultipartForm(10 << 20); err != nil {
		// fallback for non-multipart
		r.ParseForm()
	}
	amount := atoiSafe(r.FormValue("amount"), 0)
	paymentMethod := strings.TrimSpace(r.FormValue("payment_method"))
	senderName := strings.TrimSpace(r.FormValue("sender_name"))
	note := strings.TrimSpace(r.FormValue("note"))
	if amount < 5000 || amount > 10_000_000 {
		redirectWithMsg(w,r,"/topup","","Nominal top-up antara Rp 5.000 - Rp 10.000.000."); return
	}
	if senderName == "" { redirectWithMsg(w,r,"/topup","","Nama pengirim wajib diisi."); return }

	proofImage := ""
	file, header, err := r.FormFile("proof_image")
	if err == nil {
		defer file.Close()
		fn, err2 := saveDepositProof(file, header.Filename)
		if err2 != nil { redirectWithMsg(w,r,"/topup","","Gagal menyimpan bukti transfer."); return }
		proofImage = fn
	} else {
		redirectWithMsg(w,r,"/topup","","Bukti transfer wajib diupload."); return
	}

	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	createdAt := utcNowISO()
	res, err := db.Exec(`INSERT INTO deposits (user_id, amount, payment_method, sender_name, note, proof_image, status, created_at)
		VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)`, user.ID, amount, paymentMethod, senderName, note, proofImage, createdAt)
	if err != nil { redirectWithMsg(w,r,"/topup","","Gagal menyimpan permintaan top-up."); return }
	depID, _ := res.LastInsertId()
	settings, _ := getSettings(db)
	sendTelegram(settings, fmt.Sprintf("🧾 Top-up baru masuk (menunggu verifikasi)\nOrder: TRX-%d-%s\nUser: %s\nNominal: %s\nMetode: %s\nPengirim: %s", depID, depositDateCode(createdAt), user.Username, formatIDR(amount), paymentMethod, senderName))
	http.Redirect(w, r, fmt.Sprintf("/deposits/%d/wait", depID), http.StatusSeeOther)
}

// --- VPN account + optional port order (merged form) ---
func resolveServiceSelection(servicePreset, customTargetPort, serviceName string) (int, string, error) {
	if servicePreset == "custom" {
		raw := strings.TrimSpace(customTargetPort)
		if raw == "" {
			return 0, "", fmt.Errorf("Port tujuan kosong.")
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 65535 { return 0,"",fmt.Errorf("Port tujuan custom harus berupa angka 1-65535.") }
		label := strings.TrimSpace(serviceName)
		if label == "" { label = fmt.Sprintf("Custom (%d)", n) }
		if len(label) > 32 { label = label[:32] }
		return n, label, nil
	}
	n, err := strconv.Atoi(servicePreset)
	if err != nil || n < 1 || n > 65535 { return 0,"",fmt.Errorf("Port tujuan tidak valid.") }
	label := SERVICE_PRESET_LABELS[servicePreset]
	if label == "" { label = fmt.Sprintf("Port %d", n) }
	return n, label, nil
}

func createPortForwardRecord(db *sql.DB, settings map[string]string, acc map[string]any, targetPort int, svcLabel string, autoRenew string) (int, int, error) {
	price := atoiSafe(settings["price_per_port_30d"], 2000)
	var balance int
	if err := db.QueryRow("SELECT balance FROM users WHERE id = ?", asInt(acc["user_id"])).Scan(&balance); err != nil { return 0,0,err }
	if balance < price { return 0,0,fmt.Errorf("Saldo tidak cukup (butuh %s). Silakan top-up manual terlebih dahulu.", formatIDR(price)) }
	publicPort, err := allocatePublicPort(db, atoiSafe(settings["port_range_start"],10000), atoiSafe(settings["port_range_end"],10049))
	if err != nil { return 0,0,err }
	nowISO := utcNowISO()
	expISO := addDaysISO("", 30)
	ar := 0; if autoRenew != "" { ar = 1 }
	_, err = db.Exec("UPDATE users SET balance = balance - ? WHERE id = ?", price, asInt(acc["user_id"]))
	if err != nil { return 0,0,err }
	res, err := db.Exec(`INSERT INTO port_forwards (vpn_account_id, user_id, service_name, public_port, target_port, protocol, status, auto_renew, price_paid, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, 'tcp', 'active', ?, ?, ?, ?)`, asInt(acc["id"]), asInt(acc["user_id"]), svcLabel, publicPort, targetPort, ar, price, expISO, nowISO)
	if err != nil { return 0,0,err }
	pfID64, _ := res.LastInsertId()
	pfID := int(pfID64)
	_, _ = db.Exec(`INSERT INTO transactions (user_id, tx_type, amount, description, created_at) VALUES (?, 'order_port', ?, ?, ?)`,
		asInt(acc["user_id"]), -price, fmt.Sprintf("Order remote port :%d -> :%d (%s)", publicPort, targetPort, asStr(acc["label"])), nowISO)
	return pfID, publicPort, nil
}

func createVPNAccount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { http.Redirect(w,r,"/dashboard",http.StatusSeeOther); return }
	user, ok := getCurrentUser(w, r); if !ok { http.Redirect(w,r,"/login",http.StatusSeeOther); return }
	r.ParseForm()
	label := strings.TrimSpace(r.PostFormValue("label"))
	protocol := r.PostFormValue("protocol")
	if protocol == "" { protocol = "l2tp" }
	pppPassword := strings.TrimSpace(r.PostFormValue("ppp_password"))
	servicePreset := strings.TrimSpace(r.PostFormValue("service_preset"))
	customTargetPort := r.PostFormValue("custom_target_port")
	serviceName := r.PostFormValue("service_name")
	autoRenew := r.PostFormValue("auto_renew")

	if len(label) > 40 { label = label[:40] }
	if label == "" { redirectWithMsg(w,r,"/dashboard","","Nama perangkat/label wajib diisi."); return }
	if protocol != "l2tp" && protocol != "sstp" { redirectWithMsg(w,r,"/dashboard","","Protokol harus dipilih: L2TP/IPsec atau SSTP."); return }

	var targetPort *int
	var svcLabel string
	wantPort := servicePreset != ""
	if servicePreset == "custom" && strings.TrimSpace(customTargetPort) == "" {
		wantPort = false
	}
	if wantPort {
		tp, sl, err := resolveServiceSelection(servicePreset, customTargetPort, serviceName)
		if err != nil { redirectWithMsg(w,r,"/dashboard","",err.Error()); return }
		targetPort = &tp; svcLabel = sl
		// check balance before creating account
		db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }
		settings,_ := getSettings(db)
		price := atoiSafe(settings["price_per_port_30d"],2000)
		var balance int
		db.QueryRow("SELECT balance FROM users WHERE id = ?", user.ID).Scan(&balance)
		db.Close()
		if balance < price { redirectWithMsg(w,r,"/dashboard","",fmt.Sprintf("Saldo tidak cukup (butuh %s). Silakan top-up manual terlebih dahulu.", formatIDR(price))); return }
		// quota sanity (new account will have 1 port)
		limit := atoiSafe(settings["vpn_port_limit"], 0)
		if limit > 0 && limit < 1 { redirectWithMsg(w,r,"/dashboard","","Batas port akun VPN tidak valid."); return }
	}

	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }
	settings, _ := getSettings(db)
	vpnIP, err := allocateVPNIP(db)
	if err != nil { db.Close(); redirectWithMsg(w,r,"/dashboard","",err.Error()); return }
	if pppPassword == "" { pppPassword = randHex(8) }
	baseUser := fmt.Sprintf("%s%d-aletunnel", user.Username, user.ID)
	pppUser := baseUser
	for i := 2; i < 100; i++ {
		var exists int
		_ = db.QueryRow("SELECT COUNT(*) FROM vpn_accounts WHERE ppp_username = ?", pppUser).Scan(&exists)
		if exists == 0 { break }
		pppUser = fmt.Sprintf("%s-%d", baseUser, i)
	}
	vpnDays := atoiSafe(settings["vpn_account_days"], 30)
	if vpnDays <= 0 { vpnDays = 30 }
	portLimit := atoiSafe(settings["vpn_port_limit"], 0)
	if portLimit < 0 { portLimit = 0 }
	expiresAt := addDaysISO("", vpnDays)
	res, err := db.Exec(`INSERT INTO vpn_accounts (user_id, label, ppp_username, ppp_password, protocol, vpn_ip, status, created_at, expires_at, port_limit)
		VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)`, user.ID, label, pppUser, pppPassword, protocol, vpnIP, utcNowISO(), expiresAt, portLimit)
	if err != nil { db.Close(); http.Error(w,"db",500); return }
	accountID64, _ := res.LastInsertId(); accountID := int(accountID64)
	db.Close()

	if err := syncPppSecret(settings, accountID, pppUser, pppPassword, vpnIP, protocol, true); err != nil {
		db2,_ := OpenDB(); if db2!=nil { db2.Exec("DELETE FROM vpn_accounts WHERE id = ?", accountID); db2.Close() }
		redirectWithMsg(w,r,"/dashboard","",fmt.Sprintf("Gagal sync ke CHR RouterOS: %v", err)); return
	}

	msg := fmt.Sprintf("Akun VPN '%s' (%s) berhasil dibuat.", label, pppUser)
	if targetPort != nil {
		db2, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }
		settings2,_ := getSettings(db2)
		acc, err := queryMap(db2, "SELECT * FROM vpn_accounts WHERE id = ?", accountID)
		if err != nil { db2.Close(); redirectWithMsg(w,r,"/dashboard","","Akun VPN tidak ditemukan."); return }
		pfID, publicPort, err := createPortForwardRecord(db2, settings2, acc, *targetPort, svcLabel, autoRenew)
		if err != nil { db2.Close(); redirectWithMsg(w,r,"/dashboard","",err.Error()); return }
		db2.Close()
		if err := syncPortForward(settings2, pfID, publicPort, asStr(acc["vpn_ip"]), *targetPort, "tcp", true); err != nil {
			// refund
			db3,_ := OpenDB(); if db3!=nil {
				price2 := atoiSafe(settings2["price_per_port_30d"],2000)
				db3.Exec("UPDATE users SET balance = balance + ? WHERE id = ?", price2, user.ID)
				db3.Exec("DELETE FROM port_forwards WHERE id = ?", pfID)
				db3.Exec("INSERT INTO transactions (user_id, tx_type, amount, description, created_at) VALUES (?, 'refund', ?, ?, ?)", user.ID, price2, fmt.Sprintf("Refund gagal sync CHR port :%d", publicPort), utcNowISO())
				_ = reconcilePppAccount(db3, settings2, accountID)
				db3.Close()
			}
			redirectWithMsg(w,r,"/dashboard","",fmt.Sprintf("Gagal membuat rule NAT di CHR: %v", err)); return
		}
		msg = fmt.Sprintf("Akun VPN '%s' (%s) berhasil dibuat. Port remote %s:%d -> :%d aktif selama 30 hari!", label, pppUser, settings2["server_host"], publicPort, *targetPort)
		sendTelegram(settings2, fmt.Sprintf("🆕 Order akun VPN + port baru\nUser: %s\nAkun VPN: %s (%s)\nLayanan: %s\nRemote: %s:%d -> :%d\nMasa aktif: 30 hari", user.Username, label, pppUser, svcLabel, settings2["server_host"], publicPort, *targetPort))
	}
	// Pastikan status PPP sesuai: aktif hanya jika ada port aktif
	{
		dbx,_ := OpenDB(); if dbx != nil { _ = reconcilePppAccount(dbx, settings, accountID); dbx.Close() }
	}
	redirectWithMsg(w,r,"/dashboard", msg, "")
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := crand.Read(b); err != nil { return "x" }
	return fmt.Sprintf("%x", b)
}

func vpnAccountAction(w http.ResponseWriter, r *http.Request) {
	// /vpn-accounts/{id}/delete|reset-password
	user, ok := getCurrentUser(w, r); if !ok { http.Redirect(w,r,"/login",http.StatusSeeOther); return }
	if r.Method != http.MethodPost { http.Redirect(w,r,"/dashboard",http.StatusSeeOther); return }
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 3 { http.NotFound(w,r); return }
	accountID := atoiSafe(parts[1], 0)
	action := parts[2]
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }
	settings,_ := getSettings(db)
	acc, err := queryMap(db, "SELECT * FROM vpn_accounts WHERE id = ? AND (user_id = ? OR ? = 'admin')", accountID, user.ID, user.Role)
	if err != nil { db.Close(); redirectWithMsg(w,r,"/dashboard","","Akun VPN tidak ditemukan."); return }

	switch action {
	case "delete":
		pfs, _ := queryMaps(db, "SELECT * FROM port_forwards WHERE vpn_account_id = ?", accountID)
		for _, pf := range pfs {
			_ = deletePortForward(settings, asInt(pf["id"]))
		}
		_ = deletePppSecret(settings, accountID, asStr(acc["ppp_username"]))
		db.Exec("DELETE FROM vpn_accounts WHERE id = ?", accountID)
		db.Close()
		dest := "/dashboard"
		if user.Role == "admin" && strings.HasSuffix(r.Referer(), "/admin") { dest = "/admin" }
		redirectWithMsg(w,r,dest, fmt.Sprintf("Akun VPN %s dihapus. hilang dalam 3 detik", asStr(acc["ppp_username"])), "")
		return
	case "reset-password":
		r.ParseForm()
		newPass := strings.TrimSpace(r.PostFormValue("new_ppp_password"))
		if newPass == "" { newPass = randHex(8) }
		if len(newPass) < 4 || len(newPass) > 64 {
			db.Close(); redirectWithMsg(w,r,"/dashboard","","Password PPP harus 4-64 karakter."); return
		}
		db.Exec("UPDATE vpn_accounts SET ppp_password = ? WHERE id = ?", newPass, accountID)
		// sync to CHR (respect active-port rule)
		_ = reconcilePppAccount(db, settings, accountID)
		// reconcile sets enabled based on active ports but also updates secret; ensure password updated via sync
		// call syncPppSecret directly with correct enabled state
		var activeCount int
		_ = db.QueryRow("SELECT COUNT(*) FROM port_forwards WHERE vpn_account_id = ? AND status = 'active'", accountID).Scan(&activeCount)
		errSync := syncPppSecret(settings, accountID, asStr(acc["ppp_username"]), newPass, asStr(acc["vpn_ip"]), asStr(acc["protocol"]), activeCount > 0)
		db.Close()
		if errSync != nil {
			redirectWithMsg(w,r,"/dashboard","",fmt.Sprintf("Password PPP diubah di DB, tapi gagal sync ke CHR: %v", errSync)); return
		}
		redirectWithMsg(w,r,"/dashboard","Password PPP berhasil diubah dan disinkronkan ke CHR.","")
		return
	default:
		db.Close()
		http.NotFound(w,r)
		return
	}
}

func createPortForward(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { http.Redirect(w,r,"/dashboard",http.StatusSeeOther); return }
	user, ok := getCurrentUser(w, r); if !ok { http.Redirect(w,r,"/login",http.StatusSeeOther); return }
	r.ParseForm()
	vpnAccountID := atoiSafe(r.PostFormValue("vpn_account_id"), 0)
	servicePreset := r.PostFormValue("service_preset")
	if servicePreset == "" { servicePreset = "8291" }
	customTargetPort := r.PostFormValue("custom_target_port")
	serviceName := r.PostFormValue("service_name")
	autoRenew := r.PostFormValue("auto_renew")

	targetPort, svcLabel, err := resolveServiceSelection(servicePreset, customTargetPort, serviceName)
	if err != nil { redirectWithMsg(w,r,"/dashboard","",err.Error()); return }

	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }
	settings,_ := getSettings(db)
	price := atoiSafe(settings["price_per_port_30d"],2000)
	var balance int
	db.QueryRow("SELECT balance FROM users WHERE id = ?", user.ID).Scan(&balance)
	if balance < price { db.Close(); redirectWithMsg(w,r,"/dashboard","",fmt.Sprintf("Saldo tidak cukup (butuh %s). Silakan top-up manual terlebih dahulu.", formatIDR(price))); return }
	acc, err := queryMap(db, "SELECT * FROM vpn_accounts WHERE id = ? AND user_id = ?", vpnAccountID, user.ID)
	if err != nil { db.Close(); redirectWithMsg(w,r,"/dashboard","","Akun VPN tidak ditemukan."); return }
	// enforce VPN account expiry / quota
	if exp := strings.TrimSpace(asStr(acc["expires_at"])); exp != "" {
		if t, e := parseUTC(exp); e == nil && time.Now().UTC().After(t) {
			db.Close(); redirectWithMsg(w,r,"/dashboard","","Akun VPN sudah expired. Perpanjang/ buat akun baru."); return
		}
	}
	limit := asInt(acc["port_limit"])
	if limit > 0 {
		var activePorts int
		_ = db.QueryRow("SELECT COUNT(*) FROM port_forwards WHERE vpn_account_id = ? AND status = 'active'", vpnAccountID).Scan(&activePorts)
		if activePorts >= limit {
			db.Close(); redirectWithMsg(w,r,"/dashboard","",fmt.Sprintf("Batas port akun VPN tercapai (%d port aktif).", limit)); return
		}
	}
	pfID, publicPort, err := createPortForwardRecord(db, settings, acc, targetPort, svcLabel, autoRenew)
	if err != nil { db.Close(); redirectWithMsg(w,r,"/dashboard","",err.Error()); return }
	db.Close()

	if err := syncPortForward(settings, pfID, publicPort, asStr(acc["vpn_ip"]), targetPort, "tcp", true); err != nil {
		db2,_ := OpenDB(); if db2!=nil {
			db2.Exec("UPDATE users SET balance = balance + ? WHERE id = ?", price, user.ID)
			db2.Exec("DELETE FROM port_forwards WHERE id = ?", pfID)
			db2.Exec("INSERT INTO transactions (user_id, tx_type, amount, description, created_at) VALUES (?, 'refund', ?, ?, ?)", user.ID, price, fmt.Sprintf("Refund gagal sync CHR port :%d", publicPort), utcNowISO())
			db2.Close()
		}
		redirectWithMsg(w,r,"/dashboard","",fmt.Sprintf("Gagal membuat rule NAT di CHR: %v", err)); return
	}
	// Pastikan akun PPP aktif karena ada port aktif
	db3, _ := OpenDB()
	if db3 != nil { _ = reconcilePppAccount(db3, settings, vpnAccountID); db3.Close() }
	sendTelegram(settings, fmt.Sprintf("🆕 Order/Tambah port baru\nUser: %s\nAkun VPN: %s (%s)\nLayanan: %s\nRemote: %s:%d -> :%d\nMasa aktif: 30 hari\nHarga: %s", user.Username, asStr(acc["label"]), asStr(acc["ppp_username"]), svcLabel, settings["server_host"], publicPort, targetPort, formatIDR(price)))
	redirectWithMsg(w,r,"/dashboard", fmt.Sprintf("Port remote %s:%d -> :%d aktif selama 30 hari!", settings["server_host"], publicPort, targetPort), "")
}

func portForwardAction(w http.ResponseWriter, r *http.Request) {
	user, ok := getCurrentUser(w, r); if !ok { http.Redirect(w,r,"/login",http.StatusSeeOther); return }
	if r.Method != http.MethodPost { http.Redirect(w,r,"/dashboard",http.StatusSeeOther); return }
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	// /port-forwards/{id}/target|renew|toggle-auto-renew|delete
	if len(parts) < 3 { http.NotFound(w,r); return }
	pfID := atoiSafe(parts[1], 0)
	action := parts[2]
	r.ParseForm()
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }
	settings,_ := getSettings(db)

	switch action {
	case "target":
		targetPort := atoiSafe(r.PostFormValue("target_port"), 0)
		if targetPort < 1 || targetPort > 65535 { db.Close(); redirectWithMsg(w,r,"/dashboard","","Port tujuan harus 1-65535."); return }
		row, err := queryMap(db, `SELECT pf.*, va.vpn_ip FROM port_forwards pf JOIN vpn_accounts va ON va.id = pf.vpn_account_id WHERE pf.id = ? AND pf.user_id = ?`, pfID, user.ID)
		if err != nil { db.Close(); redirectWithMsg(w,r,"/dashboard","","Port forward tidak ditemukan."); return }
		db.Exec("UPDATE port_forwards SET target_port = ? WHERE id = ?", targetPort, pfID)
		db.Close()
		if err := syncPortForward(settings, pfID, asInt(row["public_port"]), asStr(row["vpn_ip"]), targetPort, asStr(row["protocol"]), asStr(row["status"])=="active"); err != nil {
			redirectWithMsg(w,r,"/dashboard","",fmt.Sprintf("Tersimpan di DB, tetapi gagal sync ke CHR: %v", err)); return
		}
		redirectWithMsg(w,r,"/dashboard", fmt.Sprintf("Port tujuan :%d diubah ke :%d.", asInt(row["public_port"]), targetPort), "")
	case "renew":
		price := atoiSafe(settings["price_per_port_30d"],2000)
		var balance int
		db.QueryRow("SELECT balance FROM users WHERE id = ?", user.ID).Scan(&balance)
		if balance < price { db.Close(); redirectWithMsg(w,r,"/dashboard","",fmt.Sprintf("Saldo kurang (butuh %s).", formatIDR(price))); return }
		row, err := queryMap(db, `SELECT pf.*, va.vpn_ip FROM port_forwards pf JOIN vpn_accounts va ON va.id = pf.vpn_account_id WHERE pf.id = ? AND pf.user_id = ?`, pfID, user.ID)
		if err != nil { db.Close(); redirectWithMsg(w,r,"/dashboard","","Port forward tidak ditemukan."); return }
		newExp := addDaysISO(asStr(row["expires_at"]), 30)
		nowISO := utcNowISO()
		db.Exec("UPDATE users SET balance = balance - ? WHERE id = ?", price, user.ID)
		db.Exec("UPDATE port_forwards SET status = 'active', expires_at = ?, price_paid = ? WHERE id = ?", newExp, price, pfID)
		db.Exec("INSERT INTO transactions (user_id, tx_type, amount, description, created_at) VALUES (?, 'renew_port', ?, ?, ?)", user.ID, -price, fmt.Sprintf("Perpanjang port :%d (+30 hari)", asInt(row["public_port"])), nowISO)
		syncErr := syncPortForward(settings, pfID, asInt(row["public_port"]), asStr(row["vpn_ip"]), asInt(row["target_port"]), "tcp", true)
		_ = reconcilePppAccount(db, settings, asInt(row["vpn_account_id"]))
		db.Close()
		if syncErr != nil {
			redirectWithMsg(w,r,"/dashboard","",fmt.Sprintf("Masa aktif diperpanjang, tetapi gagal sync CHR: %v", syncErr)); return
		}
		redirectWithMsg(w,r,"/dashboard", fmt.Sprintf("Port :%d diperpanjang sampai %s UTC.", asInt(row["public_port"]), newExp), "")
	case "toggle-auto-renew":
		row, err := queryMap(db, "SELECT id, auto_renew FROM port_forwards WHERE id = ? AND user_id = ?", pfID, user.ID)
		if err != nil { db.Close(); redirectWithMsg(w,r,"/dashboard","","Port forward tidak ditemukan."); return }
		newVal := 0; if asInt(row["auto_renew"]) == 0 { newVal = 1 }
		db.Exec("UPDATE port_forwards SET auto_renew = ? WHERE id = ?", newVal, pfID)
		db.Close()
		redirectWithMsg(w,r,"/dashboard","Pengaturan auto-renew diperbarui.","")
	case "delete":
		row, err := queryMap(db, "SELECT * FROM port_forwards WHERE id = ? AND (user_id = ? OR ? = 'admin')", pfID, user.ID, user.Role)
		if err != nil { db.Close(); redirectWithMsg(w,r,"/dashboard","","Port forward tidak ditemukan."); return }
		_ = deletePortForward(settings, pfID)
		db.Exec("DELETE FROM port_forwards WHERE id = ?", pfID)
		_ = reconcilePppAccount(db, settings, asInt(row["vpn_account_id"]))
		db.Close()
		redirectWithMsg(w,r,"/dashboard", fmt.Sprintf("Port :%d dihapus. hilang dalam 3 detik", asInt(row["public_port"])), "")
	default:
		db.Close()
		http.NotFound(w,r)
	}
}

func changePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { http.Redirect(w,r,"/dashboard",http.StatusSeeOther); return }
	user, ok := getCurrentUser(w, r); if !ok { http.Redirect(w,r,"/login",http.StatusSeeOther); return }
	r.ParseForm()
	current := r.PostFormValue("current_password")
	newPw := r.PostFormValue("new_password")
	dest := "/dashboard"
	if user.Role == "admin" {
		dest = "/admin/settings"
		if !strings.Contains(r.Referer(), "/admin/settings") && strings.Contains(r.Referer(), "/admin") {
			// keep settings as default destination for admin password form
			dest = "/admin/settings"
		}
	}
	if !verifyPassword(current, user.PasswordHash) { redirectWithMsg(w,r,dest,"","Password lama salah."); return }
	if len(newPw) < 6 { redirectWithMsg(w,r,dest,"","Password baru minimal 6 karakter."); return }
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	db.Exec("UPDATE users SET password_hash = ? WHERE id = ?", hashPassword(newPw), user.ID)
	redirectWithMsg(w,r,dest,"Password berhasil diubah.","")
}

func depositDateCode(createdAt string) string {
	t, err := time.Parse("2006-01-02 15:04:05", strings.TrimSpace(createdAt))
	if err != nil {
		t = time.Now().UTC()
	}
	return t.Format("20060102")
}

func depositAction(w http.ResponseWriter, r *http.Request) {
	user, ok := getCurrentUser(w, r)
	if !ok { http.Redirect(w, r, "/login", http.StatusSeeOther); return }
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	// /deposits/{id}/wait | /deposits/{id}/status | /deposits/{id}/done
	if len(parts) != 3 { http.NotFound(w, r); return }
	depID := atoiSafe(parts[1], 0)
	action := parts[2]

	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }
	dep, err := queryMap(db, "SELECT * FROM deposits WHERE id = ? AND user_id = ?", depID, user.ID)
	db.Close()
	if err != nil { http.NotFound(w, r); return }

	switch action {
	case "wait":
		// If already processed, go to done
		status := asStr(dep["status"])
		if status != "pending" {
			http.Redirect(w, r, fmt.Sprintf("/deposits/%d/done", depID), http.StatusSeeOther)
			return
		}
		db2, err2 := OpenDB(); if err2 != nil { http.Error(w,"db",500); return }
		settings,_ := getSettings(db2); db2.Close()
		orderNo := fmt.Sprintf("TRX-%d-%s", depID, depositDateCode(asStr(dep["created_at"])))
		renderTemplate(w, "topup_wait.html", map[string]any{
			"user": userToMap(user), "settings": settings, "deposit": dep, "order_no": orderNo,
		})
		return
	case "status":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": depID,
			"status": asStr(dep["status"]),
			"admin_note": asStr(dep["admin_note"]),
			"amount": asInt(dep["amount"]),
		})
		return
	case "done":
		status := asStr(dep["status"])
		amount := formatIDR(asInt(dep["amount"]))
		if status == "approved" {
			redirectWithMsg(w, r, "/dashboard", fmt.Sprintf("Top-up %s sudah diverifikasi admin. Saldo berhasil ditambahkan.", amount), "")
			return
		}
		if status == "rejected" {
			note := strings.TrimSpace(asStr(dep["admin_note"]))
			msg := fmt.Sprintf("Top-up %s ditolak admin.", amount)
			if note != "" { msg += " Alasan: " + note }
			redirectWithMsg(w, r, "/dashboard", "", msg)
			return
		}
		http.Redirect(w, r, fmt.Sprintf("/deposits/%d/wait", depID), http.StatusSeeOther)
		return
	default:
		http.NotFound(w, r)
		return
	}
}

func claimTrial(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { http.Redirect(w,r,"/dashboard",http.StatusSeeOther); return }
	user, ok := getCurrentUser(w, r); if !ok { http.Redirect(w,r,"/login",http.StatusSeeOther); return }
	if user.Role == "admin" { http.Redirect(w,r,"/admin",http.StatusSeeOther); return }
	r.ParseForm()
	label := strings.TrimSpace(r.PostFormValue("label"))
	if label == "" { label = "Trial VPN" }
	if len(label) > 40 { label = label[:40] }
	protocol := r.PostFormValue("protocol")
	if protocol == "" { protocol = "l2tp" }
	if protocol != "l2tp" && protocol != "sstp" { protocol = "l2tp" }

	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }
	settings,_ := getSettings(db)
	if settings["trial_enabled"] != "1" { db.Close(); redirectWithMsg(w,r,"/dashboard","","Trial sedang tidak tersedia."); return }

	var trialUsed int
	_ = db.QueryRow("SELECT trial_used FROM users WHERE id = ?", user.ID).Scan(&trialUsed)
	if trialUsed == 1 { db.Close(); redirectWithMsg(w,r,"/dashboard","","Trial sudah pernah digunakan."); return }

	trialDays := atoiSafe(settings["trial_days"], 1)
	if trialDays < 1 { trialDays = 1 }
	if trialDays > 7 { trialDays = 7 }

	vpnIP, err := allocateVPNIP(db)
	if err != nil { db.Close(); redirectWithMsg(w,r,"/dashboard","",err.Error()); return }
	pppPassword := randHex(8)
	baseUser := fmt.Sprintf("%s%d-trial", user.Username, user.ID)
	pppUser := baseUser
	for i := 2; i < 100; i++ {
		var exists int
		_ = db.QueryRow("SELECT COUNT(*) FROM vpn_accounts WHERE ppp_username = ?", pppUser).Scan(&exists)
		if exists == 0 { break }
		pppUser = fmt.Sprintf("%s-%d", baseUser, i)
	}
	vpnDays := atoiSafe(settings["vpn_account_days"], 30)
	if vpnDays <= 0 { vpnDays = 30 }
	portLimit := atoiSafe(settings["vpn_port_limit"], 0)
	if portLimit < 0 { portLimit = 0 }
	expiresAt := addDaysISO("", vpnDays)
	res, err := db.Exec(`INSERT INTO vpn_accounts (user_id, label, ppp_username, ppp_password, protocol, vpn_ip, status, created_at, expires_at, port_limit)
		VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)`, user.ID, label, pppUser, pppPassword, protocol, vpnIP, utcNowISO(), expiresAt, portLimit)
	if err != nil { db.Close(); redirectWithMsg(w,r,"/dashboard","","Gagal membuat akun trial."); return }
	accountID64, _ := res.LastInsertId(); accountID := int(accountID64)

	if err := syncPppSecret(settings, accountID, pppUser, pppPassword, vpnIP, protocol, true); err != nil {
		db.Exec("DELETE FROM vpn_accounts WHERE id = ?", accountID)
		db.Close()
		redirectWithMsg(w,r,"/dashboard","",fmt.Sprintf("Gagal sync ke CHR: %v", err)); return
	}

	// create free trial port (Winbox 8291)
	publicPort, err := allocatePublicPort(db, atoiSafe(settings["port_range_start"],10000), atoiSafe(settings["port_range_end"],10049))
	if err != nil {
		db.Close(); redirectWithMsg(w,r,"/dashboard","", "Port habis, trial belum bisa dibuat."); return
	}
	nowISO := utcNowISO()
	expISO := addDaysISO("", trialDays)
	res2, err := db.Exec(`INSERT INTO port_forwards (vpn_account_id, user_id, service_name, public_port, target_port, protocol, status, auto_renew, price_paid, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, 'tcp', 'active', 0, 0, ?, ?)`, accountID, user.ID, "Trial Winbox (8291)", publicPort, 8291, expISO, nowISO)
	if err != nil { db.Close(); redirectWithMsg(w,r,"/dashboard","","Gagal membuat port trial."); return }
	pfID64,_ := res2.LastInsertId(); pfID := int(pfID64)
	db.Exec("INSERT INTO transactions (user_id, tx_type, amount, description, created_at) VALUES (?, 'trial', ?, ?, ?)",
		user.ID, 0, fmt.Sprintf("Trial port :%d -> :8291 (%d hari)", publicPort, trialDays), nowISO)
	db.Exec("UPDATE users SET trial_used = 1 WHERE id = ?", user.ID)
	acc, _ := queryMap(db, "SELECT * FROM vpn_accounts WHERE id = ?", accountID)
	db.Close()

	if err := syncPortForward(settings, pfID, publicPort, vpnIP, 8291, "tcp", true); err != nil {
		redirectWithMsg(w,r,"/dashboard","",fmt.Sprintf("Trial dibuat tapi gagal sync port ke CHR: %v", err)); return
	}
	// ensure PPP enabled
	db2,_ := OpenDB(); if db2 != nil { _ = reconcilePppAccount(db2, settings, accountID); db2.Close() }
	_ = acc
	sendTelegram(settings, fmt.Sprintf("🎁 Claim trial baru\nUser: %s\nAkun VPN: %s (%s)\nRemote: %s:%d -> :8291 (Winbox)\nMasa aktif: %d hari\nHarga: Rp 0 (trial)", user.Username, label, pppUser, settings["server_host"], publicPort, trialDays))
	redirectWithMsg(w,r,"/dashboard", fmt.Sprintf("Trial aktif! Akun VPN %s dibuat dengan port %s:%d (Winbox) berlaku %d hari.", pppUser, settings["server_host"], publicPort, trialDays), "")
}
