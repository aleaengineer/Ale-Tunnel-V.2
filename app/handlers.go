package app

import (
	"time"
	"strings"
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
)

func rowToMap(rows *sql.Rows) (map[string]any, error) {
	cols, err := rows.Columns()
	if err != nil { return nil, err }
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals { ptrs[i] = &vals[i] }
	if err := rows.Scan(ptrs...); err != nil { return nil, err }
	m := map[string]any{}
	for i, c := range cols {
		v := vals[i]
		if b, ok := v.([]byte); ok { m[c] = string(b) } else { m[c] = v }
	}
	return m, nil
}

func queryMaps(db *sql.DB, q string, args ...any) ([]map[string]any, error) {
	rows, err := db.Query(q, args...)
	if err != nil { return nil, err }
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		m, err := rowToMap(rows)
		if err != nil { return nil, err }
		out = append(out, m)
	}
	return out, rows.Err()
}

func queryMap(db *sql.DB, q string, args ...any) (map[string]any, error) {
	rows, err := db.Query(q, args...)
	if err != nil { return nil, err }
	defer rows.Close()
	if !rows.Next() { return nil, sql.ErrNoRows }
	return rowToMap(rows)
}

func userToMap(u *User) map[string]any {
	return map[string]any{
		"id": u.ID, "username": u.Username, "email": u.Email, "full_name": u.FullName,
		"whatsapp": u.Whatsapp, "password_hash": u.PasswordHash, "role": u.Role,
		"balance": u.Balance, "is_active": u.IsActive, "created_at": u.CreatedAt,
	}
}

func asInt(v any) int {
	switch t := v.(type) {
	case int64: return int(t)
	case int: return t
	case string: n,_ := strconv.Atoi(t); return n
	default: return 0
	}
}
func asStr(v any) string {
	if v == nil { return "" }
	if s, ok := v.(string); ok { return s }
	return fmt.Sprint(v)
}

func buildMikrotikScripts(account map[string]any, settings map[string]string) map[string]string {
	host := settings["server_host"]
	psk := settings["l2tp_ipsec_secret"]
	sstpPort := settings["sstp_port"]
	u := asStr(account["ppp_username"])
	p := asStr(account["ppp_password"])
	l2tp := fmt.Sprintf("/interface l2tp-client add name=ALE-TUNNEL connect-to=%s user=\"%s\" password=\"%s\" use-ipsec=yes ipsec-secret=\"%s\" allow=mschap2 add-default-route=no disabled=no comment=\"ALE TUNNEL\"", host, u, p, psk)
	sstp := fmt.Sprintf("/interface sstp-client add name=ALE-TUNNEL connect-to=%s port=%s user=\"%s\" password=\"%s\" authentication=mschap2 verify-server-certificate=no add-default-route=no disabled=no comment=\"ALE TUNNEL\"", host, sstpPort, u, p)
	return map[string]string{"l2tp": l2tp, "sstp": sstp}
}

var SERVICE_PRESETS = []map[string]string{
	{"value":"8291","label":"Winbox (8291)"},
	{"value":"8728","label":"RouterOS API (8728)"},
	{"value":"80","label":"WebFig HTTP (80)"},
	{"value":"22","label":"SSH (22)"},
	{"value":"8729","label":"API-SSL (8729)"},
}
var SERVICE_PRESET_LABELS = map[string]string{
	"8291":"Winbox (8291)","8728":"RouterOS API (8728)","80":"WebFig HTTP (80)","22":"SSH (22)","8729":"API-SSL (8729)",
}



func ordersPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getCurrentUser(w, r)
	if !ok { http.Redirect(w, r, "/login", http.StatusSeeOther); return }
	if user.Role == "admin" { http.Redirect(w, r, "/admin", http.StatusSeeOther); return }
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings,_ := getSettings(db)
	var balance int
	_ = db.QueryRow("SELECT balance FROM users WHERE id = ?", user.ID).Scan(&balance)
	user.Balance = balance

	deposits, _ := queryMaps(db, "SELECT * FROM deposits WHERE user_id = ? ORDER BY id DESC LIMIT 50", user.ID)
	txs, _ := queryMaps(db, "SELECT * FROM transactions WHERE user_id = ? ORDER BY id DESC LIMIT 100", user.ID)
	forwards, _ := queryMaps(db, `SELECT pf.*, va.label AS account_label, va.ppp_username, va.vpn_ip
		FROM port_forwards pf JOIN vpn_accounts va ON va.id = pf.vpn_account_id
		WHERE pf.user_id = ? ORDER BY pf.id DESC`, user.ID)

	msg, errMsg := readFlash(w, r)
	renderTemplate(w, "orders.html", map[string]any{
		"user": userToMap(user), "settings": settings, "deposits": deposits, "txs": txs, "forwards": forwards,
		"msg": msg, "err": errMsg,
	})
}
func invoicePage(w http.ResponseWriter, r *http.Request) {
	user, ok := getCurrentUser(w, r)
	if !ok { http.Redirect(w, r, "/login", http.StatusSeeOther); return }
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings,_ := getSettings(db)
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	// /invoice/deposit/{id} or /invoice/port/{id}
	if len(parts) != 3 { http.NotFound(w,r); return }
	kind := parts[1]
	id := atoiSafe(parts[2], 0)
	if id <= 0 { http.NotFound(w,r); return }

	var invoice map[string]any
	if kind == "deposit" {
		row, err := queryMap(db, "SELECT d.*, u.username, u.full_name, u.email FROM deposits d JOIN users u ON u.id=d.user_id WHERE d.id = ?", id)
		if err != nil { http.NotFound(w,r); return }
		if user.Role != "admin" && asInt(row["user_id"]) != user.ID { http.Error(w,"forbidden",403); return }
		invoice = map[string]any{"kind":"deposit","title":"Invoice Top-Up", "row": row}
	} else if kind == "port" {
		row, err := queryMap(db, `SELECT pf.*, u.username, u.full_name, u.email, va.label AS account_label, va.ppp_username, va.vpn_ip, va.protocol
			FROM port_forwards pf
			JOIN users u ON u.id=pf.user_id
			JOIN vpn_accounts va ON va.id=pf.vpn_account_id
			WHERE pf.id = ?`, id)
		if err != nil { http.NotFound(w,r); return }
		if user.Role != "admin" && asInt(row["user_id"]) != user.ID { http.Error(w,"forbidden",403); return }
		invoice = map[string]any{"kind":"port","title":"Invoice Port Forward", "row": row}
	} else {
		http.NotFound(w,r); return
	}

	renderTemplate(w, "invoice.html", map[string]any{
		"user": userToMap(user), "settings": settings, "invoice": invoice,
	})
}

func trafficPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getCurrentUser(w, r)
	if !ok { http.Redirect(w, r, "/login", http.StatusSeeOther); return }
	if user.Role == "admin" { http.Redirect(w, r, "/admin", http.StatusSeeOther); return }
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings,_ := getSettings(db)
	var balance int
	_ = db.QueryRow("SELECT balance FROM users WHERE id = ?", user.ID).Scan(&balance)
	user.Balance = balance

	accounts, _ := queryMaps(db, "SELECT * FROM vpn_accounts WHERE user_id = ? ORDER BY id DESC", user.ID)
	type DayRow struct {
		Date  string
		DateShort string
		RX    int64
		TX    int64
		RXMB  string
		TXMB  string
		RXH   int
		TXH   int
	}
	type AccTraffic struct {
		Account map[string]any
		Days    []DayRow
		LastRX  int64
		LastTX  int64
		LastRXMB string
		LastTXMB string
		LastAt  string
		MaxMB   float64
	}
	var out []AccTraffic
	for _, acc := range accounts {
		accID := asInt(acc["id"])
		rows, _ := queryMaps(db, "SELECT rx_bytes, tx_bytes, sampled_at FROM traffic_samples WHERE vpn_account_id = ? AND sampled_at >= ? ORDER BY sampled_at ASC", accID, time.Now().UTC().Add(-7*24*time.Hour).Format("2006-01-02 15:04:05"))
		dayMap := map[string]*DayRow{}
		var dayOrder []string
		var prevRX, prevTX int64
		hasPrev := false
		var lastRX, lastTX int64
		var lastAt string
		for _, srow := range rows {
			rx := int64(asInt(srow["rx_bytes"]))
			tx := int64(asInt(srow["tx_bytes"]))
			// asInt uses int; for large counters parse manually
			rx = atoi64Safe(asStr(srow["rx_bytes"]), rx)
			tx = atoi64Safe(asStr(srow["tx_bytes"]), tx)
			at := asStr(srow["sampled_at"])
			lastRX, lastTX, lastAt = rx, tx, at
			day := at
			if len(day) >= 10 { day = day[:10] }
			if _, ok := dayMap[day]; !ok {
				dayMap[day] = &DayRow{Date: day}
				dayOrder = append(dayOrder, day)
			}
			if hasPrev {
				drx := rx - prevRX
				dtx := tx - prevTX
				if drx < 0 { drx = rx }
				if dtx < 0 { dtx = tx }
				dayMap[day].RX += drx
				dayMap[day].TX += dtx
			}
			prevRX, prevTX = rx, tx
			hasPrev = true
		}
		var days []DayRow
		var maxMB float64
		for _, d := range dayOrder {
			dr := *dayMap[d]
			rxmb := float64(dr.RX) / 1024.0 / 1024.0
			txmb := float64(dr.TX) / 1024.0 / 1024.0
			dr.RXMB = fmt.Sprintf("%.2f", rxmb)
			dr.TXMB = fmt.Sprintf("%.2f", txmb)
			dr.DateShort = dr.Date
			if len(dr.Date) >= 10 { dr.DateShort = dr.Date[5:] }
			if rxmb > maxMB { maxMB = rxmb }
			if txmb > maxMB { maxMB = txmb }
			days = append(days, dr)
		}
		// scale heights 10..100
		for i := range days {
			rxmb := float64(days[i].RX) / 1024.0 / 1024.0
			txmb := float64(days[i].TX) / 1024.0 / 1024.0
			if maxMB > 0 {
				days[i].RXH = int((rxmb / maxMB) * 100)
				days[i].TXH = int((txmb / maxMB) * 100)
				if days[i].RXH < 2 && days[i].RX > 0 { days[i].RXH = 2 }
				if days[i].TXH < 2 && days[i].TX > 0 { days[i].TXH = 2 }
			}
		}
		out = append(out, AccTraffic{Account: acc, Days: days, LastRX: lastRX, LastTX: lastTX, LastRXMB: fmt.Sprintf("%.2f", float64(lastRX)/1024.0/1024.0), LastTXMB: fmt.Sprintf("%.2f", float64(lastTX)/1024.0/1024.0), LastAt: lastAt, MaxMB: maxMB})
	}

	renderTemplate(w, "traffic.html", map[string]any{
		"user": userToMap(user), "settings": settings, "accounts": out,
	})
}

func statusPage(w http.ResponseWriter, r *http.Request) {
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings,_ := getSettings(db)
	user, _ := getCurrentUser(w, r)

	status := map[string]any{"online": false}
	if live, err := getLiveStatus(settings); err == nil {
		status = live
		resource, _ := live["resource"].(map[string]string)
		status["uptime"] = resource["uptime"]
		status["version"] = resource["version"]
		status["cpu_load"] = resource["cpu-load"]
	}
	msg, errMsg := readFlash(w, r)
	ctx := map[string]any{"settings": settings, "status": status, "msg": msg, "err": errMsg}
	if user != nil { ctx["user"] = userToMap(user) }
	renderTemplate(w, "status.html", ctx)
}
func dashboardPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getCurrentUser(w, r)
	if !ok { http.Redirect(w, r, "/login", http.StatusSeeOther); return }
	if user.Role == "admin" { http.Redirect(w, r, "/admin", http.StatusSeeOther); return }
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings, _ := getSettings(db)

	accounts, _ := queryMaps(db, "SELECT * FROM vpn_accounts WHERE user_id = ? ORDER BY id DESC", user.ID)
	forwards, _ := queryMaps(db, `SELECT pf.*, va.label AS account_label, va.ppp_username, va.vpn_ip
		FROM port_forwards pf JOIN vpn_accounts va ON va.id = pf.vpn_account_id
		WHERE pf.user_id = ? ORDER BY pf.id DESC`, user.ID)
	deposits, _ := queryMaps(db, "SELECT * FROM deposits WHERE user_id = ? ORDER BY id DESC LIMIT 15", user.ID)
	txs, _ := queryMaps(db, "SELECT * FROM transactions WHERE user_id = ? ORDER BY id DESC LIMIT 20", user.ID)

	activeSessions := map[string]map[string]string{}
	chrOnline := false
	if live, err := getLiveStatus(settings); err == nil {
		chrOnline = true
		if m, ok := live["active_sessions"].(map[string]map[string]string); ok { activeSessions = m }
	}
	for _, acc := range accounts {
		sess, ok2 := activeSessions[asStr(acc["ppp_username"])]
		acc["is_online"] = ok2
		if ok2 { acc["uptime"] = sess["uptime"]; acc["caller_id"] = sess["caller-id"] } else { acc["uptime"] = "-"; acc["caller_id"] = "-" }
		acc["scripts"] = buildMikrotikScripts(acc, settings)
	}

	var trialUsed int
	_ = db.QueryRow("SELECT trial_used FROM users WHERE id = ?", user.ID).Scan(&trialUsed)
	trialEnabled := settings["trial_enabled"] == "1"
	trialDays := atoi(settings["trial_days"])
	if trialDays <= 0 { trialDays = 1 }
	var activeServiceCount int
	_ = db.QueryRow("SELECT COUNT(*) FROM port_forwards WHERE user_id = ? AND status = 'active'", user.ID).Scan(&activeServiceCount)
	hasActiveService := activeServiceCount > 0

	msg, errMsg := readFlash(w, r)
	renderTemplate(w, "dashboard.html", map[string]any{
		"user": userToMap(user), "settings": settings, "accounts": accounts, "forwards": forwards,
		"deposits": deposits, "txs": txs, "presets": SERVICE_PRESETS, "price": atoi(settings["price_per_port_30d"]),
		"chr_online": chrOnline, "msg": msg, "err": errMsg,
		"trial_enabled": trialEnabled, "trial_used": trialUsed == 1, "trial_days": trialDays, "has_active_service": hasActiveService,
	})
}

func orderPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getCurrentUser(w, r)
	if !ok { http.Redirect(w, r, "/login", http.StatusSeeOther); return }
	if user.Role == "admin" { http.Redirect(w, r, "/admin", http.StatusSeeOther); return }
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	settings, _ := getSettings(db)
	// refresh balance
	var balance int
	_ = db.QueryRow("SELECT balance FROM users WHERE id = ?", user.ID).Scan(&balance)
	user.Balance = balance
	msg, errMsg := readFlash(w, r)
	renderTemplate(w, "order.html", map[string]any{
		"user": userToMap(user), "settings": settings, "presets": SERVICE_PRESETS, "price": atoi(settings["price_per_port_30d"]),
		"msg": msg, "err": errMsg,
	})
}

func topupPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getCurrentUser(w, r)
	if !ok { http.Redirect(w, r, "/login", http.StatusSeeOther); return }
	if user.Role == "admin" { http.Redirect(w, r, "/admin", http.StatusSeeOther); return }
	db, err := OpenDB(); if err != nil { http.Error(w,"db",500); return }; defer db.Close()
	// Jika masih ada top-up pending, arahkan ke halaman tunggu verifikasi
	var pendingID int
	errPend := db.QueryRow("SELECT id FROM deposits WHERE user_id = ? AND status = 'pending' ORDER BY id DESC LIMIT 1", user.ID).Scan(&pendingID)
	if errPend == nil && pendingID > 0 {
		http.Redirect(w, r, fmt.Sprintf("/deposits/%d/wait", pendingID), http.StatusSeeOther)
		return
	}
	settings, _ := getSettings(db)
	var balance int
	_ = db.QueryRow("SELECT balance FROM users WHERE id = ?", user.ID).Scan(&balance)
	user.Balance = balance
	msg, errMsg := readFlash(w, r)
	renderTemplate(w, "topup.html", map[string]any{
		"user": userToMap(user), "settings": settings,
		"msg": msg, "err": errMsg,
	})
}
