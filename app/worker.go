package app

import (
	"strings"
	"fmt"
	"log"
	"time"
)

func StartExpiryWorker() {
	go func() {
		// initial reconcile
		if err := reconcileAllPppAccounts(); err != nil {
			log.Println("ppp reconcile error:", err)
		}
		for {
			if err := processExpirations(); err != nil {
				log.Println("expiry worker error:", err)
			}
			if err := checkChrOfflineNotification(); err != nil {
				log.Println("chr notify error:", err)
			}
			if err := sampleTraffic(); err != nil {
				log.Println("traffic sample error:", err)
			}
			if err := reconcileAllPppAccounts(); err != nil {
				log.Println("ppp reconcile error:", err)
			}
			time.Sleep(5 * time.Minute)
		}
	}()
}

func reconcileAllPppAccounts() error {
	db, err := OpenDB(); if err != nil { return err }
	settings, _ := getSettings(db)
	accounts, err := queryMaps(db, "SELECT id FROM vpn_accounts")
	if err != nil { db.Close(); return err }
	for _, acc := range accounts {
		_ = reconcilePppAccount(db, settings, asInt(acc["id"]))
	}
	db.Close()
	return nil
}

func processExpirations() error {
	db, err := OpenDB(); if err != nil { return err }
	settings, _ := getSettings(db)
	price := atoiSafe(settings["price_per_port_30d"], 2000)
	now := time.Now().UTC()
	nowISO := now.Format("2006-01-02 15:04:05")

	// expire VPN accounts (masa aktif akun)
	expiredAccs, _ := queryMaps(db, `SELECT id, ppp_username, user_id FROM vpn_accounts WHERE status = 'active' AND expires_at != '' AND expires_at <= ?`, nowISO)
	for _, a := range expiredAccs {
		accID := asInt(a["id"])
		// expire all active ports for this account too
		pfs, _ := queryMaps(db, `SELECT pf.*, va.vpn_ip FROM port_forwards pf JOIN vpn_accounts va ON va.id=pf.vpn_account_id WHERE pf.vpn_account_id = ? AND pf.status = 'active'`, accID)
		for _, pf := range pfs {
			db.Exec("UPDATE port_forwards SET status = 'expired' WHERE id = ?", asInt(pf["id"]))
			_ = syncPortForward(settings, asInt(pf["id"]), asInt(pf["public_port"]), asStr(pf["vpn_ip"]), asInt(pf["target_port"]), asStr(pf["protocol"]), false)
			notifyOnce(db, settings, fmt.Sprintf("pf-expired-vpnacc-%d-%d-%s", accID, asInt(pf["id"]), nowISO[:10]), fmt.Sprintf("🚫 Port dinonaktifkan karena akun VPN expired\nAkun: %s\nPort: :%d -> :%d", asStr(a["ppp_username"]), asInt(pf["public_port"]), asInt(pf["target_port"])))
		}
		db.Exec("UPDATE vpn_accounts SET status = 'expired' WHERE id = ?", accID)
		_ = reconcilePppAccount(db, settings, accID)
		notifyOnce(db, settings, fmt.Sprintf("vpnacc-expired-%d-%s", accID, nowISO[:10]), fmt.Sprintf("🚫 Akun VPN expired\nAkun: %s\nUser ID: %d", asStr(a["ppp_username"]), asInt(a["user_id"])))
	}

	// near-expiry notifications (H-3 / H-1)
	activeRows, err := queryMaps(db, `SELECT pf.id, pf.user_id, pf.public_port, pf.target_port, pf.expires_at, pf.auto_renew,
		u.username, va.label AS account_label
		FROM port_forwards pf
		JOIN users u ON u.id = pf.user_id
		JOIN vpn_accounts va ON va.id = pf.vpn_account_id
		WHERE pf.status = 'active'`)
	if err == nil {
		for _, r := range activeRows {
			exp, err2 := parseUTC(asStr(r["expires_at"]))
			if err2 != nil { continue }
			hours := exp.Sub(now).Hours()
			portInfo := fmt.Sprintf("Port %s:%s (:%d -> :%d), user %s, akun %s", settings["server_host"], asStr(r["public_port"]), asInt(r["public_port"]), asInt(r["target_port"]), asStr(r["username"]), asStr(r["account_label"]))
			if hours > 0 && hours <= 72 && hours > 24 {
				key := fmt.Sprintf("pf-expiring-h3-%d-%s", asInt(r["id"]), asStr(r["expires_at"]))
				notifyOnce(db, settings, key, fmt.Sprintf("⏳ Port hampir expired (H-3)\n%s\nExpired: %s UTC\nAuto-renew: %s", portInfo, asStr(r["expires_at"]), map[bool]string{true:"ON",false:"OFF"}[asInt(r["auto_renew"])==1]))
			}
			if hours > 0 && hours <= 24 {
				key := fmt.Sprintf("pf-expiring-h1-%d-%s", asInt(r["id"]), asStr(r["expires_at"]))
				notifyOnce(db, settings, key, fmt.Sprintf("⚠️ Port hampir expired (H-1)\n%s\nExpired: %s UTC\nAuto-renew: %s", portInfo, asStr(r["expires_at"]), map[bool]string{true:"ON",false:"OFF"}[asInt(r["auto_renew"])==1]))
			}
		}
	}

	rows, err := queryMaps(db, `SELECT pf.*, u.balance, u.username, va.vpn_ip, va.label AS account_label FROM port_forwards pf
		JOIN users u ON u.id = pf.user_id JOIN vpn_accounts va ON va.id = pf.vpn_account_id
		WHERE pf.status = 'active' AND pf.expires_at <= ?`, nowISO)
	if err != nil { db.Close(); return err }
	for _, row := range rows {
		portInfo := fmt.Sprintf("Port %s:%s (:%d -> :%d), user %s, akun %s", settings["server_host"], asStr(row["public_port"]), asInt(row["public_port"]), asInt(row["target_port"]), asStr(row["username"]), asStr(row["account_label"]))
		if asInt(row["auto_renew"]) == 1 && asInt(row["balance"]) >= price {
			newExp := addDaysISO(asStr(row["expires_at"]), 30)
			db.Exec("UPDATE users SET balance = balance - ? WHERE id = ?", price, asInt(row["user_id"]))
			db.Exec("UPDATE port_forwards SET expires_at = ?, price_paid = ? WHERE id = ?", newExp, price, asInt(row["id"]))
			db.Exec("INSERT INTO transactions (user_id, tx_type, amount, description, created_at) VALUES (?, 'auto_renew', ?, ?, ?)",
				asInt(row["user_id"]), -price, "Auto-renew port :"+asStr(row["public_port"])+" -> :"+asStr(row["target_port"]), nowISO)
			_ = syncPortForward(settings, asInt(row["id"]), asInt(row["public_port"]), asStr(row["vpn_ip"]), asInt(row["target_port"]), asStr(row["protocol"]), true)
			_ = reconcilePppAccount(db, settings, asInt(row["vpn_account_id"]))
			notifyOnce(db, settings, fmt.Sprintf("pf-autorenew-ok-%d-%s", asInt(row["id"]), newExp), fmt.Sprintf("✅ Auto-renew sukses\n%s\nMasa aktif baru s/d: %s UTC\nBiaya: %s", portInfo, newExp, formatIDR(price)))
		} else {
			if asInt(row["auto_renew"]) == 1 && asInt(row["balance"]) < price {
				notifyOnce(db, settings, fmt.Sprintf("pf-autorenew-fail-%d-%s", asInt(row["id"]), asStr(row["expires_at"])), fmt.Sprintf("❌ Auto-renew gagal (saldo tidak cukup)\n%s\nSaldo: %s | Harga: %s\nPort akan dinonaktifkan.", portInfo, formatIDR(asInt(row["balance"])), formatIDR(price)))
			}
			db.Exec("UPDATE port_forwards SET status = 'expired' WHERE id = ?", asInt(row["id"]))
			_ = syncPortForward(settings, asInt(row["id"]), asInt(row["public_port"]), asStr(row["vpn_ip"]), asInt(row["target_port"]), asStr(row["protocol"]), false)
			_ = reconcilePppAccount(db, settings, asInt(row["vpn_account_id"]))
			notifyOnce(db, settings, fmt.Sprintf("pf-expired-%d-%s", asInt(row["id"]), asStr(row["expires_at"])), fmt.Sprintf("🚫 Port expired / dinonaktifkan\n%s\nExpired: %s UTC", portInfo, asStr(row["expires_at"])))
		}
	}
	db.Close()
	return nil
}

func sampleTraffic() error {
	db, err := OpenDB(); if err != nil { return err }
	settings, _ := getSettings(db)
	live, err := getLiveStatus(settings)
	if err != nil { db.Close(); return nil } // CHR offline, skip silently
	// map ppp username -> account id
	accounts, _ := queryMaps(db, "SELECT id, ppp_username FROM vpn_accounts")
	accByUser := map[string]int{}
	for _, a := range accounts { accByUser[asStr(a["ppp_username"])] = asInt(a["id"]) }

	// read interface counters
	ifaces, _ := live["interfaces"].([]map[string]string)
	// also live may have []any from JSON-like map; handle both
	if ifaces == nil {
		if raw, ok := live["interfaces"].([]any); ok {
			for _, it := range raw {
				m, ok := it.(map[string]string)
				if ok { ifaces = append(ifaces, m); continue }
				// try map[string]any
				if ma, ok := it.(map[string]any); ok {
					mm := map[string]string{}
					for k,v := range ma { mm[k] = fmt.Sprintf("%v", v) }
					ifaces = append(ifaces, mm)
				}
			}
		}
	}
	now := utcNowISO()
	for _, it := range ifaces {
		name := it["name"]
		// match <l2tp-USERNAME> or <sstp-USERNAME>
		user := ""
		for _, pfx := range []string{"<l2tp-", "<sstp-", "l2tp-", "sstp-"} {
			if strings.HasPrefix(name, pfx) {
				user = strings.TrimPrefix(name, pfx)
				user = strings.TrimSuffix(user, ">")
				break
			}
		}
		if user == "" { continue }
		accID, ok := accByUser[user]
		if !ok { continue }
		rx := atoi64Safe(it["rx-byte"], 0)
		tx := atoi64Safe(it["tx-byte"], 0)
		if rx == 0 && tx == 0 {
			// some versions use rx-bytes/tx-bytes
			rx = atoi64Safe(it["rx-bytes"], 0)
			tx = atoi64Safe(it["tx-bytes"], 0)
		}
		// only store if there is any counter
		if rx == 0 && tx == 0 { continue }
		db.Exec("INSERT INTO traffic_samples (vpn_account_id, ppp_username, rx_bytes, tx_bytes, sampled_at) VALUES (?, ?, ?, ?, ?)", accID, user, rx, tx, now)
	}

	// cleanup old samples (keep 14 days)
	db.Exec("DELETE FROM traffic_samples WHERE sampled_at < ?", time.Now().UTC().Add(-14*24*time.Hour).Format("2006-01-02 15:04:05"))
	db.Close()
	return nil
}

func atoi64Safe(s string, def int64) int64 {
	s = strings.TrimSpace(s)
	if s == "" { return def }
	var n int64
	_, err := fmt.Sscan(s, &n)
	if err != nil { return def }
	return n
}

func checkChrOfflineNotification() error {
	db, err := OpenDB(); if err != nil { return err }
	settings, _ := getSettings(db)
	live, err := getLiveStatus(settings)
	online := false
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	} else {
		online, _ = live["online"].(bool)
		if !online {
			if e, ok := live["error"].(string); ok { errMsg = e }
		}
	}
	if online {
		db.Close()
		return nil
	}
	// cooldown: one alert per hour
	key := fmt.Sprintf("chr-offline-%s", time.Now().UTC().Format("2006-01-02-15"))
	if errMsg == "" { errMsg = "unknown error" }
	notifyOnce(db, settings, key, fmt.Sprintf("🔴 CHR offline / tidak bisa dihubungi\nHost: %s\nWaktu cek: %s UTC\nError: %s", settings["chr_host"], utcNowISO(), errMsg))
	db.Close()
	return nil
}
