package app

import (
	"database/sql"
	"fmt"
	"strconv"
	"strings"
)

// clientFromSettings mirrors _client_from_settings().
func clientFromSettings(settings map[string]string) (*RouterOSClient, error) {
	host := settings["chr_host"]
	port := 8728
	if p, err := strconv.Atoi(settings["chr_api_port"]); err == nil {
		port = p
	}
	username := settings["chr_api_user"]
	if username == "" {
		username = "admin"
	}
	password := settings["chr_api_pass"]
	return NewRouterOSClient(host, port, username, password, 5e9)
}

// ensureCHRBaseConfig mirrors ensure_chr_base_config().
func ensureCHRBaseConfig(settings map[string]string) error {
	ros, err := clientFromSettings(settings)
	if err != nil {
		return err
	}
	defer ros.Close()

	profiles, err := ros.command("/ppp/profile/print", nil)
	if err != nil {
		return err
	}
	hasVPNRemote := false
	for _, p := range profiles {
		if p["name"] == "VPN-REMOTE" {
			hasVPNRemote = true
		}
	}
	if !hasVPNRemote {
		_, err = ros.command("/ppp/profile/add", map[string]string{
			"name":            "VPN-REMOTE",
			"local-address":   "10.10.10.2",
			"dns-server":      "1.1.1.1,8.8.8.8",
			"change-tcp-mss":  "yes",
			"only-one":        "yes",
			"use-upnp":        "no",
			"use-compression": "no",
		})
		if err != nil {
			return err
		}
	}

	natRules, err := ros.queryByComment("/ip/firewall/nat/print", "ale-tunnel:vpn-return-nat")
	if err != nil {
		return err
	}
	if len(natRules) == 0 {
		_, err = ros.command("/ip/firewall/nat/add", map[string]string{
			"chain":       "srcnat",
			"dst-address": "10.128.0.0/16",
			"action":      "masquerade",
			"comment":     "ale-tunnel:vpn-return-nat",
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// syncPppSecret mirrors sync_ppp_secret().
func syncPppSecret(settings map[string]string, accountID int, pppUsername string, pppPassword string, vpnIP string, protocol string, enabled bool) error {
	if err := ensureCHRBaseConfig(settings); err != nil {
		return err
	}
	comment := fmt.Sprintf("ale-tunnel:account:%d", accountID)
	service := protocol
	if service != "l2tp" && service != "sstp" && service != "any" {
		service = "any"
	}
	ros, err := clientFromSettings(settings)
	if err != nil {
		return err
	}
	defer ros.Close()

	existing, err := ros.queryByComment("/ppp/secret/print", comment)
	if err != nil {
		return err
	}
	attrs := map[string]string{
		"name":           pppUsername,
		"password":       pppPassword,
		"service":        service,
		"profile":        "VPN-REMOTE",
		"remote-address": vpnIP,
		"disabled":       "no",
		"comment":        comment,
	}
	if !enabled {
		attrs["disabled"] = "yes"
	}
	if len(existing) > 0 {
		id := existing[0][".id"]
		attrs["numbers"] = id
		_, err = ros.command("/ppp/secret/set", attrs)
	} else {
		_, err = ros.command("/ppp/secret/add", attrs)
	}
	if err != nil {
		return err
	}
	if !enabled {
		actives, err := ros.command("/ppp/active/print", nil)
		if err != nil {
			return err
		}
		for _, act := range actives {
			if act["name"] == pppUsername {
				ros.command("/ppp/active/remove", map[string]string{"numbers": act[".id"]})
			}
		}
	}
	return nil
}

func reconcilePppAccount(db *sql.DB, settings map[string]string, vpnAccountID int) error {
	acc, err := queryMap(db, "SELECT * FROM vpn_accounts WHERE id = ?", vpnAccountID)
	if err != nil { return err }
	var activeCount int
	err = db.QueryRow("SELECT COUNT(*) FROM port_forwards WHERE vpn_account_id = ? AND status = 'active'", vpnAccountID).Scan(&activeCount)
	if err != nil { return err }
	enabled := activeCount > 0
	return syncPppSecret(settings, vpnAccountID, asStr(acc["ppp_username"]), asStr(acc["ppp_password"]), asStr(acc["vpn_ip"]), asStr(acc["protocol"]), enabled)
}

// deletePppSecret mirrors delete_ppp_secret().
func deletePppSecret(settings map[string]string, accountID int, pppUsername string) error {
	comment := fmt.Sprintf("ale-tunnel:account:%d", accountID)
	ros, err := clientFromSettings(settings)
	if err != nil {
		return err
	}
	defer ros.Close()

	actives, err := ros.command("/ppp/active/print", nil)
	if err != nil {
		return err
	}
	for _, act := range actives {
		if act["name"] == pppUsername {
			ros.command("/ppp/active/remove", map[string]string{"numbers": act[".id"]})
		}
	}
	existing, err := ros.queryByComment("/ppp/secret/print", comment)
	if err != nil {
		return err
	}
	for _, item := range existing {
		ros.command("/ppp/secret/remove", map[string]string{"numbers": item[".id"]})
	}
	return nil
}

// syncPortForward mirrors sync_port_forward().
func syncPortForward(settings map[string]string, pfID int, publicPort int, vpnIP string, targetPort int, protocol string, enabled bool) error {
	comment := fmt.Sprintf("ale-tunnel:pf:%d", pfID)
	ros, err := clientFromSettings(settings)
	if err != nil {
		return err
	}
	defer ros.Close()

	existing, err := ros.queryByComment("/ip/firewall/nat/print", comment)
	if err != nil {
		return err
	}
	attrs := map[string]string{
		"chain":        "dstnat",
		"protocol":     protocol,
		"dst-port":     strconv.Itoa(publicPort),
		"in-interface": "ether1",
		"action":       "dst-nat",
		"to-addresses": vpnIP,
		"to-ports":     strconv.Itoa(targetPort),
		"disabled":     "no",
		"comment":      comment,
	}
	if !enabled {
		attrs["disabled"] = "yes"
	}
	if len(existing) > 0 {
		attrs["numbers"] = existing[0][".id"]
		_, err = ros.command("/ip/firewall/nat/set", attrs)
	} else {
		_, err = ros.command("/ip/firewall/nat/add", attrs)
	}
	return err
}

// deletePortForward mirrors delete_port_forward().
func deletePortForward(settings map[string]string, pfID int) error {
	comment := fmt.Sprintf("ale-tunnel:pf:%d", pfID)
	ros, err := clientFromSettings(settings)
	if err != nil {
		return err
	}
	defer ros.Close()

	existing, err := ros.queryByComment("/ip/firewall/nat/print", comment)
	if err != nil {
		return err
	}
	for _, item := range existing {
		ros.command("/ip/firewall/nat/remove", map[string]string{"numbers": item[".id"]})
	}
	return nil
}

// getLiveStatus mirrors get_live_status().
func getLiveStatus(settings map[string]string) (map[string]any, error) {
	ros, err := clientFromSettings(settings)
	if err != nil {
		return nil, err
	}
	defer ros.Close()

	actives, err := ros.command("/ppp/active/print", nil)
	if err != nil {
		return nil, err
	}
	resources, err := ros.command("/system/resource/print", nil)
	if err != nil {
		return nil, err
	}
	interfaces, err := ros.command("/interface/print", nil)
	if err != nil {
		// non-fatal
		interfaces = []map[string]string{}
	}
	activeMap := map[string]map[string]string{}
	for _, a := range actives {
		name := a["name"]
		if name != "" {
			activeMap[name] = a
		}
	}
	var resource map[string]string
	if len(resources) > 0 {
		resource = resources[0]
	} else {
		resource = map[string]string{}
	}
	// pick useful interfaces (ether1 and ppp/l2tp/sstp related) and summary
	var ifaceList []map[string]string
	for _, it := range interfaces {
		name := it["name"]
		if name == "" { continue }
		if name == "ether1" || strings.HasPrefix(name, "<l2tp-") || strings.HasPrefix(name, "<sstp-") || strings.HasPrefix(name, "l2tp-") || strings.HasPrefix(name, "sstp-") {
			ifaceList = append(ifaceList, it)
		}
	}
	// also include ether1 always if not matched
	if len(ifaceList) == 0 {
		for _, it := range interfaces {
			if it["name"] == "ether1" { ifaceList = append(ifaceList, it); break }
		}
	}
	return map[string]any{
		"online":          true,
		"active_sessions": activeMap,
		"resource":        resource,
		"interfaces":      ifaceList,
		"ppp_active_count": len(activeMap),
	}, nil
}


func EnsureCHRBaseConfig(settings map[string]string) error { return ensureCHRBaseConfig(settings) }
