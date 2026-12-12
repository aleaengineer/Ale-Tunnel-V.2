package app

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func telegramEnabled(settings map[string]string) bool {
	return settings["telegram_enabled"] == "1" &&
		strings.TrimSpace(settings["telegram_bot_token"]) != "" &&
		strings.TrimSpace(settings["telegram_chat_id"]) != ""
}

func sendTelegram(settings map[string]string, text string) {
	if !telegramEnabled(settings) {
		return
	}
	token := strings.TrimSpace(settings["telegram_bot_token"])
	chatID := strings.TrimSpace(settings["telegram_chat_id"])
	msg := text
	go func() {
		url := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", token)
		payload := map[string]any{
			"chat_id": chatID,
			"text":    msg,
		}
		b, _ := json.Marshal(payload)
		client := &http.Client{Timeout: 10 * time.Second}
		_, _ = client.Post(url, "application/json", bytes.NewReader(b))
	}()
}

func notifyOnce(db *sql.DB, settings map[string]string, key, text string) bool {
	if db == nil {
		sendTelegram(settings, text)
		return true
	}
	res, err := db.Exec("INSERT OR IGNORE INTO notification_events (event_key, created_at) VALUES (?, ?)", key, utcNowISO())
	if err != nil {
		sendTelegram(settings, text)
		return true
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return false
	}
	sendTelegram(settings, text)
	return true
}
