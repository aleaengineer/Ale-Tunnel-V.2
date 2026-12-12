package app

import (
	"net/http"
	"path/filepath"
)

func NewMux() *http.ServeMux {
	mux := http.NewServeMux()
	// static
	fs := http.FileServer(http.Dir("app/static"))
	mux.Handle("/static/", http.StripPrefix("/static/", fs))
	uploads := http.FileServer(http.Dir(filepath.Join(DATA_DIR, "uploads")))
	mux.Handle("/uploads/", http.StripPrefix("/uploads/", uploads))

	mux.HandleFunc("/", landingPage)
	mux.HandleFunc("/status", statusPage)
	mux.HandleFunc("/orders", ordersPage)
	mux.HandleFunc("/traffic", trafficPage)
	mux.HandleFunc("/trial/claim", claimTrial)
	mux.HandleFunc("/login", loginHandler)
	mux.HandleFunc("/login/2fa", login2FAHandler)
	mux.HandleFunc("/invoice/", invoicePage)
	mux.HandleFunc("/register", registerHandler)
	mux.HandleFunc("/forgot-password", forgotPasswordHandler)
	mux.HandleFunc("/reset-password", resetPasswordHandler)
	mux.HandleFunc("/logout", logout)
	mux.HandleFunc("/dashboard", dashboardPage)
	mux.HandleFunc("/order", orderPage)
	mux.HandleFunc("/topup", topupPage)

	// actions
	mux.HandleFunc("/deposits", createDeposit)
	mux.HandleFunc("/deposits/", depositAction)
	mux.HandleFunc("/vpn-accounts", createVPNAccount)
	mux.HandleFunc("/vpn-accounts/", vpnAccountAction) // /vpn-accounts/{id}/delete
	mux.HandleFunc("/port-forwards", createPortForward)
	mux.HandleFunc("/port-forwards/", portForwardAction)

	mux.HandleFunc("/account/password", changePassword)
	mux.HandleFunc("/admin", adminPage)
	mux.HandleFunc("/admin/audit", adminAuditPage)
	mux.HandleFunc("/admin/", adminAction)

	return mux
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		loginSubmit(w, r)
		return
	}
	loginPage(w, r)
}

func login2FAHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		login2FASubmit(w, r)
		return
	}
	login2FAPage(w, r)
}

func registerHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		registerSubmit(w, r)
		return
	}
	registerPage(w, r)
}
