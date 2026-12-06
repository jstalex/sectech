package service

import (
	"net/http"
)

func Backend(id string) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { JSON(w, 200, map[string]bool{"ok": true}) })
	m.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			JSON(w, 405, map[string]string{"error": "method not allowed"})
			return
		}
		JSON(w, 200, map[string]string{"replica": id, "subject": r.Header.Get("X-Authenticated-Subject"),
			"request_id": r.Header.Get("X-Request-ID"), "authorization": r.Header.Get("Authorization"),
			"cookie": r.Header.Get("Cookie"), "forwarded": r.Header.Get("Forwarded")})
	})
	return m
}
