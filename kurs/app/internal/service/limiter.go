package service

import (
	"errors"
	"net/http"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

type bucket struct {
	limiter *rate.Limiter
	last    time.Time
}
type Limiter struct {
	mu                sync.Mutex
	entries           map[string]*bucket
	Rate              rate.Limit
	Burst, MaxEntries int
	TTL               time.Duration
	ServiceToken      string
	now               func() time.Time
}

func (l *Limiter) Handler() (http.Handler, error) {
	if l.Rate <= 0 || l.Burst < 1 || l.MaxEntries < 1 || l.TTL <= 0 || len(l.ServiceToken) < 32 {
		return nil, errors.New("invalid limiter configuration")
	}
	l.entries = make(map[string]*bucket)
	if l.now == nil {
		l.now = time.Now
	}
	m := http.NewServeMux()
	m.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { JSON(w, 200, map[string]bool{"ok": true}) })
	m.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		if !internal(w, r, l.ServiceToken) {
			return
		}
		var body Principal
		if !decode(w, r, &body) {
			return
		}
		if body.Subject == "" || len(body.Subject) > 160 {
			JSON(w, 400, map[string]string{"error": "invalid subject"})
			return
		}
		if !l.allow(body.Subject) {
			w.Header().Set("Retry-After", "1")
			JSON(w, 429, map[string]bool{"allowed": false})
			return
		}
		JSON(w, 200, map[string]bool{"allowed": true})
	})
	return m, nil
}

func (l *Limiter) allow(subject string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, exists := l.entries[subject]
	if !exists {
		// Full bounded cleanup only on insertion, not every request.
		for key, item := range l.entries {
			if now.Sub(item.last) >= l.TTL {
				delete(l.entries, key)
			}
		}
		if len(l.entries) >= l.MaxEntries {
			return false
		}
		b = &bucket{limiter: rate.NewLimiter(l.Rate, l.Burst)}
		l.entries[subject] = b
	}
	b.last = now
	return b.limiter.AllowN(now, 1)
}
