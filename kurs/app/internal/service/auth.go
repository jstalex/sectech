package service

import (
	"errors"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const Issuer = "kurs-auth"
const Audience = "kurs-gateway"

type Auth struct {
	Username     string
	PasswordHash []byte
	SigningKey   []byte
	ServiceToken string
	TTL          time.Duration
}

type Principal struct {
	Subject string `json:"subject"`
}

func (a *Auth) Handler() (http.Handler, error) {
	if a.Username == "" || len(a.SigningKey) < 32 || len(a.ServiceToken) < 32 || a.TTL <= 0 || a.TTL > time.Hour {
		return nil, errors.New("invalid auth configuration")
	}
	if _, err := bcrypt.Cost(a.PasswordHash); err != nil {
		return nil, errors.New("invalid bcrypt hash")
	}
	m := http.NewServeMux()
	m.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { JSON(w, 200, map[string]bool{"ok": true}) })
	m.HandleFunc("/login", a.login)
	m.HandleFunc("/verify", a.verify)
	return m, nil
}

func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	if !internal(w, r, a.ServiceToken) {
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	// Always run bcrypt, including for an unknown username.
	err := bcrypt.CompareHashAndPassword(a.PasswordHash, []byte(body.Password))
	if err != nil || body.Username != a.Username {
		JSON(w, 401, map[string]string{"error": "invalid credentials"})
		return
	}
	now := time.Now()
	claims := jwt.RegisteredClaims{Issuer: Issuer, Subject: body.Username,
		Audience: jwt.ClaimStrings{Audience}, IssuedAt: jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(a.TTL))}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(a.SigningKey)
	if err != nil {
		JSON(w, 500, map[string]string{"error": "token generation failed"})
		return
	}
	JSON(w, 200, map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": int(a.TTL.Seconds())})
}

func (a *Auth) verify(w http.ResponseWriter, r *http.Request) {
	if !internal(w, r, a.ServiceToken) {
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if !decode(w, r, &body) {
		return
	}
	claims := new(jwt.RegisteredClaims)
	token, err := jwt.ParseWithClaims(body.Token, claims, func(t *jwt.Token) (any, error) { return a.SigningKey, nil },
		jwt.WithValidMethods([]string{"HS256"}), jwt.WithIssuer(Issuer), jwt.WithAudience(Audience),
		jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil || !token.Valid || claims.Subject == "" {
		JSON(w, 401, map[string]string{"error": "invalid token"})
		return
	}
	JSON(w, 200, Principal{Subject: claims.Subject})
}
