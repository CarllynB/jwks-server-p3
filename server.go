package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	_ "modernc.org/sqlite"
	"golang.org/x/crypto/argon2"
)

/*
Project 3 JWKS Server.

Builds on Project 2 (SQLite-backed key store) with:
  - AES-GCM encryption of RSA private keys using NOT_MY_KEY env var.
  - POST /register endpoint for user creation with Argon2 password hashing.
  - auth_logs table that records every POST /auth request.
  - Time-window rate limiter: max 10 requests/second on POST /auth.
*/

// DBFile is the SQLite database filename required by the project spec.
const DBFile = "totally_not_my_privateKeys.db"

// rateLimiter tracks per-IP request counts within a 1-second window.
type rateLimiter struct {
	mu       sync.Mutex
	counts   map[string]int
	windowStart time.Time
}

// newRateLimiter initialises a rate limiter with an empty state.
func newRateLimiter() *rateLimiter {
	return &rateLimiter{
		counts:      make(map[string]int),
		windowStart: time.Now(),
	}
}

// allow returns true if the caller IP is within the 10 req/s limit.
// The window resets every second.
func (rl *rateLimiter) allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	if now.Sub(rl.windowStart) >= time.Second {
		// New window — reset all counts.
		rl.counts = make(map[string]int)
		rl.windowStart = now
	}

	rl.counts[ip]++
	return rl.counts[ip] <= 10
}

// Server holds the database connection, AES key, rate limiter, and a
// swappable clock for deterministic testing.
type Server struct {
	mu      sync.RWMutex
	db      *sql.DB
	aesKey  []byte           // 32-byte AES-256 key from NOT_MY_KEY env var
	rl      *rateLimiter
	now     func() time.Time
}

// NewServer opens (or creates) the SQLite DB, initialises tables, seeds RSA
// key pairs, and returns a ready-to-use Server.
func NewServer(dbPath string, aesKey []byte) (*Server, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}

	s := &Server{
		db:     db,
		aesKey: aesKey,
		rl:     newRateLimiter(),
		now:    time.Now,
	}

	if err := s.initDB(); err != nil {
		return nil, fmt.Errorf("init db: %w", err)
	}

	return s, nil
}

// initDB creates all required tables and seeds two RSA key pairs.
func (s *Server) initDB() error {
	// keys table — private keys stored AES-GCM encrypted.
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS keys(
		kid INTEGER PRIMARY KEY AUTOINCREMENT,
		key BLOB NOT NULL,
		exp INTEGER NOT NULL
	)`)
	if err != nil {
		return err
	}

	// users table — spec-required schema.
	_, err = s.db.Exec(`CREATE TABLE IF NOT EXISTS users(
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		email TEXT UNIQUE,
		date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		last_login TIMESTAMP
	)`)
	if err != nil {
		return err
	}

	// auth_logs table — spec-required schema.
	_, err = s.db.Exec(`CREATE TABLE IF NOT EXISTS auth_logs(
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		request_ip TEXT NOT NULL,
		request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		user_id INTEGER,
		FOREIGN KEY(user_id) REFERENCES users(id)
	)`)
	if err != nil {
		return err
	}

	// Seed one active and one expired RSA key pair on every start
	// (safe for :memory: test DBs).
	now := s.now()
	if err := s.generateAndStoreKey(now.Add(time.Hour)); err != nil {
		return fmt.Errorf("seed active key: %w", err)
	}
	if err := s.generateAndStoreKey(now.Add(-30 * time.Minute)); err != nil {
		return fmt.Errorf("seed expired key: %w", err)
	}

	return nil
}

// generateAndStoreKey creates a 2048-bit RSA key, encrypts it with AES-GCM,
// and inserts it into the keys table.
func (s *Server) generateAndStoreKey(expiry time.Time) error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}

	// Serialize to PKCS1 PEM first, then encrypt.
	pemBytes := privateKeyToPEM(priv)
	encrypted, err := aesEncrypt(s.aesKey, pemBytes)
	if err != nil {
		return fmt.Errorf("encrypt key: %w", err)
	}

	_, err = s.db.Exec(
		`INSERT INTO keys(key, exp) VALUES (?, ?)`,
		encrypted,
		expiry.Unix(),
	)
	return err
}

// Routes registers all HTTP endpoints.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/jwks.json", s.handleJWKS)
	mux.HandleFunc("/auth", s.handleAuth)
	mux.HandleFunc("/register", s.handleRegister)
	return mux
}

// handleJWKS returns a JWKS document with all non-expired public keys.
// Only GET is permitted.
func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	now := s.now().Unix()

	// Only unexpired rows.
	rows, err := s.db.Query(
		`SELECT kid, key FROM keys WHERE exp > ?`, now,
	)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	jwks := make([]any, 0)

	for rows.Next() {
		var kid int64
		var encrypted []byte

		if err := rows.Scan(&kid, &encrypted); err != nil {
			continue
		}

		// Decrypt ciphertext → PEM → RSA key.
		pemBytes, err := aesDecrypt(s.aesKey, encrypted)
		if err != nil {
			continue
		}
		priv, err := pemToPrivateKey(pemBytes)
		if err != nil {
			continue
		}

		jwks = append(jwks, rsaPublicToJWK(kid, &priv.PublicKey))
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": jwks})
}

// handleAuth issues a signed JWT and logs the request.
//   - POST /auth            → valid JWT signed by an unexpired key
//   - POST /auth?expired=*  → JWT signed by an expired key
//
// Rate-limited to 10 requests/second. Exceeding returns 429.
func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	// Rate limiting — check before doing any DB work.
	ip := clientIP(r)
	if !s.rl.allow(ip) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}

	useExpired := strings.Contains(r.URL.RawQuery, "expired")
	username := extractUsername(r)

	s.mu.RLock()
	defer s.mu.RUnlock()

	now := s.now()

	var (
		kid      int64
		encrypted []byte
		expUnix  int64
	)

	if useExpired {
		err := s.db.QueryRow(
			`SELECT kid, key, exp FROM keys WHERE exp <= ? ORDER BY exp DESC LIMIT 1`,
			now.Unix(),
		).Scan(&kid, &encrypted, &expUnix)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	} else {
		err := s.db.QueryRow(
			`SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY exp ASC LIMIT 1`,
			now.Unix(),
		).Scan(&kid, &encrypted, &expUnix)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	}

	pemBytes, err := aesDecrypt(s.aesKey, encrypted)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	priv, err := pemToPrivateKey(pemBytes)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	claims := jwt.MapClaims{
		"sub": username,
		"iss": "jwks-server",
		"iat": now.Unix(),
		"exp": expUnix,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = fmt.Sprintf("%d", kid)

	signed, err := token.SignedString(priv)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// Log this request to auth_logs. Look up the user_id by username.
	// If the user isn't found (e.g. no /register was called), log NULL user_id.
	var userID sql.NullInt64
	var uid int64
	if err := s.db.QueryRow(`SELECT id FROM users WHERE username = ?`, username).Scan(&uid); err == nil {
		userID = sql.NullInt64{Int64: uid, Valid: true}
	}

	_, _ = s.db.Exec(
		`INSERT INTO auth_logs(request_ip, user_id) VALUES (?, ?)`,
		ip,
		userID,
	)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"token": signed})
}

// handleRegister creates a new user with a UUIDv4 password hashed via Argon2.
// POST /register — accepts {"username": "...", "email": "..."}
// Returns {"password": "<uuid>"} with HTTP 201 Created.
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Username string `json:"username"`
		Email    string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Username == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// Generate a UUIDv4 as the plaintext password.
	password := uuid.New().String()

	// Hash with Argon2id — parameters are intentionally conservative for a
	// class project; production would tune these per server capability.
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// Argon2id parameters: time=1, memory=64MB, threads=4, keyLen=32
	hash := argon2.IDKey([]byte(password), salt, 1, 64*1024, 4, 32)

	// Encode as "$argon2id$salt_b64$hash_b64" for storage.
	hashEncoded := fmt.Sprintf("$argon2id$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	)

	var email sql.NullString
	if req.Email != "" {
		email = sql.NullString{String: req.Email, Valid: true}
	}

	_, err := s.db.Exec(
		`INSERT INTO users(username, password_hash, email) VALUES (?, ?, ?)`,
		req.Username,
		hashEncoded,
		email,
	)
	if err != nil {
		// Most likely a UNIQUE constraint violation.
		w.WriteHeader(http.StatusConflict)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"password": password})
}

// ---------------------------------------------------------------------------
// AES-GCM helpers
// ---------------------------------------------------------------------------

// aesEncrypt encrypts plaintext using AES-256-GCM.
// A random 12-byte nonce is prepended to the ciphertext so it can be
// recovered during decryption without a separate DB column.
func aesEncrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	// Seal appends the ciphertext + tag to nonce.
	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return ciphertext, nil
}

// aesDecrypt reverses aesEncrypt. Expects nonce prepended to ciphertext.
func aesDecrypt(key, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

// ---------------------------------------------------------------------------
// RSA / PEM helpers
// ---------------------------------------------------------------------------

// privateKeyToPEM serializes an RSA private key as PKCS1 PEM bytes.
func privateKeyToPEM(priv *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(priv),
	})
}

// pemToPrivateKey deserializes a PKCS1 PEM-encoded RSA private key.
func pemToPrivateKey(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// rsaPublicToJWK converts an RSA public key into a JWK map.
func rsaPublicToJWK(kid int64, pub *rsa.PublicKey) map[string]string {
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())

	return map[string]string{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": fmt.Sprintf("%d", kid),
		"n":   n,
		"e":   e,
	}
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

// extractUsername tries HTTP Basic Auth, then a JSON body "username" field,
// then falls back to "fake-user".
func extractUsername(r *http.Request) string {
	if user, _, ok := r.BasicAuth(); ok && user != "" {
		return user
	}
	var body struct {
		Username string `json:"username"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err == nil && body.Username != "" {
		return body.Username
	}
	return "fake-user"
}

// clientIP extracts the remote IP from the request, stripping the port.
func clientIP(r *http.Request) string {
	ip := r.RemoteAddr
	if i := strings.LastIndex(ip, ":"); i != -1 {
		ip = ip[:i]
	}
	return ip
}
