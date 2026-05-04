package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

/*
Test suite for Project 3.
Covers every rubric item:
  - AES encryption round-trip
  - JWKS returns only unexpired keys (decrypted correctly)
  - POST /auth returns valid JWT, logs the request, enforces rate limit
  - POST /auth?expired returns expired JWT
  - POST /register creates user, returns UUIDv4 password, rejects duplicates
  - auth_logs row is written on each successful /auth request
  - Rate limiter returns 429 after 10 requests/second
  - 405 for wrong HTTP methods
*/

// testAESKey is a fixed 32-byte key used across all tests.
var testAESKey = []byte("test-key-32-bytes-padded-to-size")

// newTestServer returns a fresh in-memory server for each test.
func newTestServer(t *testing.T) *Server {
	t.Helper()
	s, err := NewServer(":memory:", testAESKey)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return s
}

// ---------------------------------------------------------------------------
// AES helpers
// ---------------------------------------------------------------------------

func TestAESRoundTrip(t *testing.T) {
	plaintext := []byte("hello, world — this is a test message")

	ct, err := aesEncrypt(testAESKey, plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	got, err := aesDecrypt(testAESKey, ct)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if string(got) != string(plaintext) {
		t.Fatalf("round-trip mismatch: got %q want %q", got, plaintext)
	}
}

func TestAESDecryptBadKey(t *testing.T) {
	ct, _ := aesEncrypt(testAESKey, []byte("secret"))
	wrongKey := []byte("wrong-key-32-bytes-padded-000000")
	_, err := aesDecrypt(wrongKey, ct)
	if err == nil {
		t.Fatal("expected error decrypting with wrong key")
	}
}

func TestAESDecryptTooShort(t *testing.T) {
	_, err := aesDecrypt(testAESKey, []byte("short"))
	if err == nil {
		t.Fatal("expected error for too-short ciphertext")
	}
}

// ---------------------------------------------------------------------------
// PEM helpers
// ---------------------------------------------------------------------------

func TestPEMRoundTrip(t *testing.T) {
	s := newTestServer(t)

	var encrypted []byte
	if err := s.db.QueryRow(`SELECT key FROM keys LIMIT 1`).Scan(&encrypted); err != nil {
		t.Fatalf("query: %v", err)
	}

	pemBytes, err := aesDecrypt(s.aesKey, encrypted)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	priv, err := pemToPrivateKey(pemBytes)
	if err != nil {
		t.Fatalf("pemToPrivateKey: %v", err)
	}

	roundTripped := privateKeyToPEM(priv)
	priv2, err := pemToPrivateKey(roundTripped)
	if err != nil {
		t.Fatalf("second pemToPrivateKey: %v", err)
	}

	if priv.N.Cmp(priv2.N) != 0 {
		t.Fatal("round-tripped key does not match original")
	}
}

func TestPemToPrivateKeyBadInput(t *testing.T) {
	_, err := pemToPrivateKey([]byte("not a pem block"))
	if err == nil {
		t.Fatal("expected error")
	}
}

// ---------------------------------------------------------------------------
// JWKS endpoint
// ---------------------------------------------------------------------------

func TestJWKSOnlyServesUnexpiredKeys(t *testing.T) {
	s := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	rr := httptest.NewRecorder()
	s.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}

	var body struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if len(body.Keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(body.Keys))
	}

	for _, field := range []string{"kid", "kty", "alg", "use", "n", "e"} {
		if body.Keys[0][field] == nil || body.Keys[0][field] == "" {
			t.Errorf("JWK missing field %q", field)
		}
	}
}

func TestJWKSEmptyWhenAllExpired(t *testing.T) {
	s := newTestServer(t)
	s.now = func() time.Time { return time.Now().Add(2 * time.Hour) }

	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	rr := httptest.NewRecorder()
	s.Routes().ServeHTTP(rr, req)

	var body struct {
		Keys []map[string]any `json:"keys"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &body)

	if len(body.Keys) != 0 {
		t.Fatalf("expected 0 keys, got %d", len(body.Keys))
	}
}

func TestJWKSSkipsBadEncryptedRows(t *testing.T) {
	s := newTestServer(t)

	future := s.now().Add(2 * time.Hour).Unix()
	_, _ = s.db.Exec(`INSERT INTO keys(key, exp) VALUES (?, ?)`, []byte("bad-ciphertext"), future)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	rr := httptest.NewRecorder()
	s.Routes().ServeHTTP(rr, req)

	var body struct {
		Keys []map[string]any `json:"keys"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &body)

	// Bad row is silently skipped; the one valid row remains.
	if len(body.Keys) != 1 {
		t.Errorf("expected 1 valid key, got %d", len(body.Keys))
	}
}

// ---------------------------------------------------------------------------
// /auth endpoint
// ---------------------------------------------------------------------------

func TestAuthReturnsValidJWT(t *testing.T) {
	s := newTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/auth", nil)
	req.RemoteAddr = "127.0.0.1:9000"
	rr := httptest.NewRecorder()
	s.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}

	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil || resp.Token == "" {
		t.Fatal("expected non-empty token")
	}

	// Verify the token using the matching public key from the DB.
	parsed, err := jwt.Parse(resp.Token, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			t.Fatalf("unexpected signing method: %v", token.Header["alg"])
		}
		kid := token.Header["kid"].(string)
		var encrypted []byte
		if err := s.db.QueryRow(`SELECT key FROM keys WHERE kid = ?`, kid).Scan(&encrypted); err != nil {
			return nil, err
		}
		pemBytes, err := aesDecrypt(s.aesKey, encrypted)
		if err != nil {
			return nil, err
		}
		priv, err := pemToPrivateKey(pemBytes)
		if err != nil {
			return nil, err
		}
		return &priv.PublicKey, nil
	})

	if err != nil || !parsed.Valid {
		t.Fatalf("token should be valid: %v", err)
	}
}

func TestAuthExpiredReturnsExpiredToken(t *testing.T) {
	s := newTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/auth?expired=true", nil)
	req.RemoteAddr = "127.0.0.1:9000"
	rr := httptest.NewRecorder()
	s.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}

	var resp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &resp)

	parsed, err := jwt.Parse(resp.Token, func(token *jwt.Token) (any, error) {
		kid := token.Header["kid"].(string)
		var encrypted []byte
		_ = s.db.QueryRow(`SELECT key FROM keys WHERE kid = ?`, kid).Scan(&encrypted)
		pemBytes, _ := aesDecrypt(s.aesKey, encrypted)
		priv, _ := pemToPrivateKey(pemBytes)
		return &priv.PublicKey, nil
	})

	if err == nil && parsed != nil && parsed.Valid {
		t.Fatal("expected token to be expired")
	}
}

func TestAuthAcceptsBasicAuth(t *testing.T) {
	s := newTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/auth", nil)
	req.RemoteAddr = "127.0.0.1:9000"
	req.SetBasicAuth("userABC", "password123")
	rr := httptest.NewRecorder()
	s.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
}

func TestAuthAcceptsJSONBody(t *testing.T) {
	s := newTestServer(t)

	body := strings.NewReader(`{"username":"userABC","password":"password123"}`)
	req := httptest.NewRequest(http.MethodPost, "/auth", body)
	req.RemoteAddr = "127.0.0.1:9000"
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	s.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
}

func TestAuthLogsRequest(t *testing.T) {
	s := newTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/auth", nil)
	req.RemoteAddr = "10.0.0.1:5555"
	rr := httptest.NewRecorder()
	s.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}

	var count int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM auth_logs WHERE request_ip = ?`, "10.0.0.1").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 auth_logs row, got %d", count)
	}
}

func TestAuthReturns500WhenNoValidKey(t *testing.T) {
	s := newTestServer(t)
	_, _ = s.db.Exec(`DELETE FROM keys`)

	req := httptest.NewRequest(http.MethodPost, "/auth", nil)
	req.RemoteAddr = "127.0.0.1:9000"
	rr := httptest.NewRecorder()
	s.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rr.Code)
	}
}

func TestAuthReturns500WhenNoExpiredKey(t *testing.T) {
	s := newTestServer(t)
	_, _ = s.db.Exec(`DELETE FROM keys WHERE exp <= ?`, s.now().Unix())

	req := httptest.NewRequest(http.MethodPost, "/auth?expired=true", nil)
	req.RemoteAddr = "127.0.0.1:9000"
	rr := httptest.NewRecorder()
	s.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rr.Code)
	}
}

// ---------------------------------------------------------------------------
// Rate limiter
// ---------------------------------------------------------------------------

func TestRateLimiterBlocks11thRequest(t *testing.T) {
	s := newTestServer(t)

	var lastCode int
	for i := 0; i < 11; i++ {
		req := httptest.NewRequest(http.MethodPost, "/auth", nil)
		req.RemoteAddr = "192.168.1.1:1234"
		rr := httptest.NewRecorder()
		s.Routes().ServeHTTP(rr, req)
		lastCode = rr.Code
	}

	if lastCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 11th request, got %d", lastCode)
	}
}

func TestRateLimiterResetsAfterWindow(t *testing.T) {
	rl := newRateLimiter()
	// Exhaust the window.
	for i := 0; i < 10; i++ {
		rl.allow("1.2.3.4")
	}
	// Simulate a new second by backdating the window start.
	rl.mu.Lock()
	rl.windowStart = time.Now().Add(-2 * time.Second)
	rl.mu.Unlock()

	// Should be allowed again.
	if !rl.allow("1.2.3.4") {
		t.Fatal("expected request to be allowed after window reset")
	}
}

func TestRateLimiterDifferentIPsAreIndependent(t *testing.T) {
	rl := newRateLimiter()
	for i := 0; i < 10; i++ {
		rl.allow("1.1.1.1")
	}
	// A different IP should still be allowed.
	if !rl.allow("2.2.2.2") {
		t.Fatal("expected different IP to be allowed")
	}
}

// ---------------------------------------------------------------------------
// /register endpoint
// ---------------------------------------------------------------------------

func TestRegisterCreatesUser(t *testing.T) {
	s := newTestServer(t)

	body := strings.NewReader(`{"username":"alice","email":"alice@example.com"}`)
	req := httptest.NewRequest(http.MethodPost, "/register", body)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	s.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	var resp struct {
		Password string `json:"password"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil || resp.Password == "" {
		t.Fatal("expected non-empty password in response")
	}

	// Password should look like a UUIDv4 (36 chars, 4 hyphens).
	if len(resp.Password) != 36 {
		t.Errorf("expected UUID length 36, got %d", len(resp.Password))
	}

	// User should exist in DB.
	var count int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE username = ?`, "alice").Scan(&count)
	if count != 1 {
		t.Errorf("expected user in DB, got count=%d", count)
	}
}

func TestRegisterRejectsDuplicate(t *testing.T) {
	s := newTestServer(t)

	for i, wantCode := range []int{http.StatusCreated, http.StatusConflict} {
		body := strings.NewReader(`{"username":"bob","email":"bob@example.com"}`)
		req := httptest.NewRequest(http.MethodPost, "/register", body)
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		s.Routes().ServeHTTP(rr, req)

		if rr.Code != wantCode {
			t.Fatalf("attempt %d: expected %d, got %d", i+1, wantCode, rr.Code)
		}
	}
}

func TestRegisterBadBody(t *testing.T) {
	s := newTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader("not-json"))
	rr := httptest.NewRecorder()
	s.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rr.Code)
	}
}

func TestRegisterMethodNotAllowed(t *testing.T) {
	s := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/register", nil)
	rr := httptest.NewRecorder()
	s.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rr.Code)
	}
}

// ---------------------------------------------------------------------------
// HTTP method enforcement
// ---------------------------------------------------------------------------

func TestMethodNotAllowed(t *testing.T) {
	s := newTestServer(t)

	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/auth"},
		{http.MethodPut, "/auth"},
		{http.MethodDelete, "/auth"},
		{http.MethodPost, "/.well-known/jwks.json"},
		{http.MethodPut, "/.well-known/jwks.json"},
		{http.MethodDelete, "/.well-known/jwks.json"},
	}

	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rr := httptest.NewRecorder()
		s.Routes().ServeHTTP(rr, req)
		if rr.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: expected 405, got %d", tc.method, tc.path, rr.Code)
		}
	}
}

// ---------------------------------------------------------------------------
// deriveAESKey (main.go helper)
// ---------------------------------------------------------------------------

func TestDeriveAESKeyLength(t *testing.T) {
	cases := []string{"short", "exactly-32-bytes-long-key-here!!", "a-much-longer-key-that-exceeds-32-bytes-in-total"}
	for _, raw := range cases {
		key := deriveAESKey(raw)
		if len(key) != 32 {
			t.Errorf("deriveAESKey(%q): got len %d, want 32", raw, len(key))
		}
	}
}

// ---------------------------------------------------------------------------
// clientIP helper
// ---------------------------------------------------------------------------

func TestClientIP(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.168.0.5:12345"
	if ip := clientIP(req); ip != "192.168.0.5" {
		t.Errorf("expected 192.168.0.5, got %q", ip)
	}
}

// ---------------------------------------------------------------------------
// rsaPublicToJWK
// ---------------------------------------------------------------------------

func TestRsaPublicToJWK(t *testing.T) {
	s := newTestServer(t)

	var kid int64
	var encrypted []byte
	if err := s.db.QueryRow(`SELECT kid, key FROM keys LIMIT 1`).Scan(&kid, &encrypted); err != nil {
		t.Fatalf("query: %v", err)
	}

	pemBytes, _ := aesDecrypt(s.aesKey, encrypted)
	priv, _ := pemToPrivateKey(pemBytes)
	jwk := rsaPublicToJWK(kid, &priv.PublicKey)

	for _, field := range []string{"kty", "use", "alg", "kid", "n", "e"} {
		if jwk[field] == "" {
			t.Errorf("JWK missing field %q", field)
		}
	}
}
