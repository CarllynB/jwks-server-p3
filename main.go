package main

import (
	"log"
	"net/http"
	"os"
)

/*
Entry point for the Project 3 JWKS server.

Reads the AES encryption key from the NOT_MY_KEY environment variable.
The key is padded or truncated to exactly 32 bytes for AES-256.

Start the server:

	NOT_MY_KEY="your-secret-key-here" go run .
*/
func main() {
	// Read the AES key from the environment — never hard-code secrets.
	rawKey := os.Getenv("NOT_MY_KEY")
	if rawKey == "" {
		log.Fatal("NOT_MY_KEY environment variable is required")
	}

	aesKey := deriveAESKey(rawKey)

	s, err := NewServer(DBFile, aesKey)
	if err != nil {
		log.Fatal(err)
	}

	log.Println("JWKS server listening on http://localhost:8080")
	log.Fatal(http.ListenAndServe(":8080", s.Routes()))
}

// deriveAESKey converts an arbitrary-length string into a 32-byte AES-256 key
// by padding with zeros or truncating. In a real system you would use a KDF
// (e.g. HKDF), but this is sufficient for a class project.
func deriveAESKey(raw string) []byte {
	key := make([]byte, 32)
	copy(key, []byte(raw))
	return key
}
