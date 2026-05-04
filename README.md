# JWKS Server (Project 3)

Extends Project 2 with AES-encrypted key storage, user registration, authentication logging, and a rate limiter.

## What it does
- Runs on **port 8080**
- `GET /.well-known/jwks.json` — returns all unexpired public keys from the DB
- `POST /auth` — returns a valid RS256 JWT; rate-limited to 10 req/s per IP
- `POST /auth?expired=true` — returns a JWT signed by the expired key
- `POST /register` — registers a user, returns a UUIDv4 password

## New in Project 3
- **AES-256-GCM encryption** — private keys are encrypted in the DB using `NOT_MY_KEY`
- **User registration** — `POST /register` creates users with Argon2id-hashed passwords
- **Auth logging** — every `POST /auth` is recorded in `auth_logs`
- **Rate limiter** — `POST /auth` returns `429 Too Many Requests` after 10 req/s per IP

## Database
- File: `totally_not_my_privateKeys.db` (created automatically on start)
- Three tables: `keys`, `users`, `auth_logs`

```sql
CREATE TABLE IF NOT EXISTS keys(
    kid INTEGER PRIMARY KEY AUTOINCREMENT,
    key BLOB NOT NULL,      -- AES-256-GCM encrypted PKCS1 PEM
    exp INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    email TEXT UNIQUE,
    date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP
);

CREATE TABLE IF NOT EXISTS auth_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_ip TEXT NOT NULL,
    request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    user_id INTEGER,
    FOREIGN KEY(user_id) REFERENCES users(id)
);
```

## Run it

```bash
# Set the AES encryption key (never commit this)
export NOT_MY_KEY="your-secret-key-here"

go mod tidy
go run .
```

Server starts at: `http://localhost:8080`

## Try it

```bash
# Register a user (returns a UUIDv4 password)
curl -s -X POST -H "Content-Type: application/json" \
  -d '{"username":"userABC","email":"user@example.com"}' \
  http://localhost:8080/register

# Get JWKS
curl -s http://localhost:8080/.well-known/jwks.json

# Auth with Basic Auth
curl -s -X POST -u userABC:password123 http://localhost:8080/auth

# Auth with JSON body
curl -s -X POST -H "Content-Type: application/json" \
  -d '{"username":"userABC","password":"password123"}' \
  http://localhost:8080/auth

# Expired token
curl -s -X POST "http://localhost:8080/auth?expired=true"
```

## Tests + coverage

```bash
NOT_MY_KEY="test-key-32-bytes-padded-to-size" go test ./... -cover
```

> 80%+ statement coverage.

## Security notes
- AES key is read from `NOT_MY_KEY` env var — **never commit secrets**
- All SQL queries use parameterized placeholders — no SQL injection possible
- Argon2id parameters: time=1, memory=64MB, threads=4, keyLen=32
- AES-GCM uses a random 12-byte nonce per encryption, prepended to ciphertext
