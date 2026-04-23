# ShopZone — Password Reset API

> Backend solution for **Ticket #4471 — Account Recovery**. Built as part of the Digital Zone Senior Security Engineer Technical Assessment

---

## Overview

A self-service password reset API built with Python and FastAPI, designed with
security-first principles. This service allows ShopZone customers to recover
their accounts via a time-limited, single-use, cryptographically secure reset
token — eliminating the need for manual intervention by customer support agents.

FastAPI was chosen for its async support, strong validation via Pydantic, and automatic OpenAPI documentation.

This design mitigates common account recovery threats including token leakage,
replay attacks, brute-force attempts, and user enumeration. Also, this design aligns with OWASP Top 10 API Security Risks, addressing authentication, abuse prevention, and secure token handling.

---

## Architecture

```
Client → POST /auth/forgot-password → Validate → Generate token → Hash & store → Simulate email
Client → POST /auth/reset-password  → Validate → Hash & lookup → Check expiry → Update password → Invalidate token
```

This flow ensures that reset tokens are never stored in plaintext and are validated securely before any password update.

---

## How to Run

```bash
pip install -r requirements.txt
uvicorn app:app --reload --port 8000
```

Server starts at:
```
http://localhost:8000
```

Auto-generated API docs at:
```
http://localhost:8000/docs
```

---

## How to Test

### Option 1 — Swagger UI

Open http://localhost:8000/docs in your browser. FastAPI provides a full interactive UI where you can execute both the endpoints directly and reset the password.

### Option 2 — curl 

### Forgot Password

```bash
curl -s -X POST http://localhost:8000/auth/forgot-password \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@shopzone.com"}' | python3 -m json.tool
```

Copy the token printed in the server console, then:

### Reset Password

```bash
curl -s -X POST http://localhost:8000/auth/reset-password \
  -H "Content-Type: application/json" \
  -d '{"token": "PASTE_TOKEN_HERE", "new_password": "MyNewSecure1!"}' \
  | python3 -m json.tool
```

---

## Security Design

| Concern | Approach |
|---|---|
| Password storage | `bcrypt` with work factor 13 (OWASP recommended) — resistant to brute-force and rainbow table attacks |
| Token generation | `secrets.token_urlsafe(32)` — 256-bit CSPRNG, computationally infeasible to guess |
| Token storage | SHA-256 hash of the raw token stored — raw token never persisted |
| Token delivery | Logged to console for simulation; in production, sent via secure email and never logged |
| Token lifetime | 15-minute TTL, rejected and deleted on expiry |
| Token reuse | Deleted immediately after a successful reset (one-time use) |
| User enumeration | Identical response whether the email exists or not |
| Timing attacks | Constant-time style dummy operations are used to reduce timing-based user enumeration signals |
| Duplicate requests | Issuing a new token invalidates all previous tokens for that account |
| Weak passwords | Server-side policy: 12+ chars, upper, lower, digit, special character |
| Password reuse | Rejected if new password matches current password |
| Abuse prevention | Sliding window rate limiter: IP + email, max 3 requests per 5 minutes |
| IP spoofing | X-Forwarded-For only trusted from known proxies |
| Security headers | HSTS, X-Content-Type-Options, X-Frame-Options, Cache-Control, Referrer-Policy (CSP disabled for Swagger UI compatibility; recommended in production) |
| Memory hygiene | Background task purges expired tokens every 60 seconds |

---

## Tech Stack

- **Runtime:** Python 3.9+
- **Framework:** FastAPI (async)
- **Validation:** Pydantic v2
- **Hashing:** bcrypt via passlib (passwords), SHA-256 (tokens)
- **Storage:** In-memory (as per challenge constraints)
- **Dependencies:** `fastapi`, `uvicorn`, `passlib (with bcrypt)`, `pydantic[email]`

---

## Project Structure

```
shopzone-api/
├── app.py            # Application entry point — all routes and logic
├── requirements.txt  # Python dependencies
└── README.md         # You are here
```

---

## Getting Started

### Prerequisites
- Python 3.9 or higher
- pip

### Installation

```bash
# 1. Clone the repository or naviagte to the project folder (if already exists)
git clone https://github.com/nitmalviya03/shopzone-secure-password-reset-api.git

# 2. Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Start the server
uvicorn app:app --reload --port 8000
```

Server starts at **http://localhost:8000**
API docs at **http://localhost:8000/docs**

---

## API Reference

### `POST /auth/forgot-password`

Initiates the password reset flow for a registered email address.

**Request**
```json
{
  "email": "alice@shopzone.com"
}
```

**Response — 200 OK** *(always, regardless of whether the email exists)*
```json
{
  "message": "If an account with that email exists, a reset link has been sent."
}
```

**Other responses**

| Status | Reason |
|---|---|
| `422` | Invalid email format |
| `429` | Rate limit exceeded |

---

### `POST /auth/reset-password`

Completes the reset using the token and sets a new password.

**Request**
```json
{
  "token": "<token-from-email>",
  "new_password": "MyNewSecure1!"
}
```

**Response — 200 OK**
```json
{
  "message": "Password has been successfully reset."
}
```

**Other responses**

| Status | Reason |
|---|---|
| `400` | Invalid or expired token |
| `400` | New password same as current password |
| `422` | Password does not meet strength requirements |
| `429` | Rate limit exceeded |

---

## Testing

Two accounts are pre-loaded for testing:

| Email | Password |
|---|---|
| alice@shopzone.com | OldPassword123! |
| bob@shopzone.com | OldPassword456! |

### Step 1 — Request a reset token

```bash
curl -s -X POST http://localhost:8000/auth/forgot-password \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@shopzone.com"}' | python3 -m json.tool
```

Copy the token printed in the **server console**.

### Step 2 — Reset the password

```bash
curl -s -X POST http://localhost:8000/auth/reset-password \
  -H "Content-Type: application/json" \
  -d '{"token": "PASTE_TOKEN_HERE", "new_password": "MyNewSecure1!"}' \
  | python3 -m json.tool
```

### Edge Cases

```bash
# Unknown email — same 200 response (no enumeration)
curl -s -X POST http://localhost:8000/auth/forgot-password \
  -H "Content-Type: application/json" \
  -d '{"email": "unknown@shopzone.com"}' | python3 -m json.tool

# Invalid token
curl -s -X POST http://localhost:8000/auth/reset-password \
  -H "Content-Type: application/json" \
  -d '{"token": "invalidtoken000000000000000000000000", "new_password": "MyNewSecure1!"}' \
  | python3 -m json.tool

# Weak password — triggers 422
curl -s -X POST http://localhost:8000/auth/reset-password \
  -H "Content-Type: application/json" \
  -d '{"token": "PASTE_TOKEN_HERE", "new_password": "weak"}' \
  | python3 -m json.tool

# Password reuse — triggers 400
curl -s -X POST http://localhost:8000/auth/reset-password \
  -H "Content-Type: application/json" \
  -d '{"token": "PASTE_TOKEN_HERE", "new_password": "OldPassword123!"}' \
  | python3 -m json.tool

# Rate limiting — run 4 times rapidly to trigger 429
for i in 1 2 3 4; do
  curl -s -X POST http://localhost:8000/auth/forgot-password \
    -H "Content-Type: application/json" \
    -d '{"email": "alice@shopzone.com"}'
  echo ""
done
```

---

## Tradeoffs & Assumptions

**In-memory store** — All data resets on server restart. A production system
would use PostgreSQL for user records and Redis for short-lived tokens with
native TTL support.

**Token delivery** — Reset tokens are printed to the server console to simulate
email delivery. A production system would integrate a transactional email
provider (e.g. AWS SES, SendGrid) and deliver a full reset URL. Tokens would
never appear in logs — only an 8-character prefix is logged for traceability.

**Rate limiting** — Implemented per IP and per email using a fixed window
algorithm. A production system would use Redis-backed sliding window rate
limiting and potentially introduce CAPTCHA for repeated failures.

**bcrypt work factor** — Set to 13 (OWASP recommended minimum), approximately
400ms per hash on modern hardware. Should be tuned based on server capacity
in production.

**HTTPS** — Not enforced at the application layer; assumed to be terminated
at the infrastructure level (reverse proxy / load balancer) in production.

**Trusted proxies** — `TRUSTED_PROXIES` is intentionally empty for local
testing. In production, populate this with your load balancer IPs to enable
accurate IP detection behind a reverse proxy.

---

## What I Would Add in Production

- [ ] Persistent storage (PostgreSQL + Redis)
- [ ] Real email delivery (AWS SES / SendGrid) with a signed reset URL
- [ ] Redis-backed rate limiting with sliding window algorithm
- [ ] IP-based rate limiting at the infrastructure level (WAF / API Gateway)
- [ ] CAPTCHA after repeated failed attempts
- [ ] Structured log aggregation (Datadog, Splunk, CloudWatch)
- [ ] Unit and integration tests (`pytest` + `httpx`)
- [ ] Docker + docker-compose for local development
- [ ] Environment-based configuration (`.env` / AWS Secrets Manager)
- [ ] Account lockout policy after N failed reset attempts

---
