# Secure Auth API

Production-oriented REST API authentication system built with **Node.js**, **Express 5**, **TypeScript**, and **MySQL 8**, featuring Argon2id password hashing, `jose` JWT access tokens, `HttpOnly` refresh token rotation with reuse detection, and AES-256-GCM encrypted TOTP Two-Factor Authentication (2FA) with single-use backup codes.

---

## Prerequisites

- **Node.js** `>= 20.0.0`
- **MySQL 8.0** (via Docker Compose or local installation)

---

## Quick Start

### 1. Install Dependencies

```bash
npm install
```

### 2. Configure Environment Variables

Copy `.env.example` to `.env` and update values as needed:

```bash
cp .env.example .env
```

If using the bundled `docker-compose.yml` MySQL container, set the database credentials in `.env` to match:

```env
DB_HOST=127.0.0.1
DB_PORT=3306
DB_USER=appuser
DB_PASSWORD=apppassword
DB_NAME=secure_auth_api
```

Generate fresh secrets before any non-local deployment:
- `JWT_ACCESS_SECRET` & `JWT_TEMP_SECRET` (must be distinct, >= 32 chars):
  `node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"`
- `TOTP_ENCRYPTION_KEY` (exactly 64 hex chars / 32 bytes):
  `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`
- `BACKUP_CODE_PEPPER` (>= 32 chars):
  `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`

### 3. Start MySQL & Initialize Schema

Using Docker Compose (automatically loads `database/schema.sql` on first initialization):

```bash
docker compose up -d
```

Or import `database/schema.sql` manually into an existing MySQL 8 instance:

```bash
mysql -u root -p < database/schema.sql
```

### 4. Run the Server

```bash
# Development (with watch mode)
npm run dev

# Production build & start
npm run build
npm start
```

The API listens on `http://localhost:3000` by default.

---

## API Endpoints

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | None | Health check (verifies MySQL connectivity) |
| `POST` | `/api/auth/register` | None | Register user (`202 Accepted`, anti-enumeration) |
| `POST` | `/api/auth/login` | None | Login (returns `accessToken` + `refreshToken` cookie, or `tempToken` if 2FA is enabled) |
| `GET` | `/api/auth/me` | `Bearer <accessToken>` | Get authenticated user profile & 2FA status |
| `POST` | `/api/auth/2fa/setup` | `Bearer <accessToken>` | Generate TOTP secret, `otpauthUri`, and QR code data URL |
| `POST` | `/api/auth/2fa/verify-setup` | `Bearer <accessToken>` | Verify OTP to activate 2FA and receive 8 backup codes |
| `POST` | `/api/auth/2fa/verify-login` | `Bearer <tempToken>` | Complete 2FA login using a 6-digit OTP or backup code |
| `POST` | `/api/auth/2fa/disable` | `Bearer <accessToken>` | Disable 2FA (requires password + valid OTP) |
| `POST` | `/api/auth/refresh` | `refreshToken` cookie | Rotate refresh token & issue a new `accessToken` |
| `POST` | `/api/auth/logout` | `refreshToken` cookie | Revoke current session & clear cookie |
| `POST` | `/api/auth/logout-all` | `Bearer <accessToken>` | Revoke all active sessions for the user & clear cookie |

---

## Testing

### Automated Tests

```bash
# Typecheck
npm run typecheck

# Run unit tests
npm test

# Run MySQL integration tests (requires running MySQL; clears tables before each test)
RUN_INTEGRATION_TESTS=true npm run test:integration
```

### Manual Testing with Postman

Import `postman/Auth_System.postman_collection.json` into Postman. It includes pre-configured collection variables (`baseUrl`, `accessToken`, `tempToken`, `backupCode`, etc.) and test scripts that automatically capture tokens across requests.

---

## Architecture & Security Decisions

See [SECURITY_AND_ARCHITECTURE.md](./SECURITY_AND_ARCHITECTURE.md) for the four-layer architecture, database schema design, token rotation & reuse detection flow, and threat model.
