# Secure Auth API

REST authentication service built with Node.js, Express 5, TypeScript, and MySQL 8. Implements user registration, login, TOTP two-factor authentication with backup codes, refresh token rotation with reuse detection, and session revocation.

## Requirements

- Node.js >= 20
- MySQL 8.0 (via Docker Compose or a local instance)

## Setup

1. Install dependencies:

```bash
npm install
```

2. Create `.env` from `.env.example`:

```bash
cp .env.example .env
```

If you are using the included `docker-compose.yml`, set the database settings in `.env` to:

```env
DB_HOST=127.0.0.1
DB_PORT=3306
DB_USER=appuser
DB_PASSWORD=apppassword
DB_NAME=secure_auth_api
```

Replace the placeholder secrets (`JWT_ACCESS_SECRET`, `JWT_TEMP_SECRET`, `TOTP_ENCRYPTION_KEY`, and `BACKUP_CODE_PEPPER`) before running outside local dev. You can generate keys with Node:

```bash
node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

3. Start MySQL (automatically applies `database/schema.sql` on first boot):

```bash
docker compose up -d
```

Or import the schema manually:

```bash
mysql -u root -p < database/schema.sql
```

4. Start the API server (defaults to `http://localhost:3000`):

```bash
npm run dev
```

For a compiled build:

```bash
npm run build
npm start
```

## Endpoints

| Method | Path | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | None | Health check (pings MySQL) |
| `POST` | `/api/auth/register` | None | Register a new account |
| `POST` | `/api/auth/login` | None | Authenticate and issue tokens (or 2FA `tempToken`) |
| `GET` | `/api/auth/me` | `Bearer <accessToken>` | Fetch current user profile and 2FA state |
| `POST` | `/api/auth/2fa/setup` | `Bearer <accessToken>` | Generate TOTP secret, `otpauthUri`, and QR data URL |
| `POST` | `/api/auth/2fa/verify-setup` | `Bearer <accessToken>` | Confirm OTP, enable 2FA, and return 8 backup codes |
| `POST` | `/api/auth/2fa/verify-login` | `Bearer <tempToken>` | Finish login with a 6-digit OTP or backup code |
| `POST` | `/api/auth/2fa/disable` | `Bearer <accessToken>` | Disable 2FA (requires password + valid OTP) |
| `POST` | `/api/auth/refresh` | `refreshToken` cookie | Rotate refresh token and return a new `accessToken` |
| `POST` | `/api/auth/logout` | `refreshToken` cookie | Revoke the current session and clear cookie |
| `POST` | `/api/auth/logout-all` | `Bearer <accessToken>` | Revoke all active sessions for the user |

## Testing

```bash
npm run typecheck
npm test
```

MySQL integration tests are skipped by default so `npm test` does not require a running database. To run them against MySQL (note: they clear all auth tables before each test):

```bash
RUN_INTEGRATION_TESTS=true npm run test:integration
```

For manual testing, import `postman/Auth_System.postman_collection.json` into Postman.

## Design Notes

Authentication flows, database layout, and security decisions are documented in [SECURITY_AND_ARCHITECTURE.md](./SECURITY_AND_ARCHITECTURE.md).
