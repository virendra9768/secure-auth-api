# Authentication Flow & Security Decisions

## Structure

The codebase is split into four layers:

- **Routes & Middlewares (`src/routes/`, `src/middlewares/`)** — HTTP routing under `/api/auth`, tiered `express-rate-limit` policies, Zod input validation (`validate.middleware.ts`), JWT guards (`requireAuth`, `requireTemp2FA`), and centralized error handling.
- **Controllers (`src/controllers/auth.controller.ts`)** — Thin Express handlers that read validated inputs and request metadata (`req.ip`, `user-agent`), call services, and set or clear the `HttpOnly` refresh cookie.
- **Services (`src/services/`)** — Core logic and transaction boundaries: `auth.service.ts` (registration, login, profile, logout), `token.service.ts` (JWTs and refresh rotation), `twoFactor.service.ts` (TOTP setup, verification, backup codes, disable), and `crypto.service.ts` (Argon2id, AES-256-GCM, SHA-256, HMAC-SHA256).
- **Repositories (`src/repositories/`)** — Parameterized `mysql2/promise` queries and row-level locking helpers (`SELECT ... FOR UPDATE`) executed through `withTransaction` in `src/config/database.ts`.

## Database Design (`database/schema.sql`)

- `users`: Stores UUID primary keys, unique normalized emails, Argon2id `password_hash`, and 2FA columns (`totp_enabled`, `totp_secret_encrypted`, `totp_pending_secret_encrypted`, `totp_last_used_step`, `totp_verified_at`).
- `refresh_tokens`: Stores SHA-256 hashes of opaque refresh tokens (`token_hash`), `family_id` to group a login session's rotation chain, `replaced_by_id`, `expires_at`, `revoked_at`, `revoke_reason`, and client metadata.
- `mfa_challenges`: Tracks short-lived, single-use 2FA login tokens (`token_hash`, `attempts`, `expires_at`, `consumed_at`).
- `backup_codes`: Stores HMAC-SHA256 hashes of single-use recovery codes (`code_hash`, `used_at`).

All timestamps use UTC `DATETIME(3)` and `UTC_TIMESTAMP(3)` with `timezone: 'Z'` on the connection pool to avoid local timezone mismatches.

## Authentication & Token Flows

### Login & 2FA
1. `POST /api/auth/login` verifies the user's password with Argon2id.
2. If 2FA is disabled, it issues a 15-minute JWT `accessToken` in the JSON body and sets a 384-bit opaque `refreshToken` in an `HttpOnly; SameSite=Strict` cookie scoped to `/api/auth`.
3. If 2FA is enabled, it creates a `mfa_challenges` row (5-minute TTL) and returns `{ requires2FA: true, tempToken }`. `tempToken` is signed with a separate secret (`JWT_TEMP_SECRET`) and `purpose: "2fa_login"`, so `requireAuth` rejects it on normal endpoints.
4. `POST /api/auth/2fa/verify-login` validates `tempToken` and locks the `mfa_challenges` row (`FOR UPDATE`), checks `attempts < 5` and `consumed_at IS NULL`, validates the 6-digit TOTP (or single-use backup code), rejects same-window TOTP replays via `totp_last_used_step`, marks the challenge consumed, and issues full session tokens.

### Refresh Token Rotation & Reuse Detection
1. `POST /api/auth/refresh` reads the `refreshToken` cookie, hashes it with SHA-256, and locks the matching row (`FOR UPDATE`).
2. If the token is active and unexpired, it marks the row `revoked_at = UTC_TIMESTAMP(3)`, `revoke_reason = 'rotated'`, links `replaced_by_id`, and inserts a new token in the same `family_id`.
3. If a token with `revoke_reason = 'rotated'` is presented again, someone replayed a superseded token. The service revokes every active token sharing that `family_id` (`revoke_reason = 'reuse_detected'`), commits that revocation before returning `401`, and clears the cookie.

### Logout & Stateless Access Token Trade-off
- `POST /api/auth/logout` revokes the refresh token matching the request cookie (`revoke_reason = 'logout'`) and clears the cookie.
- `POST /api/auth/logout-all` revokes all active `refresh_tokens` rows for the authenticated user (`revoke_reason = 'logout_all'`) and clears the cookie.
- Access tokens are stateless 15-minute JWTs rather than DB-checked on every request. This avoids a database lookup per authenticated API call; after logout, no new tokens can be refreshed, and any already-issued access token expires within `JWT_ACCESS_TTL`. If immediate per-request revocation is needed later, a Redis `jti` blocklist can be checked inside `requireAuth`.

## Security Measures

- **Password hashing:** Passwords use Argon2id (`memoryCost: 65536`, `timeCost: 3`, `parallelism: 1`) and are capped at 128 characters to prevent hashing DoS.
- **Account enumeration & timing:** `POST /api/auth/register` always returns `202 Accepted` with a generic message and runs a dummy Argon2id verification on existing emails. `POST /api/auth/login` also runs dummy Argon2id work when an email is not found and returns a generic `401 Invalid email or password`.
- **Encryption & token hashing:** TOTP secrets are encrypted at rest with AES-256-GCM (random 96-bit IV + 128-bit auth tag) because the server must decrypt them to validate TOTP codes. Pending secrets are stored separately in `totp_pending_secret_encrypted` until `verify-setup` succeeds so abandoned setups do not lock out users. High-entropy tokens are SHA-256 hashed; lower-entropy backup codes are keyed with HMAC-SHA256 (`BACKUP_CODE_PEPPER`) and compared via `crypto.timingSafeEqual`.
- **XSS / CSRF / CORS:** Refresh tokens stay in `HttpOnly; SameSite=Strict` cookies scoped to `/api/auth`, while authenticated requests use `Authorization: Bearer` headers. Requests with a disallowed `Origin` are rejected with `403`.
- **Abuse & log hygiene:** `express-rate-limit` enforces separate windows for global traffic (120/15m), register/login (15/15m), 2FA endpoints (8/5m), and refresh (30/15m). Request size is capped at `16kb`, Helmet sets strict API headers, and Pino redacts `authorization`, `cookie`, `set-cookie`, `password`, tokens, OTPs, secrets, and backup codes from logs.
