# Security & Architecture Overview

## 1. Architecture (Three-Layer + Data Access Separation)

The application strictly enforces separation of concerns across four layers:

1. **Routes & Middlewares (`src/routes/`, `src/middlewares/`)**
   - Defines HTTP routes under `/api/auth`.
   - Applies tiered `express-rate-limit` policies (global, auth, OTP/2FA, refresh).
   - Validates `body`, `params`, and `query` using Zod schemas (`validate.middleware.ts`).
   - Enforces token guards (`requireAuth` for full access tokens, `requireTemp2FA` for single-purpose 2FA login tokens).
   - Centralizes error handling (`error.middleware.ts`) and structured HTTP logging (`pino-http`).
2. **Controllers (`src/controllers/auth.controller.ts`)**
   - Parses validated request payloads and client metadata (`ip`, `user-agent`).
   - Delegates business operations to services.
   - Manages `HttpOnly` refresh cookies (`cookies.ts`) and standardized JSON envelopes.
   - Contains zero SQL and zero business logic.
3. **Services (`src/services/`)**
   - `auth.service.ts`: Registration (anti-enumeration), login branching, profile retrieval, logout, and logout-all.
   - `token.service.ts`: `jose` JWT signing/verification (with separate secrets and `purpose` claims), opaque refresh token issuance, and transactional Refresh Token Rotation with Reuse Detection.
   - `twoFactor.service.ts`: TOTP secret generation, QR code data URL creation, AES-256-GCM secret encryption, verification with replay protection, stateful single-use `tempToken` consumption, backup recovery codes, and 2FA disabling.
   - `crypto.service.ts`: Argon2id password hashing, dummy timing-burn verification, AES-256-GCM encryption/decryption, SHA-256 token digests, HMAC-SHA256 backup code hashing, and `timingSafeEqual` comparisons.
4. **Repositories & Database (`src/repositories/`, `src/config/database.ts`)**
   - Pure parameterized SQL queries using `mysql2/promise` connection pooling.
   - Explicit transaction boundary helper (`withTransaction`) with row-level locks (`SELECT ... FOR UPDATE`) for atomic token rotation and 2FA challenge consumption.

---

## 2. Database Schema Design (`database/schema.sql`)

| Table | Purpose | Key Security Columns |
| :--- | :--- | :--- |
| `users` | Account identity & 2FA state | `password_hash` (Argon2id), `totp_secret_encrypted` (AES-256-GCM), `totp_pending_secret_encrypted`, `totp_last_used_step` |
| `refresh_tokens` | Stateful session & rotation chains | `token_hash` (SHA-256), `family_id`, `replaced_by_id`, `revoked_at`, `revoke_reason` |
| `mfa_challenges` | Single-use 2FA login challenges | `token_hash` (SHA-256), `attempts` (max 5), `expires_at`, `consumed_at` |
| `backup_codes` | Single-use 2FA recovery codes | `code_hash` (HMAC-SHA256), `used_at` |

---

## 3. Authentication & Token Flows

### Standard & 2FA Login Flow
1. `POST /api/auth/login` verifies credentials using Argon2id.
2. If `totp_enabled = 0`: issues a short-lived `accessToken` (15m JWT) in the JSON body and sets a high-entropy opaque `refreshToken` (384 bits) in an `HttpOnly; SameSite=Strict` cookie scoped to `/api/auth`.
3. If `totp_enabled = 1`: creates a `mfa_challenges` row (5m TTL) and returns `{ requires2FA: true, tempToken }` signed with `JWT_TEMP_SECRET` and `purpose: "2fa_login"`. Full session tokens are **not** issued, and `tempToken` is rejected by `requireAuth`.
4. `POST /api/auth/2fa/verify-login` validates the `tempToken`, verifies the 6-digit TOTP (or backup code) inside a `FOR UPDATE` transaction, checks `attempts < 5`, prevents TOTP step replay, atomically marks `consumed_at`, and issues full Access + Refresh tokens.

### Refresh Token Rotation & Reuse Detection
1. `POST /api/auth/refresh` extracts the `refreshToken` cookie, hashes it with SHA-256, and locks the matching row (`SELECT ... FOR UPDATE`).
2. If the token is active and unexpired: marks it `revoked_at = UTC_TIMESTAMP(3)`, `revoke_reason = 'rotated'`, links `replaced_by_id`, and inserts a new token in the same `family_id`.
3. If an **already-rotated** token (`revoke_reason = 'rotated'`) is presented again, this indicates potential token theft (either the attacker or legitimate user replayed a superseded token). The service **immediately revokes every token in that `family_id`** with `revoke_reason = 'reuse_detected'`, commits the revocation to MySQL, clears the cookie, and returns `401 Unauthorized`.

### Logout & Stateless Access Token Trade-off
- `POST /api/auth/logout` revokes the current refresh-token session row (`revoke_reason = 'logout'`) and clears the `refreshToken` cookie.
- `POST /api/auth/logout-all` revokes every active refresh-token row for the authenticated user (`revoke_reason = 'logout_all'`) and clears the cookie.
- **Design Trade-off:** `accessToken` is a stateless, short-lived JWT (`15m` TTL by default) rather than a database-checked token on every request. This avoids a DB lookup on every authenticated API call while bounding exposure to the short TTL; after `/logout` or `/logout-all`, no new access tokens can be minted via `/refresh`, and any already-issued access tokens expire naturally within `JWT_ACCESS_TTL`. If immediate per-request access-token revocation is required in a higher-security deployment, a Redis `jti` denylist can be checked inside `requireAuth`.

---

## 4. Threat Model & Mitigations

| Threat | Mitigation Implemented |
| :--- | :--- |
| **Database Breach (Passwords)** | Passwords hashed with **Argon2id** (`memoryCost: 65536`, `timeCost: 3`, `parallelism: 1`). |
| **Database Breach (TOTP Secrets)** | TOTP secrets encrypted at rest with **AES-256-GCM** using a random 96-bit IV per encryption and verified auth tags (`TOTP_ENCRYPTION_KEY`). |
| **Database Breach (Tokens)** | Refresh tokens and `tempToken` hashes are stored as **SHA-256** digests; backup codes use keyed **HMAC-SHA256** (`BACKUP_CODE_PEPPER`). Plaintext tokens are never persisted. |
| **XSS Token Theft** | Refresh tokens are transmitted exclusively via `HttpOnly; SameSite=Strict` cookies (`path: /api/auth`), inaccessible to `document.cookie`. |
| **CSRF on Cookie Endpoints** | `SameSite=Strict` on the refresh cookie combined with strict CORS origin allowlisting and `Bearer` authorization headers for authenticated actions. |
| **Refresh Token Theft / Replay** | Single-use rotation + `family_id` reuse detection with `SELECT ... FOR UPDATE` row locking to prevent race conditions and revoke compromised families. |
| **2FA `tempToken` Replay / Brute Force** | Separate signing secret (`JWT_TEMP_SECRET`), `purpose: "2fa_login"` claim check, `mfa_challenges` atomic `consumed_at`, max 5 attempts per challenge, and strict OTP rate limiting. |
| **TOTP Same-Window Replay** | `users.totp_last_used_step` rejects reuse of any OTP from the current or earlier 30-second time step. |
| **Account Enumeration** | `POST /api/auth/register` returns `202 Accepted` with a generic message and runs a dummy Argon2id verification on existing emails; `POST /api/auth/login` burns Argon2id time on missing emails and returns generic `401 Invalid email or password`. |
| **Timing Side-Channels** | Constant-time comparisons (`crypto.timingSafeEqual`) for hash comparisons and equalized Argon2id work on missing/duplicate accounts. |
| **Credential Stuffing / Brute Force** | Tiered `express-rate-limit` middleware on global, auth, refresh, and OTP routes. |
| **Sensitive Data in Logs** | `pino` redaction censors `authorization`, `cookie`, `set-cookie`, `password`, `token`, `otp`, `secret`, and `backupCode`. |
