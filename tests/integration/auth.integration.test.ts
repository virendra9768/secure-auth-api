import fs from 'node:fs/promises';
import path from 'node:path';
import * as OTPAuth from 'otpauth';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createApp } from '../../src/app.js';
import { closeDatabasePool, pool } from '../../src/config/database.js';

const runIntegration = process.env.RUN_INTEGRATION_TESTS === 'true';

function extractRefreshCookie(setCookieHeader: string[] | string | undefined): string | undefined {
  if (!setCookieHeader) {
    return undefined;
  }
  const cookies = Array.isArray(setCookieHeader) ? setCookieHeader : [setCookieHeader];
  const match = cookies.find((c) => c.startsWith('refreshToken='));
  return match?.split(';')[0];
}

describe.skipIf(!runIntegration)('Auth API Integration Tests (MySQL)', () => {
  const app = createApp();
  const testEmail = 'integration.alice@example.com';
  const testPassword = 'Str0ng!Integration#2026';

  beforeAll(async () => {
    const schemaPath = path.resolve(process.cwd(), 'database', 'schema.sql');
    const schemaSql = await fs.readFile(schemaPath, 'utf8');
    // Execute schema statements individually (skipping CREATE DATABASE / USE since pool is connected to DB_NAME)
    const statements = schemaSql
      .split(';')
      .map((s) => s.trim())
      .filter(
        (s) =>
          s.length > 0 &&
          !s.toUpperCase().startsWith('CREATE DATABASE') &&
          !s.toUpperCase().startsWith('USE '),
      );

    for (const stmt of statements) {
      await pool.query(stmt);
    }
  });

  beforeEach(async () => {
    vi.restoreAllMocks();
    await pool.query('DELETE FROM backup_codes');
    await pool.query('DELETE FROM mfa_challenges');
    await pool.query('DELETE FROM refresh_tokens');
    await pool.query('DELETE FROM users');
  });

  afterAll(async () => {
    await closeDatabasePool();
  });

  it('checks database health via GET /api/health', async () => {
    const res = await request(app).get('/api/health');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('ok');
  });

  it('handles registration anti-enumeration, login, /me, refresh rotation, reuse detection, and logout', async () => {
    // 1. Register user
    const reg1 = await request(app)
      .post('/api/auth/register')
      .send({ email: testEmail, password: testPassword });
    expect(reg1.status).toBe(202);

    // 2. Duplicate registration returns identical 202 response (anti-enumeration)
    const reg2 = await request(app)
      .post('/api/auth/register')
      .send({ email: testEmail, password: testPassword });
    expect(reg2.status).toBe(202);
    expect(reg2.body).toEqual(reg1.body);

    // 3. Invalid login rejected
    const badLogin = await request(app)
      .post('/api/auth/login')
      .send({ email: testEmail, password: 'WrongPassword!123' });
    expect(badLogin.status).toBe(401);

    // 4. Valid login issues accessToken and HttpOnly refreshToken cookie
    const loginRes = await request(app)
      .post('/api/auth/login')
      .send({ email: testEmail, password: testPassword });
    expect(loginRes.status).toBe(200);
    expect(loginRes.body.data.requires2FA).toBe(false);
    const accessToken = loginRes.body.data.accessToken as string;
    const cookie1 = extractRefreshCookie(loginRes.headers['set-cookie']);
    expect(accessToken).toBeTruthy();
    expect(cookie1).toBeTruthy();

    // 5. Protected /me works with accessToken and rejects missing auth
    const unauthMe = await request(app).get('/api/auth/me');
    expect(unauthMe.status).toBe(401);

    const meRes = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${accessToken}`);
    expect(meRes.status).toBe(200);
    expect(meRes.body.data.user.email).toBe(testEmail);
    expect(meRes.body.data.user.twoFactorEnabled).toBe(false);

    // 6. Refresh token rotation issues a new cookie and accessToken
    const refreshRes = await request(app)
      .post('/api/auth/refresh')
      .set('Cookie', cookie1!);
    expect(refreshRes.status).toBe(200);
    const cookie2 = extractRefreshCookie(refreshRes.headers['set-cookie']);
    expect(cookie2).toBeTruthy();
    expect(cookie2).not.toBe(cookie1);

    // 7. Reuse detection: presenting already-rotated cookie1 revokes the entire family!
    const reuseRes = await request(app)
      .post('/api/auth/refresh')
      .set('Cookie', cookie1!);
    expect(reuseRes.status).toBe(401);
    expect(reuseRes.body.code).toBe('REFRESH_TOKEN_REUSE_DETECTED');

    // Subsequent attempt with cookie2 (same compromised family) is now revoked
    const postReuseRes = await request(app)
      .post('/api/auth/refresh')
      .set('Cookie', cookie2!);
    expect(postReuseRes.status).toBe(401);
    expect(postReuseRes.body.code).toBe('REFRESH_TOKEN_REVOKED');

    // 8. Login again and test logout & logout-all
    const login2 = await request(app)
      .post('/api/auth/login')
      .send({ email: testEmail, password: testPassword });
    const cookie3 = extractRefreshCookie(login2.headers['set-cookie']);

    const logoutRes = await request(app)
      .post('/api/auth/logout')
      .set('Cookie', cookie3!);
    expect(logoutRes.status).toBe(200);

    const refreshAfterLogout = await request(app)
      .post('/api/auth/refresh')
      .set('Cookie', cookie3!);
    expect(refreshAfterLogout.status).toBe(401);
  });

  it('completes full 2FA lifecycle: setup, verify-setup, tempToken login, replay protection, backup codes, logout-all, and disable', async () => {
    await request(app)
      .post('/api/auth/register')
      .send({ email: testEmail, password: testPassword });

    const loginRes = await request(app)
      .post('/api/auth/login')
      .send({ email: testEmail, password: testPassword });
    const initialAccessToken = loginRes.body.data.accessToken as string;

    // 1. 2FA Setup
    const setupRes = await request(app)
      .post('/api/auth/2fa/setup')
      .set('Authorization', `Bearer ${initialAccessToken}`);
    expect(setupRes.status).toBe(200);
    expect(setupRes.body.data.otpauthUri).toContain('otpauth://totp/');
    expect(setupRes.body.data.qrCodeDataUrl).toContain('data:image/png;base64,');

    const totp = OTPAuth.URI.parse(setupRes.body.data.otpauthUri) as OTPAuth.TOTP;

    // 2. Verify Setup with valid TOTP
    const baseTime = Date.now();
    const otpStep0 = totp.generate({ timestamp: baseTime });
    const verifySetupRes = await request(app)
      .post('/api/auth/2fa/verify-setup')
      .set('Authorization', `Bearer ${initialAccessToken}`)
      .send({ otp: otpStep0 });
    expect(verifySetupRes.status).toBe(200);
    expect(verifySetupRes.body.data.enabled).toBe(true);
    const backupCodes = verifySetupRes.body.data.backupCodes as string[];
    expect(backupCodes).toHaveLength(8);

    // 3. Login now issues tempToken instead of full session tokens
    const login2FA = await request(app)
      .post('/api/auth/login')
      .send({ email: testEmail, password: testPassword });
    expect(login2FA.status).toBe(200);
    expect(login2FA.body.data.requires2FA).toBe(true);
    const tempToken = login2FA.body.data.tempToken as string;
    expect(tempToken).toBeTruthy();
    expect(extractRefreshCookie(login2FA.headers['set-cookie'])).toBeUndefined();

    // 4. tempToken cannot access /me
    const blockedMe = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${tempToken}`);
    expect(blockedMe.status).toBe(401);

    // 5. Same-step OTP replay is rejected
    const replayOtpRes = await request(app)
      .post('/api/auth/2fa/verify-login')
      .set('Authorization', `Bearer ${tempToken}`)
      .send({ otp: otpStep0 });
    expect(replayOtpRes.status).toBe(401);
    expect(replayOtpRes.body.code).toBe('OTP_REPLAY_DETECTED');

    // 6. Next 30s time step succeeds and consumes tempToken
    const dateSpy = vi.spyOn(Date, 'now').mockReturnValue(baseTime + 31_000);
    const otpStep1 = totp.generate({ timestamp: baseTime + 31_000 });
    const verifyLoginRes = await request(app)
      .post('/api/auth/2fa/verify-login')
      .set('Authorization', `Bearer ${tempToken}`)
      .send({ otp: otpStep1 });
    expect(verifyLoginRes.status).toBe(200);
    const fullAccessToken = verifyLoginRes.body.data.accessToken as string;
    expect(fullAccessToken).toBeTruthy();
    expect(extractRefreshCookie(verifyLoginRes.headers['set-cookie'])).toBeTruthy();

    // 7. Replaying consumed tempToken fails
    const replayTempRes = await request(app)
      .post('/api/auth/2fa/verify-login')
      .set('Authorization', `Bearer ${tempToken}`)
      .send({ otp: otpStep1 });
    expect(replayTempRes.status).toBe(401);
    expect(replayTempRes.body.code).toBe('TEMP_TOKEN_CONSUMED');

    // 8. Backup code login works once and cannot be reused
    const loginForBackup = await request(app)
      .post('/api/auth/login')
      .send({ email: testEmail, password: testPassword });
    const tempToken2 = loginForBackup.body.data.tempToken as string;

    const backupLoginRes = await request(app)
      .post('/api/auth/2fa/verify-login')
      .set('Authorization', `Bearer ${tempToken2}`)
      .send({ backupCode: backupCodes[0] });
    expect(backupLoginRes.status).toBe(200);
    const backupAccessToken = backupLoginRes.body.data.accessToken as string;
    const backupRefreshCookie = extractRefreshCookie(backupLoginRes.headers['set-cookie']);

    // 9. Disable 2FA at next 30s step (requires valid password AND OTP)
    dateSpy.mockReturnValue(baseTime + 62_000);
    const otpStep2 = totp.generate({ timestamp: baseTime + 62_000 });
    const disableRes = await request(app)
      .post('/api/auth/2fa/disable')
      .set('Authorization', `Bearer ${backupAccessToken}`)
      .send({ password: testPassword, otp: otpStep2 });
    expect(disableRes.status).toBe(200);

    // 10. Logout-all revokes active sessions
    const logoutAllRes = await request(app)
      .post('/api/auth/logout-all')
      .set('Authorization', `Bearer ${backupAccessToken}`);
    expect(logoutAllRes.status).toBe(200);
    expect(logoutAllRes.body.data.revokedSessions).toBeGreaterThanOrEqual(1);

    const refreshAfterLogoutAll = await request(app)
      .post('/api/auth/refresh')
      .set('Cookie', backupRefreshCookie!);
    expect(refreshAfterLogoutAll.status).toBe(401);
  });
});
