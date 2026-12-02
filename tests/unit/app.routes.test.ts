import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from '../../src/app.js';
import { tokenService } from '../../src/services/token.service.js';

describe('Express app routing & security middlewares', () => {
  const app = createApp();

  it('sets Helmet security headers and hides X-Powered-By', async () => {
    const res = await request(app).get('/api/non-existent');
    expect(res.status).toBe(404);
    expect(res.headers['x-powered-by']).toBeUndefined();
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.body.code).toBe('ROUTE_NOT_FOUND');
  });

  it('rejects malformed JSON bodies cleanly with 400 INVALID_JSON', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .set('Content-Type', 'application/json')
      .send('{"email": "bad-json"');
    expect(res.status).toBe(400);
    expect(res.body.code).toBe('INVALID_JSON');
  });

  it('returns 400 VALIDATION_ERROR on weak password registration', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({ email: 'user1@example.com', password: 'short' });
    expect(res.status).toBe(400);
    expect(res.body.code).toBe('VALIDATION_ERROR');
  });

  it('rejects tempToken on protected /api/auth/me route', async () => {
    const tempToken = await tokenService.signTemp2FAToken('user-1', 'chal-1', 'jti-1');
    const res = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${tempToken}`);
    expect(res.status).toBe(401);
    expect(res.body.code).toBe('INVALID_ACCESS_TOKEN');
  });

  it('rejects accessToken on /api/auth/2fa/verify-login route', async () => {
    const accessToken = await tokenService.signAccessToken('user-1', 'alice@example.com');
    const res = await request(app)
      .post('/api/auth/2fa/verify-login')
      .set('Authorization', `Bearer ${accessToken}`)
      .send({ otp: '123456' });
    expect(res.status).toBe(401);
    expect(res.body.code).toBe('INVALID_TEMP_TOKEN');
  });

  it('returns 401 when refresh cookie is missing on /api/auth/refresh', async () => {
    const res = await request(app).post('/api/auth/refresh');
    expect(res.status).toBe(401);
    expect(res.body.code).toBe('MISSING_REFRESH_TOKEN');
  });

  it('rejects disallowed CORS origins with 403 CORS_ORIGIN_FORBIDDEN', async () => {
    const res = await request(app)
      .get('/api/health')
      .set('Origin', 'https://evil.example.com');
    expect(res.status).toBe(403);
    expect(res.body.code).toBe('CORS_ORIGIN_FORBIDDEN');
  });
});
