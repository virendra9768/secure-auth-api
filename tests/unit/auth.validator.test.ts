import { describe, expect, it } from 'vitest';
import {
  disable2FASchema,
  registerSchema,
  verify2FALoginSchema,
} from '../../src/validators/auth.validator.js';

describe('auth.validator', () => {
  it('normalizes valid email and enforces strong password policy on register', () => {
    const valid = registerSchema.body.parse({
      email: '  TestUser@Example.COM ',
      password: 'TestPass!9042#ab',
    });
    expect(valid.email).toBe('testuser@example.com');

    expect(() =>
      registerSchema.body.parse({
        email: 'testuser@example.com',
        password: 'weakpassword',
      }),
    ).toThrow();
  });

  it('requires exactly one of otp or backupCode on 2fa/verify-login', () => {
    expect(verify2FALoginSchema.body.parse({ otp: '123456' })).toEqual({
      otp: '123456',
    });
    expect(
      verify2FALoginSchema.body.parse({ backupCode: 'ABCD-EFGH-JKLM' }),
    ).toEqual({
      backupCode: 'ABCD-EFGH-JKLM',
    });

    expect(() => verify2FALoginSchema.body.parse({})).toThrow();
    expect(() =>
      verify2FALoginSchema.body.parse({
        otp: '123456',
        backupCode: 'ABCD-EFGH-JKLM',
      }),
    ).toThrow();
  });

  it('validates password and 6-digit otp on 2fa/disable', () => {
    expect(
      disable2FASchema.body.parse({
        password: 'Str0ng!Password#2026',
        otp: '654321',
      }),
    ).toBeDefined();

    expect(() =>
      disable2FASchema.body.parse({
        password: 'Str0ng!Password#2026',
        otp: '12ab56',
      }),
    ).toThrow();
  });
});
