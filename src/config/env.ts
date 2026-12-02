import 'dotenv/config';
import { z } from 'zod';

const envSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    LOG_LEVEL: z
      .enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'])
      .default('info'),
    CORS_ORIGIN: z.string().min(1).default('http://localhost:5173'),
    TRUST_PROXY: z
      .enum(['true', 'false'])
      .default('false')
      .transform((val) => val === 'true'),
    COOKIE_SECURE: z
      .enum(['true', 'false'])
      .optional()
      .transform((val) => (val === undefined ? undefined : val === 'true')),

    DB_HOST: z.string().min(1).default('127.0.0.1'),
    DB_PORT: z.coerce.number().int().min(1).max(65535).default(3306),
    DB_USER: z.string().min(1),
    DB_PASSWORD: z.string(),
    DB_NAME: z.string().min(1),
    DB_CONNECTION_LIMIT: z.coerce.number().int().min(1).max(100).default(10),
    DB_SSL: z
      .enum(['true', 'false'])
      .default('false')
      .transform((val) => val === 'true'),
    DB_ALLOW_PUBLIC_KEY_RETRIEVAL: z
      .enum(['true', 'false'])
      .optional()
      .transform((val) => (val === undefined ? undefined : val === 'true')),

    JWT_ACCESS_SECRET: z
      .string()
      .min(32, 'JWT_ACCESS_SECRET must be at least 32 characters'),
    JWT_ACCESS_TTL: z.string().min(1).default('15m'),
    JWT_TEMP_SECRET: z
      .string()
      .min(32, 'JWT_TEMP_SECRET must be at least 32 characters'),
    JWT_TEMP_TTL: z.string().min(1).default('5m'),
    JWT_ISSUER: z.string().min(1).default('secure-auth-api'),
    JWT_AUDIENCE: z.string().min(1).default('secure-auth-api-clients'),

    REFRESH_TOKEN_TTL_DAYS: z.coerce.number().int().min(1).max(365).default(7),

    TOTP_ENCRYPTION_KEY: z
      .string()
      .regex(
        /^[0-9a-fA-F]{64}$/,
        'TOTP_ENCRYPTION_KEY must be a 64-character hex string (32 bytes)',
      ),
    BACKUP_CODE_PEPPER: z
      .string()
      .min(32, 'BACKUP_CODE_PEPPER must be at least 32 characters'),
    TOTP_ISSUER: z.string().min(1).default('SecureAuthAPI'),
  })
  .refine((data) => data.JWT_ACCESS_SECRET !== data.JWT_TEMP_SECRET, {
    message: 'JWT_ACCESS_SECRET and JWT_TEMP_SECRET must be distinct',
    path: ['JWT_TEMP_SECRET'],
  });

const parsed = envSchema.safeParse(process.env);

if (!parsed.success) {
  const formatted = parsed.error.flatten().fieldErrors;
  console.error('Invalid environment configuration:', JSON.stringify(formatted, null, 2));
  process.exit(1);
}

const raw = parsed.data;

export const env = {
  ...raw,
  COOKIE_SECURE: raw.COOKIE_SECURE ?? raw.NODE_ENV === 'production',
  DB_ALLOW_PUBLIC_KEY_RETRIEVAL:
    raw.DB_ALLOW_PUBLIC_KEY_RETRIEVAL ?? (!raw.DB_SSL && raw.NODE_ENV !== 'production'),
  CORS_ORIGINS: raw.CORS_ORIGIN.split(',')
    .map((origin) => origin.trim())
    .filter(Boolean),
} as const;
