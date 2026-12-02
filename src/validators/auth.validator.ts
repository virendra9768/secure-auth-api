import { z } from 'zod';

const emailSchema = z
  .string({ required_error: 'Email is required' })
  .trim()
  .toLowerCase()
  .email('Invalid email address')
  .max(255, 'Email must not exceed 255 characters');

const strongPasswordSchema = z
  .string({ required_error: 'Password is required' })
  .min(12, 'Password must be at least 12 characters long')
  .max(128, 'Password must not exceed 128 characters')
  .regex(/[a-z]/, 'Password must contain at least one lowercase letter')
  .regex(/[A-Z]/, 'Password must contain at least one uppercase letter')
  .regex(/[0-9]/, 'Password must contain at least one digit')
  .regex(/[^a-zA-Z0-9]/, 'Password must contain at least one special character');

const totpCodeSchema = z
  .string({ required_error: 'OTP code is required' })
  .trim()
  .regex(/^\d{6}$/, 'OTP code must be a 6-digit number');

const backupCodeSchema = z
  .string()
  .trim()
  .regex(
    /^[A-Za-z0-9]{4}-?[A-Za-z0-9]{4}-?[A-Za-z0-9]{4}$/,
    'Invalid backup code format',
  );

export const registerSchema = {
  body: z.object({
    email: emailSchema,
    password: strongPasswordSchema,
  }),
};

export const loginSchema = {
  body: z.object({
    email: emailSchema,
    password: z
      .string({ required_error: 'Password is required' })
      .min(1, 'Password is required')
      .max(128),
  }),
};

export const verify2FASetupSchema = {
  body: z.object({
    otp: totpCodeSchema,
  }),
};

export const verify2FALoginSchema = {
  body: z
    .object({
      otp: totpCodeSchema.optional(),
      backupCode: backupCodeSchema.optional(),
    })
    .refine((data) => Boolean(data.otp) !== Boolean(data.backupCode), {
      message: 'Provide either a 6-digit otp or a backupCode (not both)',
    }),
};

export const disable2FASchema = {
  body: z.object({
    password: z
      .string({ required_error: 'Password is required' })
      .min(1, 'Password is required')
      .max(128),
    otp: totpCodeSchema,
  }),
};
