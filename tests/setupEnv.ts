process.env.NODE_ENV ??= 'test';
process.env.PORT ??= '3000';
process.env.LOG_LEVEL ??= 'silent';
process.env.CORS_ORIGIN ??= 'http://localhost:5173';
process.env.COOKIE_SECURE ??= 'false';
process.env.DB_HOST ??= '127.0.0.1';
process.env.DB_PORT ??= '3306';
process.env.DB_USER ??= 'root';
process.env.DB_PASSWORD ??= 'test_password';
process.env.DB_NAME ??= 'secure_auth_api';
process.env.DB_CONNECTION_LIMIT ??= '5';
process.env.JWT_ACCESS_SECRET ??=
  'test_access_secret_key_that_is_at_least_64_characters_long_1234567890';
process.env.JWT_ACCESS_TTL ??= '15m';
process.env.JWT_TEMP_SECRET ??=
  'test_temp_secret_key_that_is_distinct_and_at_least_64_characters_0987654';
process.env.JWT_TEMP_TTL ??= '5m';
process.env.JWT_ISSUER ??= 'secure-auth-api';
process.env.JWT_AUDIENCE ??= 'secure-auth-api-clients';
process.env.REFRESH_TOKEN_TTL_DAYS ??= '7';
process.env.TOTP_ENCRYPTION_KEY ??=
  '4b9e2c1a8f703d5e6a9c0b2f4d8e1a375c6b9d0e2f4a8c1b3d5e7f9012a4c6e8';
process.env.BACKUP_CODE_PEPPER ??=
  'test_backup_code_pepper_with_at_least_32_characters_entropy';
process.env.TOTP_ISSUER ??= 'SecureAuthAPI';
