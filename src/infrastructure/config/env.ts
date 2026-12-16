// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System (Jalsah)
// File: src/infrastructure/config/env.ts
// Configuration: Centralized Environment Validation & Security Defaults
// ============================================================================

export class StartupConfigError extends Error {
  public readonly missingVars: string[];
  public readonly invalidVars: string[];

  constructor(message: string, missingVars: string[] = [], invalidVars: string[] = []) {
    super(message);
    this.name = 'StartupConfigError';
    this.missingVars = missingVars;
    this.invalidVars = invalidVars;
  }
}

/**
 * Single shared JWT fallback used ONLY in non-production environments
 * (development / test). Never permitted when NODE_ENV === 'production'.
 */
export const DEV_TEST_JWT_SECRET = 'jalsah-dev-test-jwt-secret-key-32ch';

export const DANGEROUS_PRODUCTION_FLAGS = [
  'ALLOW_PRIVATE_ROUTER_IPS',
  'USE_MOCK_ROUTER',
  'ENABLE_PERMANENT_DELETE',
  'ENABLE_ROUTER_MUTATIONS',
  'RESET_SUPER_ADMIN_PASSWORD',
] as const;

const MIN_PRODUCTION_JWT_LENGTH = 32;
const HEX_64_PATTERN = /^[0-9a-fA-F]{64}$/;

export interface StartupLog {
  warn?: (...args: any[]) => void;
  error?: (...args: any[]) => void;
}

export function isProductionEnv(env: NodeJS.ProcessEnv = process.env): boolean {
  return env['NODE_ENV'] === 'production';
}

/**
 * Resolves the JWT signing/verification secret.
 * - In production: requires JWT_SECRET with length >= 32, never falls back.
 * - In development/test: returns JWT_SECRET if non-empty, else DEV_TEST_JWT_SECRET.
 */
export function getJwtSecret(env: NodeJS.ProcessEnv = process.env): string {
  const raw = env['JWT_SECRET']?.trim();
  if (isProductionEnv(env)) {
    if (!raw) {
      throw new StartupConfigError(
        'Missing required environment variable in production: JWT_SECRET',
        ['JWT_SECRET']
      );
    }
    if (raw.length < MIN_PRODUCTION_JWT_LENGTH) {
      throw new StartupConfigError(
        `Invalid environment variable in production: JWT_SECRET (minimum ${MIN_PRODUCTION_JWT_LENGTH} characters required)`,
        [],
        ['JWT_SECRET']
      );
    }
    return raw;
  }

  return raw && raw.length > 0 ? raw : DEV_TEST_JWT_SECRET;
}

/**
 * Validates required production environment variables and logs warnings
 * for dangerous feature flags enabled in production.
 *
 * Intentionally runs at runtime startup (never at module import / build time),
 * and performs only synchronous string checks so serverless cold starts remain fast.
 */
export function validateStartupEnv(
  log?: StartupLog,
  env: NodeJS.ProcessEnv = process.env
): { activeDangerousFlags: string[] } {
  const isProd = isProductionEnv(env);
  const activeDangerousFlags: string[] = [];

  if (!isProd) {
    return { activeDangerousFlags };
  }

  const missing: string[] = [];
  const invalid: string[] = [];
  const details: string[] = [];

  const databaseUrl = env['DATABASE_URL']?.trim();
  if (!databaseUrl) {
    missing.push('DATABASE_URL');
    details.push('missing DATABASE_URL');
  }

  const jwtSecret = env['JWT_SECRET']?.trim();
  if (!jwtSecret) {
    missing.push('JWT_SECRET');
    details.push('missing JWT_SECRET');
  } else if (jwtSecret.length < MIN_PRODUCTION_JWT_LENGTH) {
    invalid.push('JWT_SECRET');
    details.push(`invalid JWT_SECRET (must be at least ${MIN_PRODUCTION_JWT_LENGTH} characters)`);
  }

  const masterKey = env['ENCRYPTION_MASTER_KEY']?.trim();
  if (!masterKey) {
    missing.push('ENCRYPTION_MASTER_KEY');
    details.push('missing ENCRYPTION_MASTER_KEY');
  } else if (!HEX_64_PATTERN.test(masterKey)) {
    invalid.push('ENCRYPTION_MASTER_KEY');
    details.push('invalid ENCRYPTION_MASTER_KEY (must be 64 hex characters)');
  }

  const smtpUser = env['SMTP_USER']?.trim();
  if (!smtpUser) {
    missing.push('SMTP_USER');
    details.push('missing SMTP_USER');
  }

  const smtpPass = env['SMTP_APP_PASSWORD']?.trim();
  if (!smtpPass) {
    missing.push('SMTP_APP_PASSWORD');
    details.push('missing SMTP_APP_PASSWORD');
  }

  if (details.length > 0) {
    const errorMsg = `Startup configuration validation failed in production: ${details.join(', ')}`;
    if (log?.error) {
      log.error(errorMsg);
    } else {
      console.error(errorMsg);
    }
    throw new StartupConfigError(errorMsg, missing, invalid);
  }

  for (const flag of DANGEROUS_PRODUCTION_FLAGS) {
    if (env[flag] === 'true') {
      activeDangerousFlags.push(flag);
      const warnMsg = `Security warning: dangerous flag ${flag}=true is enabled in production`;
      if (log?.warn) {
        log.warn({ flag }, warnMsg);
      } else {
        console.warn(warnMsg);
      }
    }
  }

  return { activeDangerousFlags };
}
