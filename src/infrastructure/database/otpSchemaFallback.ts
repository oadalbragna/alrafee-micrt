// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/infrastructure/database/otpSchemaFallback.ts
// Description: Graceful fallback helpers when optional OTP-hardening columns
//              or tables have not yet been migrated on an older database.
// ============================================================================

import type { PrismaClient } from '@prisma/client';

/**
 * Returns true if the Prisma/Postgres error indicates an unmigrated column or table
 * (Prisma P2021 table missing, P2022 column missing, Postgres 42P01/42703).
 */
export function isMissingOtpSchemaError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const err = error as { code?: unknown; message?: unknown; meta?: unknown };
  const code = typeof err.code === 'string' ? err.code : '';
  if (code === 'P2021' || code === 'P2022' || code === '42703' || code === '42P01') {
    return true;
  }
  const msg = typeof err.message === 'string' ? err.message : '';
  return (
    msg.includes('does not exist in the current database') ||
    msg.includes('does not exist') ||
    msg.includes('phoneE164') ||
    msg.includes('phoneVerifiedAt') ||
    msg.includes('lockedUntil') ||
    msg.includes('otp_events') ||
    msg.includes('otp_daily_quotas') ||
    msg.includes('phone_verification_otps')
  );
}

/**
 * Safe query wrapper: executes primary query and falls back to legacy query/default
 * if optional OTP-hardening columns or tables are missing.
 */
export async function withOtpSchemaFallback<T>(
  primaryFn: () => Promise<T>,
  fallbackFn: () => Promise<T>
): Promise<T> {
  try {
    return await primaryFn();
  } catch (err) {
    if (isMissingOtpSchemaError(err)) {
      return await fallbackFn();
    }
    throw err;
  }
}

/**
 * Safe user creation data builder that strips phoneE164 / phoneVerifiedAt if
 * the users table hasn't been migrated yet.
 */
export async function createUserWithOtpFallback<T>(
  prisma: PrismaClient,
  data: {
    tenantId: string;
    username: string;
    email: string | null;
    passwordHash: string;
    fullName: string;
    phone: string | null;
    phoneE164?: string | null;
    phoneVerifiedAt?: Date | null;
    role: 'SUPER_ADMIN' | 'TENANT_ADMIN' | 'OPERATOR';
    status: 'ACTIVE' | 'INACTIVE' | 'SUSPENDED';
  },
  tx?: Omit<PrismaClient, '$connect' | '$disconnect' | '$on' | '$transaction' | '$use' | '$extends'>
): Promise<T> {
  const client = tx ?? prisma;
  try {
    return (await client.user.create({ data: data as any })) as T;
  } catch (err) {
    if (!isMissingOtpSchemaError(err)) throw err;
    const { phoneE164: _e164, phoneVerifiedAt: _verified, ...legacyData } = data;
    return (await client.user.create({ data: legacyData as any })) as T;
  }
}

/**
 * Safe user update wrapper that drops phoneE164 / phoneVerifiedAt if missing in DB.
 */
export async function updateUserPhoneWithFallback(
  prisma: PrismaClient,
  userId: string,
  data: { phone?: string | null; phoneE164?: string | null; phoneVerifiedAt?: Date | null }
): Promise<void> {
  try {
    await prisma.user.update({
      where: { id: userId },
      data,
    });
  } catch (err) {
    if (!isMissingOtpSchemaError(err)) throw err;
    if (data.phone !== undefined) {
      await prisma.user.update({
        where: { id: userId },
        data: { phone: data.phone },
      });
    }
  }
}
