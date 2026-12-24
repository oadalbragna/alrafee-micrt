// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/infrastructure/database/otpSchemaFallback.ts
// Description: Graceful fallback helpers when optional OTP-hardening columns
//              or tables have not yet been migrated on an older database.
// ============================================================================

import type { PrismaClient } from '@prisma/client/wasm.js';

export const USER_LEGACY_SELECT = {
  id: true,
  tenantId: true,
  username: true,
  email: true,
  passwordHash: true,
  fullName: true,
  phone: true,
  avatarUrl: true,
  role: true,
  status: true,
  lastLoginAt: true,
  lastLoginIp: true,
  createdAt: true,
  updatedAt: true,
} as const;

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
  if (/does not exist in the current database/i.test(msg)) return true;
  if (/does not exist/i.test(msg) && /(column|relation|table)/i.test(msg)) return true;
  if (/Unknown (arg|field)/i.test(msg)) return true;
  return (
    msg.includes('phoneE164') ||
    msg.includes('phoneVerifiedAt') ||
    msg.includes('lockedUntil') ||
    msg.includes('errorCode') ||
    msg.includes('otp_events') ||
    msg.includes('otp_daily_quotas') ||
    msg.includes('phone_verification_otps') ||
    msg.includes('otp_requests') ||
    msg.includes('otp_whatsapp_state') ||
    msg.includes('msg91AuthKeyEnc') ||
    msg.includes('msg91WidgetId') ||
    msg.includes('msg91TokenAuthEnc') ||
    msg.includes('otpPolicy')
  );
}

/**
 * Probes whether orchestrated OTP tables (`otp_requests` and `otp_whatsapp_state`) exist.
 * When absent, WhatsApp orchestration MUST fail closed (disabled) while Email remains intact.
 */
export async function hasOrchestratedOtpTables(prisma: PrismaClient): Promise<boolean> {
  const anyPrisma = prisma as any;
  if (
    typeof anyPrisma?.otpRequest?.findFirst !== 'function' ||
    typeof anyPrisma?.otpWhatsappState?.findFirst !== 'function'
  ) {
    return false;
  }
  try {
    await anyPrisma.otpRequest.findFirst({ select: { id: true } });
    await anyPrisma.otpWhatsappState.findFirst({ select: { id: true } });
    return true;
  } catch (err) {
    if (isMissingOtpSchemaError(err)) {
      return false;
    }
    throw err;
  }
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
 * Probes whether the optional User OTP columns (`phoneE164`, `phoneVerifiedAt`) exist.
 * Must be called BEFORE entering a PostgreSQL $transaction to avoid 25P02 aborted-tx errors.
 */
export async function hasUserOtpColumns(prisma: PrismaClient): Promise<boolean> {
  try {
    await (prisma.user as any).findFirst({
      select: { id: true, phoneE164: true, phoneVerifiedAt: true },
    });
    return true;
  } catch (err) {
    if (isMissingOtpSchemaError(err)) {
      return false;
    }
    throw err;
  }
}

export async function findUserUniqueSafe(
  prisma: PrismaClient,
  args: { where: any; include?: any }
): Promise<any | null> {
  return withOtpSchemaFallback(
    async () => (prisma.user as any).findUnique(args),
    async () => {
      const select: Record<string, any> = { ...USER_LEGACY_SELECT };
      if (args.include) {
        Object.assign(select, args.include);
      }
      return (prisma.user as any).findUnique({
        where: args.where,
        select,
      });
    }
  );
}

export async function findUserFirstSafe(
  prisma: PrismaClient,
  args: { where?: any; include?: any; orderBy?: any }
): Promise<any | null> {
  return withOtpSchemaFallback(
    async () => (prisma.user as any).findFirst(args),
    async () => {
      const select: Record<string, any> = { ...USER_LEGACY_SELECT };
      if (args.include) {
        Object.assign(select, args.include);
      }
      const { include: _inc, ...rest } = args;
      return (prisma.user as any).findFirst({
        ...rest,
        select,
      });
    }
  );
}

export async function findUsersManySafe(
  prisma: PrismaClient,
  args: { where?: any; orderBy?: any; include?: any }
): Promise<any[]> {
  return withOtpSchemaFallback(
    async () => (prisma.user as any).findMany(args),
    async () => {
      const select: Record<string, any> = { ...USER_LEGACY_SELECT };
      if (args.include) {
        Object.assign(select, args.include);
      }
      const { include: _inc, ...rest } = args;
      return (prisma.user as any).findMany({
        ...rest,
        select,
      });
    }
  );
}

export async function updateUserSafe(
  prisma: PrismaClient,
  args: { where: any; data: Record<string, any>; include?: any }
): Promise<any> {
  return withOtpSchemaFallback(
    async () => (prisma.user as any).update(args),
    async () => {
      const { phoneE164: _e164, phoneVerifiedAt: _verified, ...legacyData } = args.data;
      const select: Record<string, any> = { ...USER_LEGACY_SELECT };
      if (args.include) {
        Object.assign(select, args.include);
      }
      return (prisma.user as any).update({
        where: args.where,
        data: legacyData,
        select,
      });
    }
  );
}

/**
 * Safe user creation data builder that strips phoneE164 / phoneVerifiedAt if
 * the users table hasn't been migrated yet.
 */
export async function createUserWithOtpFallback<T>(
  prisma: PrismaClient,
  data: {
    id?: string;
    tenantId: string;
    username: string;
    email: string | null;
    passwordHash: string;
    fullName: string;
    phone: string | null;
    phoneE164?: string | null;
    phoneVerifiedAt?: Date | null;
    role: 'SUPER_ADMIN' | 'TENANT_ADMIN' | 'OPERATOR' | 'RESELLER' | 'ACCOUNTANT';
    status: 'ACTIVE' | 'INACTIVE' | 'SUSPENDED';
  },
  tx?: any,
  userOtpColsAvailable?: boolean
): Promise<T> {
  const client = tx ?? prisma;
  if (userOtpColsAvailable === false) {
    const { phoneE164: _e164, phoneVerifiedAt: _verified, ...legacyData } = data;
    return (await client.user.create({
      data: legacyData as any,
      select: USER_LEGACY_SELECT,
    })) as T;
  }

  try {
    return (await client.user.create({ data: data as any })) as T;
  } catch (err) {
    if (!isMissingOtpSchemaError(err)) throw err;
    const { phoneE164: _e164, phoneVerifiedAt: _verified, ...legacyData } = data;
    return (await client.user.create({
      data: legacyData as any,
      select: USER_LEGACY_SELECT,
    })) as T;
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
        select: { id: true },
      });
    }
  }
}
