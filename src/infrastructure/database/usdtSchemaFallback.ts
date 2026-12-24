// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/infrastructure/database/usdtSchemaFallback.ts
// Database: Graceful fallback helpers when optional USDT columns are absent in DB
// ============================================================================

import { PrismaClient } from '@prisma/client/wasm.js';

export const PLATFORM_SETTINGS_BASE_SELECT = {
  id: true,
  supportEmail: true,
  whatsappNumbers: true,
  primaryColorHex: true,
  accentColorHex: true,
  appName: true,
  defaultTrialDays: true,
  updatedAt: true,
} as const;

export const PLATFORM_SETTINGS_LEGACY_WITH_JSON_SELECT = {
  ...PLATFORM_SETTINGS_BASE_SELECT,
  maintenance: true,
  update: true,
} as const;

export const PLATFORM_SETTINGS_WITH_USDT_SELECT = {
  ...PLATFORM_SETTINGS_LEGACY_WITH_JSON_SELECT,
  usdtToSdgRate: true,
  usdtRateUpdatedAt: true,
  usdtRateSource: true,
  usdtRateMode: true,
  usdtMarginPercent: true,
} as const;

export const PLATFORM_SETTINGS_WITH_OTP_MODE_SELECT = {
  ...PLATFORM_SETTINGS_WITH_USDT_SELECT,
  otpChannelMode: true,
} as const;

export const SUBSCRIPTION_PLAN_LEGACY_SELECT = {
  id: true,
  name: true,
  durationDays: true,
  price: true,
  currency: true,
  description: true,
  maxRoutersLimit: true,
  isActive: true,
  createdAt: true,
  updatedAt: true,
} as const;

export const SUBSCRIPTION_REQUEST_LEGACY_SELECT = {
  id: true,
  tenantId: true,
  userId: true,
  planId: true,
  paymentMethodId: true,
  status: true,
  senderName: true,
  referenceNumber: true,
  receiptUrl: true,
  notes: true,
  reviewNotes: true,
  reviewedByUserId: true,
  reviewedAt: true,
  priceSnapshot: true,
  currencySnapshot: true,
  durationDaysSnapshot: true,
  createdAt: true,
  updatedAt: true,
} as const;

export function isMissingColumnError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const anyErr = err as { code?: unknown; message?: unknown };
  const code = String(anyErr.code ?? '');
  const msg = String(anyErr.message ?? '');
  if (code === 'P2022' || code === '42703') return true;
  if (/does not exist/i.test(msg) && /column/i.test(msg)) return true;
  if (/Unknown (arg|field)/i.test(msg)) return true;
  return false;
}

export function stripUsdtSettingsFields(data: Record<string, any>): Record<string, any> {
  const clone = { ...data };
  delete clone.usdtToSdgRate;
  delete clone.usdtRateUpdatedAt;
  delete clone.usdtRateSource;
  delete clone.usdtRateMode;
  delete clone.usdtMarginPercent;
  delete clone.otpChannelMode;
  delete clone.msg91AuthKeyEnc;
  delete clone.msg91WidgetId;
  delete clone.msg91TokenAuthEnc;
  delete clone.msg91ConfigUpdatedAt;
  delete clone.msg91ConfigUpdatedBy;
  delete clone.otpPolicy;
  return clone;
}

export function stripOtpChannelModeField(data: Record<string, any>): Record<string, any> {
  const clone = { ...data };
  delete clone.otpChannelMode;
  delete clone.msg91AuthKeyEnc;
  delete clone.msg91WidgetId;
  delete clone.msg91TokenAuthEnc;
  delete clone.msg91ConfigUpdatedAt;
  delete clone.msg91ConfigUpdatedBy;
  delete clone.otpPolicy;
  return clone;
}

export function stripOrchestratedOtpSettingsFields(data: Record<string, any>): Record<string, any> {
  const clone = { ...data };
  delete clone.msg91AuthKeyEnc;
  delete clone.msg91WidgetId;
  delete clone.msg91TokenAuthEnc;
  delete clone.msg91ConfigUpdatedAt;
  delete clone.msg91ConfigUpdatedBy;
  delete clone.otpPolicy;
  return clone;
}

export function stripUsdtPlanFields(data: Record<string, any>): Record<string, any> {
  const clone = { ...data };
  delete clone.priceUsdt;
  return clone;
}

export function stripUsdtRequestFields(data: Record<string, any>): Record<string, any> {
  const clone = { ...data };
  delete clone.basePriceUsdt;
  delete clone.exchangeRateSnapshot;
  delete clone.paidCurrency;
  delete clone.snapshotExpiresAt;
  return clone;
}

/**
 * Safely reads the first PlatformSettings row, cascading through legacy column
 * subsets if USDT or maintenance/update columns are not yet present in DB.
 */
export async function findFirstPlatformSettingsSafe(prisma: PrismaClient): Promise<any | null> {
  try {
    return await (prisma.platformSettings as any).findFirst();
  } catch (err) {
    if (!isMissingColumnError(err)) throw err;
  }

  try {
    return await (prisma.platformSettings as any).findFirst({
      select: PLATFORM_SETTINGS_WITH_OTP_MODE_SELECT,
    });
  } catch (err) {
    if (!isMissingColumnError(err)) throw err;
  }

  try {
    return await (prisma.platformSettings as any).findFirst({
      select: PLATFORM_SETTINGS_WITH_USDT_SELECT,
    });
  } catch (err) {
    if (!isMissingColumnError(err)) throw err;
  }

  try {
    return await (prisma.platformSettings as any).findFirst({
      select: PLATFORM_SETTINGS_LEGACY_WITH_JSON_SELECT,
    });
  } catch (err) {
    if (!isMissingColumnError(err)) throw err;
  }

  return await (prisma.platformSettings as any).findFirst({
    select: PLATFORM_SETTINGS_BASE_SELECT,
  });
}

export async function updatePlatformSettingsUsdtSafe(
  prisma: PrismaClient,
  id: string,
  data: Record<string, any>
): Promise<{ updated: any; persistedUsdtColumns: boolean }> {
  try {
    const updated = await (prisma.platformSettings as any).update({
      where: { id },
      data,
    });
    return { updated, persistedUsdtColumns: true };
  } catch (err) {
    if (!isMissingColumnError(err)) throw err;
    return { updated: null, persistedUsdtColumns: false };
  }
}

export async function findManySubscriptionPlansSafe(
  prisma: PrismaClient,
  args: { where?: any; orderBy?: any } = {}
): Promise<any[]> {
  try {
    return await (prisma.subscriptionPlan as any).findMany(args);
  } catch (err) {
    if (!isMissingColumnError(err)) throw err;
    return await (prisma.subscriptionPlan as any).findMany({
      ...args,
      select: SUBSCRIPTION_PLAN_LEGACY_SELECT,
    });
  }
}

export async function findUniqueSubscriptionPlanSafe(
  prisma: PrismaClient,
  id: string
): Promise<any | null> {
  try {
    return await (prisma.subscriptionPlan as any).findUnique({ where: { id } });
  } catch (err) {
    if (!isMissingColumnError(err)) throw err;
    return await (prisma.subscriptionPlan as any).findUnique({
      where: { id },
      select: SUBSCRIPTION_PLAN_LEGACY_SELECT,
    });
  }
}

export async function createSubscriptionPlanSafe(
  prisma: PrismaClient,
  data: Record<string, any>
): Promise<any> {
  try {
    return await (prisma.subscriptionPlan as any).create({ data });
  } catch (err) {
    if (!isMissingColumnError(err)) throw err;
    return await (prisma.subscriptionPlan as any).create({
      data: stripUsdtPlanFields(data),
      select: SUBSCRIPTION_PLAN_LEGACY_SELECT,
    });
  }
}

export async function updateSubscriptionPlanSafe(
  prisma: PrismaClient,
  id: string,
  data: Record<string, any>
): Promise<any> {
  try {
    return await (prisma.subscriptionPlan as any).update({
      where: { id },
      data,
    });
  } catch (err) {
    if (!isMissingColumnError(err)) throw err;
    return await (prisma.subscriptionPlan as any).update({
      where: { id },
      data: stripUsdtPlanFields(data),
      select: SUBSCRIPTION_PLAN_LEGACY_SELECT,
    });
  }
}

export async function hasUsdtRequestColumns(prisma: PrismaClient): Promise<boolean> {
  try {
    await (prisma.subscriptionRequest as any).findFirst({
      select: {
        id: true,
        basePriceUsdt: true,
        exchangeRateSnapshot: true,
        paidCurrency: true,
        snapshotExpiresAt: true,
      },
      take: 1,
    });
    return true;
  } catch (err) {
    if (isMissingColumnError(err)) return false;
    throw err;
  }
}

export async function findManySubscriptionRequestsSafe(
  prisma: PrismaClient,
  args: {
    where?: any;
    orderBy?: any;
    includeTenant?: boolean;
    includeUser?: boolean;
  } = {}
): Promise<any[]> {
  const include: any = {
    plan: true,
    paymentMethod: true,
  };
  if (args.includeTenant) {
    include.tenant = {
      select: { id: true, name: true, slug: true, contactEmail: true, contactPhone: true },
    };
  }
  if (args.includeUser) {
    include.user = {
      select: { id: true, username: true, fullName: true, email: true },
    };
  }

  try {
    return await (prisma.subscriptionRequest as any).findMany({
      where: args.where,
      include,
      orderBy: args.orderBy,
    });
  } catch (err) {
    if (!isMissingColumnError(err)) throw err;
    const legacySelect: any = {
      ...SUBSCRIPTION_REQUEST_LEGACY_SELECT,
      plan: { select: SUBSCRIPTION_PLAN_LEGACY_SELECT },
      paymentMethod: true,
    };
    if (args.includeTenant) legacySelect.tenant = include.tenant;
    if (args.includeUser) legacySelect.user = include.user;
    return await (prisma.subscriptionRequest as any).findMany({
      where: args.where,
      select: legacySelect,
      orderBy: args.orderBy,
    });
  }
}

export async function findFirstSubscriptionRequestSafe(
  client: any,
  where: any,
  options: { includePlan?: boolean } = {}
): Promise<any | null> {
  try {
    return await client.subscriptionRequest.findFirst({
      where,
      ...(options.includePlan ? { include: { plan: true } } : {}),
    });
  } catch (err) {
    if (!isMissingColumnError(err)) throw err;
    return await client.subscriptionRequest.findFirst({
      where,
      select: {
        ...SUBSCRIPTION_REQUEST_LEGACY_SELECT,
        ...(options.includePlan ? { plan: { select: SUBSCRIPTION_PLAN_LEGACY_SELECT } } : {}),
      },
    });
  }
}

export async function findUniqueSubscriptionRequestSafe(
  prisma: PrismaClient,
  id: string,
  options: { includeTenant?: boolean; includePlan?: boolean } = {}
): Promise<any | null> {
  const include: any = {};
  if (options.includeTenant) include.tenant = true;
  if (options.includePlan) include.plan = true;

  try {
    return await (prisma.subscriptionRequest as any).findUnique({
      where: { id },
      ...(Object.keys(include).length > 0 ? { include } : {}),
    });
  } catch (err) {
    if (!isMissingColumnError(err)) throw err;
    const select: any = { ...SUBSCRIPTION_REQUEST_LEGACY_SELECT };
    if (options.includeTenant) select.tenant = true;
    if (options.includePlan) select.plan = { select: SUBSCRIPTION_PLAN_LEGACY_SELECT };
    return await (prisma.subscriptionRequest as any).findUnique({
      where: { id },
      select,
    });
  }
}

export async function createSubscriptionRequestSafe(
  tx: any,
  data: Record<string, any>,
  useUsdtColumns: boolean
): Promise<any> {
  if (!useUsdtColumns) {
    return await tx.subscriptionRequest.create({
      data: stripUsdtRequestFields(data),
      select: {
        ...SUBSCRIPTION_REQUEST_LEGACY_SELECT,
        plan: { select: SUBSCRIPTION_PLAN_LEGACY_SELECT },
        paymentMethod: true,
      },
    });
  }

  try {
    return await tx.subscriptionRequest.create({
      data,
      include: {
        plan: true,
        paymentMethod: true,
      },
    });
  } catch (err) {
    if (!isMissingColumnError(err)) throw err;
    return await tx.subscriptionRequest.create({
      data: stripUsdtRequestFields(data),
      select: {
        ...SUBSCRIPTION_REQUEST_LEGACY_SELECT,
        plan: { select: SUBSCRIPTION_PLAN_LEGACY_SELECT },
        paymentMethod: true,
      },
    });
  }
}

export async function updateSubscriptionRequestSafe(
  client: any,
  id: string,
  data: Record<string, any>,
  options: { includePlan?: boolean } = {}
): Promise<any> {
  try {
    return await client.subscriptionRequest.update({
      where: { id },
      data,
      ...(options.includePlan ? { include: { plan: true } } : {}),
    });
  } catch (err) {
    if (!isMissingColumnError(err)) throw err;
    return await client.subscriptionRequest.update({
      where: { id },
      data,
      select: {
        ...SUBSCRIPTION_REQUEST_LEGACY_SELECT,
        ...(options.includePlan ? { plan: { select: SUBSCRIPTION_PLAN_LEGACY_SELECT } } : {}),
      },
    });
  }
}
