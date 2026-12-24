// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/application/services/OtpConfigService.ts
// Description: Encrypted MSG91 Widget config (DB-first -> ENV fallback),
//              Super Admin write-only config updates, OTP policy defaults &
//              validation, and fail-closed schema availability checks.
// ============================================================================

import type { PrismaClient } from '@prisma/client/wasm.js';
import { prisma as defaultPrisma } from '../../infrastructure/database/prisma.js';
import {
  decryptSecretString,
  encryptSecretString,
} from '../../infrastructure/security/encryption.js';
import {
  findFirstPlatformSettingsSafe,
  isMissingColumnError,
} from '../../infrastructure/database/usdtSchemaFallback.js';
import { hasOrchestratedOtpTables } from '../../infrastructure/database/otpSchemaFallback.js';
import {
  normalizeOtpDeliveryMode,
  OTP_DELIVERY_MODES,
  type OtpDeliveryMode,
} from '../interfaces/IOtpProvider.js';
import type { Msg91WidgetCredentials } from '../../infrastructure/otp/Msg91WidgetClient.js';

export interface OtpPolicy {
  waSendsPerWindow: number;
  waWindowMinutes: number;
  waBlockMinutes: number;
  waStrikesToLock: number;
  waStrikeWindowHours: number;
  waDailyCap: number;
  waMonthlyCap: number;
  whatsappKillSwitch: boolean;
  lockBoth: boolean;
}

export const DEFAULT_OTP_POLICY: OtpPolicy = {
  waSendsPerWindow: 2,
  waWindowMinutes: 10,
  waBlockMinutes: 5,
  waStrikesToLock: 3,
  waStrikeWindowHours: 24,
  waDailyCap: 30,
  waMonthlyCap: 300,
  whatsappKillSwitch: false,
  lockBoth: false,
};

export interface Msg91ConfigMetadata {
  configured: boolean;
  authKeyLast4: string | null;
  widgetIdLast4: string | null;
  tokenAuthLast4: string | null;
  source: 'DB' | 'ENV' | 'MIXED' | 'NONE';
  updatedAt: string | null;
}

export interface SaveMsg91ConfigInput {
  authKey?: string | undefined;
  widgetId?: string | undefined;
  tokenAuth?: string | undefined;
  adminUserId: string;
}

function maskLast4(value: string | null | undefined): string | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (trimmed.length <= 4) return '****';
  return `****${trimmed.slice(-4)}`;
}

function tryDecryptSafe(enc: unknown): string | null {
  if (typeof enc !== 'string' || !enc.trim()) return null;
  try {
    const val = decryptSecretString(enc.trim()).trim();
    return val || null;
  } catch {
    return null;
  }
}

export function normalizeOtpPolicy(raw: unknown): OtpPolicy {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ...DEFAULT_OTP_POLICY };
  }
  const obj = raw as Record<string, unknown>;
  const pickInt = (key: keyof OtpPolicy, min: number, max: number): number => {
    const val = obj[key];
    if (typeof val === 'number' && Number.isInteger(val) && val >= min && val <= max) {
      return val;
    }
    return DEFAULT_OTP_POLICY[key] as number;
  };
  return {
    waSendsPerWindow: pickInt('waSendsPerWindow', 1, 20),
    waWindowMinutes: pickInt('waWindowMinutes', 1, 120),
    waBlockMinutes: pickInt('waBlockMinutes', 1, 1440),
    waStrikesToLock: pickInt('waStrikesToLock', 1, 20),
    waStrikeWindowHours: pickInt('waStrikeWindowHours', 1, 168),
    waDailyCap: pickInt('waDailyCap', 0, 100000),
    waMonthlyCap: pickInt('waMonthlyCap', 0, 1000000),
    whatsappKillSwitch:
      typeof obj.whatsappKillSwitch === 'boolean'
        ? obj.whatsappKillSwitch
        : DEFAULT_OTP_POLICY.whatsappKillSwitch,
    lockBoth: typeof obj.lockBoth === 'boolean' ? obj.lockBoth : DEFAULT_OTP_POLICY.lockBoth,
  };
}

export function validateOtpPolicyPatch(patch: unknown): Partial<OtpPolicy> {
  if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
    throw new Error('بيانات سياسة OTP غير صالحة');
  }
  const obj = patch as Record<string, unknown>;
  const out: Partial<OtpPolicy> = {};

  const checkInt = (
    key: Exclude<keyof OtpPolicy, 'lockBoth' | 'whatsappKillSwitch'>,
    min: number,
    max: number
  ) => {
    if (obj[key] !== undefined) {
      const val = Number(obj[key]);
      if (!Number.isInteger(val) || val < min || val > max) {
        throw new Error(`قيمة ${key} يجب أن تكون عدداً صحيحاً بين ${min} و ${max}`);
      }
      out[key] = val;
    }
  };

  checkInt('waSendsPerWindow', 1, 20);
  checkInt('waWindowMinutes', 1, 120);
  checkInt('waBlockMinutes', 1, 1440);
  checkInt('waStrikesToLock', 1, 20);
  checkInt('waStrikeWindowHours', 1, 168);
  checkInt('waDailyCap', 0, 100000);
  checkInt('waMonthlyCap', 0, 1000000);

  if (obj.whatsappKillSwitch !== undefined) {
    if (typeof obj.whatsappKillSwitch !== 'boolean') {
      throw new Error('قيمة whatsappKillSwitch يجب أن تكون منطقية (boolean)');
    }
    out.whatsappKillSwitch = obj.whatsappKillSwitch;
  }

  if (obj.lockBoth !== undefined) {
    if (typeof obj.lockBoth !== 'boolean') {
      throw new Error('قيمة lockBoth يجب أن تكون منطقية (boolean)');
    }
    out.lockBoth = obj.lockBoth;
  }

  return out;
}

export class OtpConfigService {
  constructor(private readonly prisma: PrismaClient = defaultPrisma) {}

  /**
   * Resolves MSG91 credentials with priority: DB encrypted values -> ENV fallback.
   * F-06: `configured` requires ALL THREE (authKey, widgetId, tokenAuth).
   */
  async resolveCredentials(): Promise<{
    credentials: Msg91WidgetCredentials | null;
    configured: boolean;
    meta: Msg91ConfigMetadata;
  }> {
    const settings = await findFirstPlatformSettingsSafe(this.prisma);

    const dbAuthKey = tryDecryptSafe((settings as any)?.msg91AuthKeyEnc);
    const dbWidgetId =
      typeof (settings as any)?.msg91WidgetId === 'string' &&
      (settings as any).msg91WidgetId.trim()
        ? (settings as any).msg91WidgetId.trim()
        : null;
    const dbTokenAuth = tryDecryptSafe((settings as any)?.msg91TokenAuthEnc);

    const envAuthKey = process.env.MSG91_AUTH_KEY?.trim() || null;
    const envWidgetId = process.env.MSG91_WIDGET_ID?.trim() || null;
    const envTokenAuth = process.env.MSG91_WIDGET_TOKEN_AUTH?.trim() || null;

    const authKey = dbAuthKey ?? envAuthKey;
    const widgetId = dbWidgetId ?? envWidgetId;
    const tokenAuth = dbTokenAuth ?? envTokenAuth;

    const hasDb = Boolean(dbAuthKey || dbWidgetId || dbTokenAuth);
    const hasEnvUsed = Boolean(
      (!dbAuthKey && envAuthKey) ||
        (!dbWidgetId && envWidgetId) ||
        (!dbTokenAuth && envTokenAuth)
    );
    const source: Msg91ConfigMetadata['source'] =
      hasDb && hasEnvUsed ? 'MIXED' : hasDb ? 'DB' : hasEnvUsed ? 'ENV' : 'NONE';

    // F-06: Require ALL THREE values (authKey + widgetId + tokenAuth)
    const configured = Boolean(authKey && widgetId && tokenAuth);
    const updatedAt = (settings as any)?.msg91ConfigUpdatedAt
      ? new Date((settings as any).msg91ConfigUpdatedAt).toISOString()
      : null;

    return {
      credentials: configured ? { authKey: authKey!, widgetId: widgetId!, tokenAuth: tokenAuth! } : null,
      configured,
      meta: {
        configured,
        authKeyLast4: maskLast4(authKey),
        widgetIdLast4: maskLast4(widgetId),
        tokenAuthLast4: maskLast4(tokenAuth),
        source,
        updatedAt,
      },
    };
  }

  /**
   * Checks whether WhatsApp orchestration is actually usable right now:
   * - DB orchestrated tables exist (fail closed on unmigrated DB!)
   * - otpChannelMode permits WHATSAPP (WHATSAPP | USER_CHOICE)
   * - ALL THREE MSG91 credentials are configured
   */
  async getEffectiveChannelStatus(): Promise<{
    otpChannelMode: OtpDeliveryMode;
    whatsappEnabled: boolean;
    availableChannels: Array<'EMAIL' | 'WHATSAPP'>;
    schemaReady: boolean;
    msg91Configured: boolean;
  }> {
    const settings = await findFirstPlatformSettingsSafe(this.prisma);
    const otpChannelMode =
      normalizeOtpDeliveryMode((settings as any)?.otpChannelMode) ?? OTP_DELIVERY_MODES.EMAIL;
    const policy = normalizeOtpPolicy((settings as any)?.otpPolicy);
    const schemaReady = await hasOrchestratedOtpTables(this.prisma);
    const { configured: msg91Configured } = await this.resolveCredentials();

    const modeAllowsWhatsapp =
      otpChannelMode === OTP_DELIVERY_MODES.WHATSAPP ||
      otpChannelMode === OTP_DELIVERY_MODES.USER_CHOICE;

    // Fail-closed: if orchestrated tables, MSG91 credentials are missing, OR kill switch is ON -> WhatsApp disabled
    const whatsappEnabled = Boolean(
      !policy.whatsappKillSwitch && schemaReady && modeAllowsWhatsapp && msg91Configured
    );

    const availableChannels: Array<'EMAIL' | 'WHATSAPP'> = [];
    if (otpChannelMode === OTP_DELIVERY_MODES.WHATSAPP) {
      if (whatsappEnabled) availableChannels.push('WHATSAPP');
      else availableChannels.push('EMAIL');
    } else if (otpChannelMode === OTP_DELIVERY_MODES.USER_CHOICE) {
      availableChannels.push('EMAIL');
      if (whatsappEnabled) availableChannels.push('WHATSAPP');
    } else {
      availableChannels.push('EMAIL');
    }

    return {
      otpChannelMode,
      whatsappEnabled,
      availableChannels,
      schemaReady,
      msg91Configured,
    };
  }

  /**
   * Write-only encrypted update for MSG91 credentials (Super Admin only).
   * Never returns plaintext values.
   */
  async saveMsg91Config(input: SaveMsg91ConfigInput): Promise<Msg91ConfigMetadata> {
    const settings = await this.ensurePlatformSettingsRow();
    const updateData: Record<string, any> = {
      msg91ConfigUpdatedAt: new Date(),
      msg91ConfigUpdatedBy: input.adminUserId,
    };

    if (input.authKey !== undefined) {
      const clean = input.authKey.trim();
      updateData.msg91AuthKeyEnc = clean ? encryptSecretString(clean) : null;
    }
    if (input.widgetId !== undefined) {
      const clean = input.widgetId.trim();
      updateData.msg91WidgetId = clean || null;
    }
    if (input.tokenAuth !== undefined) {
      const clean = input.tokenAuth.trim();
      updateData.msg91TokenAuthEnc = clean ? encryptSecretString(clean) : null;
    }

    try {
      await (this.prisma.platformSettings as any).update({
        where: { id: settings.id },
        data: updateData,
        select: { id: true },
      });
    } catch (err) {
      if (isMissingColumnError(err)) {
        throw new Error('أعمدة إعدادات MSG91 غير مضافة في قاعدة البيانات بعد');
      }
      throw err;
    }

    const { meta } = await this.resolveCredentials();
    return meta;
  }

  async getOtpPolicy(): Promise<OtpPolicy> {
    const settings = await findFirstPlatformSettingsSafe(this.prisma);
    return normalizeOtpPolicy((settings as any)?.otpPolicy);
  }

  async saveOtpPolicy(patch: unknown): Promise<OtpPolicy> {
    const validated = validateOtpPolicyPatch(patch);
    const settings = await this.ensurePlatformSettingsRow();
    const current = normalizeOtpPolicy((settings as any)?.otpPolicy);
    const merged: OtpPolicy = { ...current, ...validated };

    try {
      await (this.prisma.platformSettings as any).update({
        where: { id: settings.id },
        data: { otpPolicy: merged },
        select: { id: true },
      });
    } catch (err) {
      if (isMissingColumnError(err)) {
        throw new Error('عمود سياسة OTP غير مضاف في قاعدة البيانات بعد');
      }
      throw err;
    }

    return merged;
  }

  private async ensurePlatformSettingsRow(): Promise<any> {
    const existing = await findFirstPlatformSettingsSafe(this.prisma);
    if (existing) return existing;
    return this.prisma.platformSettings.create({
      data: {
        id: 'default-platform-settings',
        supportEmail: 'jalsahnetwork@gmail.com',
        whatsappNumbers: ['0115715672', '0115715651'],
        primaryColorHex: '#3B2FA0',
        accentColorHex: '#F5C94B',
        appName: 'Jalsah',
      },
    });
  }
}
