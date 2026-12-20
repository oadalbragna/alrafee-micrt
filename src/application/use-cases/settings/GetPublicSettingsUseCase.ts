// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/application/use-cases/settings/GetPublicSettingsUseCase.ts
// Use Case: Retrieve Public Platform Settings (No Auth Required)
// ============================================================================

import { PrismaClient } from '@prisma/client/wasm.js';
import { prisma as defaultPrisma } from '../../../infrastructure/database/prisma.js';
import { findFirstPlatformSettingsSafe } from '../../../infrastructure/database/usdtSchemaFallback.js';
import { isPhoneRequiredOnRegister } from '../auth/RegisterTenantUseCase.js';
import { isSmsOtpEnabled } from '../../services/OtpService.js';
import {
  isWidgetDeliveryMode,
  normalizeOtpDeliveryMode,
  OTP_DELIVERY_MODES,
  type OtpDeliveryMode,
} from '../../interfaces/IOtpProvider.js';
import {
  getMsg91WidgetEnvConfig,
  type Msg91WidgetPublicConfig,
} from '../../../infrastructure/otp/Msg91WidgetVerifier.js';

export interface PublicUpdateConfig {
  latestVersionCode: number;
  minVersionCode: number;
  updateUrl: string;
  changelogAr: string;
  changelogEn: string;
}

export interface PublicMaintenanceConfig {
  enabled: boolean;
  messageAr: string;
  messageEn: string;
  expectedEndAt: string | null;
}

export interface PublicSettingsOutput {
  id: string;
  supportEmail: string;
  whatsappNumbers: string[];
  primaryColorHex: string | null;
  accentColorHex: string | null;
  appName: string;
  updatedAt: Date;
  update: PublicUpdateConfig;
  maintenance: PublicMaintenanceConfig;
  phoneRequiredOnRegister: boolean;
  smsOtpEnabled: boolean;
  otpChannelMode: OtpDeliveryMode;
  msg91Widget: Msg91WidgetPublicConfig;
}

/**
 * Resolves the effective OTP delivery mode from PlatformSettings.otpChannelMode,
 * falling back to SMS when OTP_SMS_ENABLED=true or EMAIL otherwise.
 */
export async function resolveEffectiveOtpDeliveryMode(
  prisma: PrismaClient = defaultPrisma
): Promise<OtpDeliveryMode> {
  const settings = await findFirstPlatformSettingsSafe(prisma);
  const dbMode = normalizeOtpDeliveryMode((settings as any)?.otpChannelMode);
  if (dbMode) return dbMode;
  return isSmsOtpEnabled() ? OTP_DELIVERY_MODES.SMS : OTP_DELIVERY_MODES.EMAIL;
}

export const DEFAULT_UPDATE_CONFIG: PublicUpdateConfig = {
  latestVersionCode: 1,
  minVersionCode: 1,
  updateUrl: '',
  changelogAr: '',
  changelogEn: '',
};

export const DEFAULT_MAINTENANCE_CONFIG: PublicMaintenanceConfig = {
  enabled: false,
  messageAr: 'النظام تحت الصيانة حالياً، يرجى المحاولة لاحقاً',
  messageEn: 'System is currently under maintenance, please try again later',
  expectedEndAt: null,
};

const DEFAULT_SETTINGS = {
  id: 'default-platform-settings',
  supportEmail: 'jalsahnetwork@gmail.com',
  whatsappNumbers: ['0115715672', '0115715651'],
  primaryColorHex: '#3B2FA0',
  accentColorHex: '#F5C94B',
  appName: 'Jalsah',
};

export class GetPublicSettingsUseCase {
  constructor(private readonly prisma: PrismaClient = defaultPrisma) {}

  async execute(): Promise<PublicSettingsOutput> {
    let settings: any = null;
    settings = await findFirstPlatformSettingsSafe(this.prisma);

    if (!settings) {
      try {
        settings = await this.prisma.platformSettings.create({
          data: {
            ...DEFAULT_SETTINGS,
            update: DEFAULT_UPDATE_CONFIG as any,
            maintenance: DEFAULT_MAINTENANCE_CONFIG as any,
          },
        });
      } catch (_err) {
        settings = await this.prisma.platformSettings.create({
          data: DEFAULT_SETTINGS,
        });
      }
    }

    const rawUpdate = (settings as any).update;
    const rawMaintenance = (settings as any).maintenance;

    const update: PublicUpdateConfig = {
      latestVersionCode:
        typeof rawUpdate?.latestVersionCode === 'number'
          ? rawUpdate.latestVersionCode
          : DEFAULT_UPDATE_CONFIG.latestVersionCode,
      minVersionCode:
        typeof rawUpdate?.minVersionCode === 'number'
          ? rawUpdate.minVersionCode
          : DEFAULT_UPDATE_CONFIG.minVersionCode,
      updateUrl:
        typeof rawUpdate?.updateUrl === 'string'
          ? rawUpdate.updateUrl
          : DEFAULT_UPDATE_CONFIG.updateUrl,
      changelogAr:
        typeof rawUpdate?.changelogAr === 'string'
          ? rawUpdate.changelogAr
          : DEFAULT_UPDATE_CONFIG.changelogAr,
      changelogEn:
        typeof rawUpdate?.changelogEn === 'string'
          ? rawUpdate.changelogEn
          : DEFAULT_UPDATE_CONFIG.changelogEn,
    };

    const maintenance: PublicMaintenanceConfig = {
      enabled:
        typeof rawMaintenance?.enabled === 'boolean'
          ? rawMaintenance.enabled
          : DEFAULT_MAINTENANCE_CONFIG.enabled,
      messageAr:
        typeof rawMaintenance?.messageAr === 'string'
          ? rawMaintenance.messageAr
          : DEFAULT_MAINTENANCE_CONFIG.messageAr,
      messageEn:
        typeof rawMaintenance?.messageEn === 'string'
          ? rawMaintenance.messageEn
          : DEFAULT_MAINTENANCE_CONFIG.messageEn,
      expectedEndAt: rawMaintenance?.expectedEndAt
        ? String(rawMaintenance.expectedEndAt)
        : DEFAULT_MAINTENANCE_CONFIG.expectedEndAt,
    };

    const dbOtpMode = normalizeOtpDeliveryMode((settings as any)?.otpChannelMode);
    const otpChannelMode: OtpDeliveryMode =
      dbOtpMode ?? (isSmsOtpEnabled() ? OTP_DELIVERY_MODES.SMS : OTP_DELIVERY_MODES.EMAIL);
    const widgetEnv = getMsg91WidgetEnvConfig();
    const widgetActive = isWidgetDeliveryMode(otpChannelMode) && widgetEnv.configured;
    const msg91Widget: Msg91WidgetPublicConfig = widgetActive
      ? {
          enabled: true,
          widgetId: widgetEnv.widgetId,
          tokenAuth: widgetEnv.tokenAuth,
        }
      : {
          enabled: false,
          widgetId: null,
          tokenAuth: null,
        };

    return {
      id: settings.id,
      supportEmail: settings.supportEmail,
      whatsappNumbers: settings.whatsappNumbers,
      primaryColorHex: settings.primaryColorHex,
      accentColorHex: settings.accentColorHex,
      appName: settings.appName,
      updatedAt: settings.updatedAt,
      update,
      maintenance,
      phoneRequiredOnRegister: isPhoneRequiredOnRegister(),
      smsOtpEnabled: isSmsOtpEnabled() || dbOtpMode === OTP_DELIVERY_MODES.SMS,
      otpChannelMode,
      msg91Widget,
    };
  }
}
