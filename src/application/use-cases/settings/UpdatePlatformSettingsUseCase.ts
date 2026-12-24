// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/application/use-cases/settings/UpdatePlatformSettingsUseCase.ts
// Use Case: Update Platform Settings (Super Admin Only)
// ============================================================================

import { PrismaClient } from '@prisma/client/wasm.js';
import { prisma as defaultPrisma } from '../../../infrastructure/database/prisma.js';
import { IAuditLogger } from '../../interfaces/IAuditLogger.js';
import { defaultAuditLogger } from '../../../infrastructure/logging/AuditLogger.js';
import { PLATFORM_TENANT_SLUG } from '../../../infrastructure/database/seed.js';
import {
  DEFAULT_MAINTENANCE_CONFIG,
  DEFAULT_UPDATE_CONFIG,
  PublicMaintenanceConfig,
  PublicUpdateConfig,
} from './GetPublicSettingsUseCase.js';
import { clearMaintenanceCache } from '../../../presentation/http/middlewares/maintenanceMiddleware.js';
import {
  findFirstPlatformSettingsSafe,
  isMissingColumnError,
  PLATFORM_SETTINGS_BASE_SELECT,
  PLATFORM_SETTINGS_LEGACY_WITH_JSON_SELECT,
  PLATFORM_SETTINGS_WITH_OTP_MODE_SELECT,
  PLATFORM_SETTINGS_WITH_USDT_SELECT,
  stripOrchestratedOtpSettingsFields,
  stripOtpChannelModeField,
  stripUsdtSettingsFields,
} from '../../../infrastructure/database/usdtSchemaFallback.js';
import {
  normalizeOtpDeliveryMode,
  OTP_DELIVERY_MODES,
  type OtpDeliveryMode,
} from '../../interfaces/IOtpProvider.js';
import { ExchangeRateMode } from '../../interfaces/IExchangeRateService.js';
import {
  MAX_REASONABLE_USDT_SDG_RATE,
  MIN_REASONABLE_USDT_SDG_RATE,
} from '../../../infrastructure/services/ExchangeRateService.js';

export interface UpdatePlatformSettingsInput {
  adminUserId: string;
  data: {
    supportEmail?: string | undefined;
    whatsappNumbers?: string[] | undefined;
    primaryColorHex?: string | null | undefined;
    accentColorHex?: string | null | undefined;
    appName?: string | undefined;
    defaultTrialDays?: number | undefined;
    update?: Partial<PublicUpdateConfig> | undefined;
    maintenance?: Partial<PublicMaintenanceConfig> | undefined;
    usdtRateMode?: ExchangeRateMode | undefined;
    usdtToSdgRate?: number | undefined;
    usdtMarginPercent?: number | undefined;
    usdtRateSource?: string | undefined;
    otpChannelMode?: OtpDeliveryMode | string | undefined;
  };
}

export interface PlatformSettingsOutput {
  id: string;
  supportEmail: string;
  whatsappNumbers: string[];
  primaryColorHex: string | null;
  accentColorHex: string | null;
  appName: string;
  defaultTrialDays: number;
  update: PublicUpdateConfig;
  maintenance: PublicMaintenanceConfig;
  usdtRateMode: ExchangeRateMode;
  usdtToSdgRate: number | null;
  usdtMarginPercent: number;
  usdtRateSource: string | null;
  usdtRateUpdatedAt: Date | null;
  otpChannelMode: OtpDeliveryMode;
  updatedAt: Date;
  message: string;
}

export class UpdatePlatformSettingsUseCase {
  constructor(
    private readonly prisma: PrismaClient = defaultPrisma,
    private readonly auditLogger: IAuditLogger = defaultAuditLogger
  ) {}

  async execute(input: UpdatePlatformSettingsInput): Promise<PlatformSettingsOutput> {
    const { adminUserId, data } = input;

    // 1. Validation
    if (data.supportEmail !== undefined) {
      const email = data.supportEmail.trim();
      const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
      if (!email || !emailRegex.test(email)) {
        throw new Error('صيغة البريد الإلكتروني للدعم الفني غير صحيحة');
      }
    }

    if (data.whatsappNumbers !== undefined) {
      if (!Array.isArray(data.whatsappNumbers) || data.whatsappNumbers.length === 0) {
        throw new Error('يجب توفير رقم واتساب واحد على الأقل للدعم الفني');
      }
      for (const num of data.whatsappNumbers) {
        if (typeof num !== 'string' || !num.trim()) {
          throw new Error('أرقام الواتساب يجب أن تكون نصوصاً غير فارغة');
        }
      }
    }

    if (data.appName !== undefined) {
      if (typeof data.appName !== 'string' || !data.appName.trim()) {
        throw new Error('اسم التطبيق لا يمكن أن يكون فارغاً');
      }
    }

    if (data.defaultTrialDays !== undefined) {
      if (!Number.isInteger(data.defaultTrialDays) || data.defaultTrialDays < 1) {
        throw new Error('مدة الفترة التجريبية الافتراضية يجب أن تكون يوماً واحداً على الأقل');
      }
    }

    if (data.update !== undefined) {
      if (data.update.latestVersionCode !== undefined && (!Number.isInteger(data.update.latestVersionCode) || data.update.latestVersionCode < 1)) {
        throw new Error('latestVersionCode يجب أن يكون عدداً صحيحاً موجباً');
      }
      if (data.update.minVersionCode !== undefined && (!Number.isInteger(data.update.minVersionCode) || data.update.minVersionCode < 1)) {
        throw new Error('minVersionCode يجب أن يكون عدداً صحيحاً موجباً');
      }
    }

    if (data.maintenance !== undefined) {
      if (data.maintenance.enabled !== undefined && typeof data.maintenance.enabled !== 'boolean') {
        throw new Error('maintenance.enabled يجب أن تكون قيمة منطقية (boolean)');
      }
    }

    if (data.usdtRateMode !== undefined) {
      if (data.usdtRateMode !== 'AUTO' && data.usdtRateMode !== 'MANUAL') {
        throw new Error('وضع سعر الصرف (usdtRateMode) يجب أن يكون AUTO أو MANUAL');
      }
    }

    if (data.usdtToSdgRate !== undefined) {
      const rate = Number(data.usdtToSdgRate);
      if (
        !Number.isFinite(rate) ||
        rate < MIN_REASONABLE_USDT_SDG_RATE ||
        rate > MAX_REASONABLE_USDT_SDG_RATE
      ) {
        throw new Error(
          `سعر الصرف اليدوي غير صالح؛ يجب أن يكون بين ${MIN_REASONABLE_USDT_SDG_RATE} و ${MAX_REASONABLE_USDT_SDG_RATE}`
        );
      }
    }

    if (data.usdtMarginPercent !== undefined) {
      const margin = Number(data.usdtMarginPercent);
      if (!Number.isFinite(margin) || margin < 0 || margin > 100) {
        throw new Error('نسبة هامش التحويل (usdtMarginPercent) يجب أن تكون بين 0 و 100');
      }
    }

    let normalizedOtpMode: OtpDeliveryMode | undefined;
    if (data.otpChannelMode !== undefined) {
      const parsed = normalizeOtpDeliveryMode(data.otpChannelMode);
      if (!parsed) {
        throw new Error(
          'قناة إرسال رمز التحقق (otpChannelMode) يجب أن تكون EMAIL أو WHATSAPP أو USER_CHOICE'
        );
      }
      normalizedOtpMode = parsed;
    }

    // 2. Fetch existing settings (or create initial)
    let currentSettings: any = await findFirstPlatformSettingsSafe(this.prisma);

    if (!currentSettings) {
      try {
        currentSettings = await this.prisma.platformSettings.create({
          data: {
            id: 'default-platform-settings',
            supportEmail: 'jalsahnetwork@gmail.com',
            whatsappNumbers: ['0115715672', '0115715651'],
            primaryColorHex: '#3B2FA0',
            accentColorHex: '#F5C94B',
            appName: 'Jalsah',
            defaultTrialDays: 7,
            update: DEFAULT_UPDATE_CONFIG as any,
            maintenance: DEFAULT_MAINTENANCE_CONFIG as any,
          },
        });
      } catch (_err) {
        currentSettings = await this.prisma.platformSettings.create({
          data: {
            id: 'default-platform-settings',
            supportEmail: 'jalsahnetwork@gmail.com',
            whatsappNumbers: ['0115715672', '0115715651'],
            primaryColorHex: '#3B2FA0',
            accentColorHex: '#F5C94B',
            appName: 'Jalsah',
            defaultTrialDays: 7,
          },
        });
      }
    }

    // 3. Partial Update
    const updateData: Record<string, any> = {};
    if (data.supportEmail !== undefined) updateData['supportEmail'] = data.supportEmail.trim();
    if (data.whatsappNumbers !== undefined) {
      updateData['whatsappNumbers'] = data.whatsappNumbers.map((n) => n.trim());
    }
    if (data.primaryColorHex !== undefined) updateData['primaryColorHex'] = data.primaryColorHex;
    if (data.accentColorHex !== undefined) updateData['accentColorHex'] = data.accentColorHex;
    if (data.appName !== undefined) updateData['appName'] = data.appName.trim();
    if (data.defaultTrialDays !== undefined) updateData['defaultTrialDays'] = data.defaultTrialDays;

    if (data.update !== undefined) {
      const existingUpdate = (currentSettings as any).update || DEFAULT_UPDATE_CONFIG;
      updateData['update'] = {
        ...DEFAULT_UPDATE_CONFIG,
        ...existingUpdate,
        ...data.update,
      };
    }

    if (data.maintenance !== undefined) {
      const existingMaintenance = (currentSettings as any).maintenance || DEFAULT_MAINTENANCE_CONFIG;
      updateData['maintenance'] = {
        ...DEFAULT_MAINTENANCE_CONFIG,
        ...existingMaintenance,
        ...data.maintenance,
      };
    }

    const hasUsdtFieldsRequested =
      data.usdtRateMode !== undefined ||
      data.usdtToSdgRate !== undefined ||
      data.usdtMarginPercent !== undefined;

    if (data.usdtRateMode !== undefined) {
      updateData['usdtRateMode'] = data.usdtRateMode;
      // Switching back to AUTO without supplying an explicit rate triggers a fresh lazy fetch on next read
      if (data.usdtRateMode === 'AUTO' && data.usdtToSdgRate === undefined) {
        updateData['usdtRateUpdatedAt'] = null;
      }
    }

    if (data.usdtMarginPercent !== undefined) {
      updateData['usdtMarginPercent'] = Number(data.usdtMarginPercent);
      // Re-fetch lazily on next request when in AUTO mode so new margin takes effect immediately
      const targetMode = data.usdtRateMode ?? (currentSettings as any).usdtRateMode ?? 'AUTO';
      if (targetMode !== 'MANUAL' && data.usdtToSdgRate === undefined) {
        updateData['usdtRateUpdatedAt'] = null;
      }
    }

    if (data.usdtToSdgRate !== undefined) {
      updateData['usdtToSdgRate'] = Number(data.usdtToSdgRate);
      updateData['usdtRateUpdatedAt'] = new Date();
      updateData['usdtRateSource'] =
        data.usdtRateSource?.trim() ||
        (data.usdtRateMode === 'AUTO' ? 'MANUAL_APPROVED' : 'MANUAL');
      if (data.usdtRateMode === undefined) {
        updateData['usdtRateMode'] = 'MANUAL';
      }
    }

    if (normalizedOtpMode !== undefined) {
      updateData['otpChannelMode'] = normalizedOtpMode;
    }

    let updated: any;
    try {
      updated = await this.prisma.platformSettings.update({
        where: { id: currentSettings.id },
        data: updateData,
      });
    } catch (err) {
      if (!isMissingColumnError(err)) throw err;
      // Try with otpChannelMode but without newer orchestrated OTP columns
      try {
        updated = await (this.prisma.platformSettings as any).update({
          where: { id: currentSettings.id },
          data: stripOrchestratedOtpSettingsFields(updateData),
          select: PLATFORM_SETTINGS_WITH_OTP_MODE_SELECT,
        });
      } catch (errOtpMode) {
        if (!isMissingColumnError(errOtpMode)) throw errOtpMode;
        if (normalizedOtpMode !== undefined) {
          throw new Error('عمود قناة إرسال رمز التحقق (otpChannelMode) غير مضاف في قاعدة البيانات بعد');
        }
        // Try stripping otpChannelMode too (when USDT columns exist but otpChannelMode does not)
        try {
          updated = await (this.prisma.platformSettings as any).update({
            where: { id: currentSettings.id },
            data: stripOtpChannelModeField(updateData),
            select: PLATFORM_SETTINGS_WITH_USDT_SELECT,
          });
        } catch (errUsdt) {
          if (!isMissingColumnError(errUsdt)) throw errUsdt;
          if (hasUsdtFieldsRequested) {
            throw new Error('أعمدة تسعير USDT غير مضافة في قاعدة البيانات بعد');
          }
          const safeData = stripUsdtSettingsFields(updateData);
          try {
            updated = await (this.prisma.platformSettings as any).update({
              where: { id: currentSettings.id },
              data: safeData,
              select: PLATFORM_SETTINGS_LEGACY_WITH_JSON_SELECT,
            });
          } catch (err2) {
            if (!isMissingColumnError(err2)) throw err2;
            delete safeData.update;
            delete safeData.maintenance;
            updated = await (this.prisma.platformSettings as any).update({
              where: { id: currentSettings.id },
              data: safeData,
              select: PLATFORM_SETTINGS_BASE_SELECT,
            });
            if (updateData.update) updated.update = updateData.update;
            if (updateData.maintenance) updated.maintenance = updateData.maintenance;
          }
        }
      }
    }

    // Invalidate maintenance cache immediately
    clearMaintenanceCache();

    // 4. Audit Log
    if (this.auditLogger) {
      let tenantId: string | undefined;
      const adminUser = await this.prisma.user.findUnique({
        where: { id: adminUserId },
        select: { tenantId: true },
      });
      tenantId = adminUser?.tenantId;

      if (!tenantId) {
        const platformTenant = await this.prisma.tenant.findUnique({
          where: { slug: PLATFORM_TENANT_SLUG },
          select: { id: true },
        });
        tenantId = platformTenant?.id;
      }

      if (tenantId) {
        await this.auditLogger.log(
          tenantId,
          adminUserId,
          'UPDATE',
          'PlatformSettings',
          updated.id,
          `تم تحديث الإعدادات العامة للمنصة بنجاح`,
          'SUCCESS'
        );
      }
    }

    const rawUpdate = (updated as any).update;
    const rawMaintenance = (updated as any).maintenance;

    const outputUpdate: PublicUpdateConfig = {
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

    const outputMaintenance: PublicMaintenanceConfig = {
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

    return {
      id: updated.id,
      supportEmail: updated.supportEmail,
      whatsappNumbers: updated.whatsappNumbers,
      primaryColorHex: updated.primaryColorHex,
      accentColorHex: updated.accentColorHex,
      appName: updated.appName,
      defaultTrialDays: (updated as any).defaultTrialDays ?? 7,
      update: outputUpdate,
      maintenance: outputMaintenance,
      usdtRateMode: (updated as any).usdtRateMode === 'MANUAL' ? 'MANUAL' : 'AUTO',
      usdtToSdgRate:
        (updated as any).usdtToSdgRate != null ? Number((updated as any).usdtToSdgRate) : null,
      usdtMarginPercent:
        (updated as any).usdtMarginPercent != null
          ? Number((updated as any).usdtMarginPercent)
          : 0,
      usdtRateSource: (updated as any).usdtRateSource ?? null,
      usdtRateUpdatedAt: (updated as any).usdtRateUpdatedAt ?? null,
      otpChannelMode:
        normalizeOtpDeliveryMode((updated as any).otpChannelMode) ??
        OTP_DELIVERY_MODES.EMAIL,
      updatedAt: updated.updatedAt,
      message: 'تم تحديث إعدادات المنصة بنجاح',
    };
  }
}
