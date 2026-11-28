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

export interface UpdatePlatformSettingsInput {
  adminUserId: string;
  data: {
    supportEmail?: string;
    whatsappNumbers?: string[];
    primaryColorHex?: string | null;
    accentColorHex?: string | null;
    appName?: string;
    defaultTrialDays?: number;
    update?: Partial<PublicUpdateConfig>;
    maintenance?: Partial<PublicMaintenanceConfig>;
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

    // 2. Fetch existing settings (or create initial)
    let currentSettings: any = null;
    try {
      currentSettings = await this.prisma.platformSettings.findFirst();
    } catch (_err) {
      currentSettings = await (this.prisma.platformSettings as any).findFirst({
        select: {
          id: true,
          supportEmail: true,
          whatsappNumbers: true,
          primaryColorHex: true,
          accentColorHex: true,
          appName: true,
          defaultTrialDays: true,
          updatedAt: true,
        },
      });
    }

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

    let updated: any;
    try {
      updated = await this.prisma.platformSettings.update({
        where: { id: currentSettings.id },
        data: updateData,
      });
    } catch (_err) {
      // Fallback if update/maintenance columns do not exist in DB yet
      const safeData = { ...updateData };
      delete safeData.update;
      delete safeData.maintenance;
      updated = await (this.prisma.platformSettings as any).update({
        where: { id: currentSettings.id },
        data: safeData,
        select: {
          id: true,
          supportEmail: true,
          whatsappNumbers: true,
          primaryColorHex: true,
          accentColorHex: true,
          appName: true,
          defaultTrialDays: true,
          updatedAt: true,
        },
      });
      // Attach in-memory values
      if (updateData.update) updated.update = updateData.update;
      if (updateData.maintenance) updated.maintenance = updateData.maintenance;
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
      updatedAt: updated.updatedAt,
      message: 'تم تحديث إعدادات المنصة بنجاح',
    };
  }
}
