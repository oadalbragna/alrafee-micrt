// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/application/use-cases/settings/GetPublicSettingsUseCase.ts
// Use Case: Retrieve Public Platform Settings (No Auth Required)
// ============================================================================

import { PrismaClient } from '@prisma/client/wasm.js';
import { prisma as defaultPrisma } from '../../../infrastructure/database/prisma.js';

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
    try {
      settings = await this.prisma.platformSettings.findFirst();
    } catch (_err) {
      // Fallback if column does not exist yet in database
      settings = await (this.prisma.platformSettings as any).findFirst({
        select: {
          id: true,
          supportEmail: true,
          whatsappNumbers: true,
          primaryColorHex: true,
          accentColorHex: true,
          appName: true,
          updatedAt: true,
        },
      });
    }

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
    };
  }
}
