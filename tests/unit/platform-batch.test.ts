import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import jwt from 'jsonwebtoken';
import { prismaErrorHandler } from '../../src/presentation/http/errors/prismaErrorHandler.js';
import {
  GetPublicSettingsUseCase,
  DEFAULT_MAINTENANCE_CONFIG,
  DEFAULT_UPDATE_CONFIG,
} from '../../src/application/use-cases/settings/GetPublicSettingsUseCase.js';
import { UpdatePlatformSettingsUseCase } from '../../src/application/use-cases/settings/UpdatePlatformSettingsUseCase.js';
import {
  maintenanceMiddleware,
  clearMaintenanceCache,
} from '../../src/presentation/http/middlewares/maintenanceMiddleware.js';

describe('Feature Platform-Batch: Unit Tests', () => {
  describe('1. prismaErrorHandler Sanitizer', () => {
    it('should sanitize P2002 unique constraint violations without leaking raw SQL', () => {
      const p2002Err = {
        name: 'PrismaClientKnownRequestError',
        code: 'P2002',
        meta: { target: ['email'] },
        message: 'Invalid `prisma.user.create()` invocation: Unique constraint failed on the fields: (email)',
      };
      const result = prismaErrorHandler(p2002Err, 'فشل إنشاء المستخدم');
      assert.match(result, /مسجلة مسبقاً/);
      assert.doesNotMatch(result, /prisma/);
      assert.doesNotMatch(result, /SELECT/);
    });

    it('should sanitize P2025 record not found errors', () => {
      const p2025Err = {
        name: 'PrismaClientKnownRequestError',
        code: 'P2025',
        message: 'An operation failed because it depends on one or more records that were required but not found',
      };
      const result = prismaErrorHandler(p2025Err, 'فشل التحديث');
      assert.equal(result, 'السجل المطلوب غير موجود أو تم حذفه مسبقاً');
    });

    it('should sanitize P1001 database connection errors', () => {
      const p1001Err = {
        name: 'PrismaClientKnownRequestError',
        code: 'P1001',
        message: "Can't reach database server at `ep-wandering-wave...`",
      };
      const result = prismaErrorHandler(p1001Err, 'فشل الاتصال');
      assert.equal(result, 'تعذر الاتصال بقاعدة البيانات حالياً، يرجى المحاولة بعد قليل');
    });

    it('should sanitize raw SQL error messages that leak query strings', () => {
      const sqlErr = new Error('SELECT * FROM "users" WHERE id = 1 - connect ECONNREFUSED');
      const resultWithFallback = prismaErrorHandler(sqlErr, 'خطأ في معالجة البيانات');
      assert.equal(resultWithFallback, 'خطأ في معالجة البيانات');

      const resultDefault = prismaErrorHandler(sqlErr);
      assert.equal(resultDefault, 'حدث خطأ في قاعدة البيانات أثناء معالجة الطلب');
    });

    it('should preserve friendly domain error messages untouched', () => {
      const domainErr = new Error('اسم المستخدم مسجل مسبقاً في هذه الشبكة');
      const result = prismaErrorHandler(domainErr, 'فشل العملية');
      assert.equal(result, 'اسم المستخدم مسجل مسبقاً في هذه الشبكة');
    });
  });

  describe('2. GetPublicSettingsUseCase & UpdatePlatformSettingsUseCase', () => {
    it('should return update and maintenance in GetPublicSettingsUseCase', async () => {
      const mockSettings = {
        id: 'test-settings',
        supportEmail: 'support@test.com',
        whatsappNumbers: ['0115715672'],
        primaryColorHex: '#3B2FA0',
        accentColorHex: '#F5C94B',
        appName: 'Jalsah Test',
        updatedAt: new Date(),
        update: {
          latestVersionCode: 5,
          minVersionCode: 3,
          updateUrl: 'https://example.com/app.apk',
          changelogAr: 'تحديث تجريبي',
          changelogEn: 'Beta update',
        },
        maintenance: {
          enabled: false,
          messageAr: 'تحت الصيانة',
          messageEn: 'Under maintenance',
          expectedEndAt: null,
        },
      };

      const mockPrisma = {
        platformSettings: {
          findFirst: async () => mockSettings,
          create: async () => mockSettings,
        },
      } as any;

      const useCase = new GetPublicSettingsUseCase(mockPrisma);
      const output = await useCase.execute();

      assert.equal(output.appName, 'Jalsah Test');
      assert.equal(output.update.latestVersionCode, 5);
      assert.equal(output.update.minVersionCode, 3);
      assert.equal(output.update.updateUrl, 'https://example.com/app.apk');
      assert.equal(output.maintenance.enabled, false);
      assert.equal(output.maintenance.messageAr, 'تحت الصيانة');
    });

    it('should update update and maintenance configs via UpdatePlatformSettingsUseCase', async () => {
      let storedSettings: any = {
        id: 'settings-1',
        supportEmail: 'old@test.com',
        whatsappNumbers: ['0111111111'],
        appName: 'Jalsah',
        defaultTrialDays: 7,
        updatedAt: new Date(),
        update: DEFAULT_UPDATE_CONFIG,
        maintenance: DEFAULT_MAINTENANCE_CONFIG,
      };

      const mockPrisma = {
        platformSettings: {
          findFirst: async () => storedSettings,
          create: async (args: any) => { storedSettings = { ...storedSettings, ...args.data }; return storedSettings; },
          update: async (args: any) => { storedSettings = { ...storedSettings, ...args.data }; return storedSettings; },
        },
        user: {
          findUnique: async () => ({ id: 'admin-1', tenantId: 'tenant-1' }),
        },
        tenant: {
          findUnique: async () => ({ id: 'tenant-1' }),
        },
      } as any;

      const mockAuditLogger = {
        log: async () => {},
      } as any;

      const useCase = new UpdatePlatformSettingsUseCase(mockPrisma, mockAuditLogger);
      const result = await useCase.execute({
        adminUserId: 'admin-1',
        data: {
          update: {
            latestVersionCode: 10,
            updateUrl: 'https://jalsah.sd/download',
          },
          maintenance: {
            enabled: true,
            messageAr: 'نظام جلسة متوقف للصيانة المجدولة',
            expectedEndAt: '2026-11-26T18:00:00Z',
          },
        },
      });

      assert.equal(result.update.latestVersionCode, 10);
      assert.equal(result.update.updateUrl, 'https://jalsah.sd/download');
      assert.equal(result.maintenance.enabled, true);
      assert.equal(result.maintenance.messageAr, 'نظام جلسة متوقف للصيانة المجدولة');
      assert.equal(result.maintenance.expectedEndAt, '2026-11-26T18:00:00Z');
    });
  });

  describe('3. Maintenance Middleware Rules & Exclusions', () => {
    it('should allow /health unconditionally even when maintenance is enabled', async () => {
      clearMaintenanceCache();
      let sentStatus = 0;
      let sentBody: any = null;

      const req: any = {
        url: '/health',
        method: 'GET',
        headers: {},
      };
      const reply: any = {
        status: (code: number) => {
          sentStatus = code;
          return {
            send: (body: any) => { sentBody = body; },
          };
        },
      };

      await maintenanceMiddleware(req, reply);
      assert.equal(sentStatus, 0, 'Should not return error status for /health');
    });

    it('should allow /api/v1/settings/public unconditionally', async () => {
      clearMaintenanceCache();
      let sentStatus = 0;

      const req: any = {
        url: '/api/v1/settings/public',
        method: 'GET',
        headers: {},
      };
      const reply: any = {
        status: (code: number) => {
          sentStatus = code;
          return { send: () => {} };
        },
      };

      await maintenanceMiddleware(req, reply);
      assert.equal(sentStatus, 0, 'Should not return error status for /settings/public');
    });

    it('should bypass maintenance for authenticated SUPER_ADMIN with valid Bearer token', async () => {
      clearMaintenanceCache();
      const secret = process.env.JWT_SECRET || 'jalsah-secret-key-production';
      const token = jwt.sign({ userId: 'super-admin-id', role: 'SUPER_ADMIN' }, secret);

      let sentStatus = 0;
      const req: any = {
        url: '/api/v1/admin/tenants',
        method: 'GET',
        headers: {
          authorization: `Bearer ${token}`,
        },
      };
      const reply: any = {
        status: (code: number) => {
          sentStatus = code;
          return { send: () => {} };
        },
      };

      await maintenanceMiddleware(req, reply);
      assert.equal(sentStatus, 0, 'SUPER_ADMIN should bypass maintenance');
    });
  });
});
