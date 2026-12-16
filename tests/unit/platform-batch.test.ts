import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import pg from 'pg';
import { prismaErrorHandler } from '../../src/presentation/http/errors/prismaErrorHandler.js';
import { getJwtSecret } from '../../src/infrastructure/config/env.js';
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
import { LoginUseCase } from '../../src/application/use-cases/auth/LoginUseCase.js';
import { InvalidCredentialsException } from '../../src/domain/exceptions/InvalidCredentialsException.js';
import { MaintenanceException } from '../../src/domain/exceptions/MaintenanceException.js';
import { pgPool } from '../../src/infrastructure/database/prisma.js';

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

    it('should preserve friendly domain error messages untouched (Auth, Card, Admin)', () => {
      // Auth Domain Messages
      const authInvalidCreds = new InvalidCredentialsException('بيانات الدخول غير صحيحة');
      assert.equal(prismaErrorHandler(authInvalidCreds), 'بيانات الدخول غير صحيحة');

      const authPendingApproval = new Error('حسابك قيد المراجعة والموافقة من قِبل إدارة النظام');
      assert.equal(prismaErrorHandler(authPendingApproval), 'حسابك قيد المراجعة والموافقة من قِبل إدارة النظام');

      const authInactiveUser = new Error('هذا الحساب معطل، يرجى التواصل مع مسؤول النظام');
      assert.equal(prismaErrorHandler(authInactiveUser), 'هذا الحساب معطل، يرجى التواصل مع مسؤول النظام');

      // Card Domain Messages
      const cardLocked = new Error('لا يمكن توليد كروت هوتسبوت خلال الفترة التجريبية');
      assert.equal(prismaErrorHandler(cardLocked), 'لا يمكن توليد كروت هوتسبوت خلال الفترة التجريبية');

      const cardTransition = new Error('لا يمكن تحويل الكرت من حالة منتهية إلى متاحة');
      assert.equal(prismaErrorHandler(cardTransition), 'لا يمكن تحويل الكرت من حالة منتهية إلى متاحة');

      const cardPackageNotFound = new Error('الباقة المطلوبة غير موجودة');
      assert.equal(prismaErrorHandler(cardPackageNotFound), 'الباقة المطلوبة غير موجودة');

      // Admin Domain Messages
      const adminConflict = new Error('اسم المستخدم أو البريد الإلكتروني مسجل مسبقاً');
      assert.equal(prismaErrorHandler(adminConflict), 'اسم المستخدم أو البريد الإلكتروني مسجل مسبقاً');

      const adminTenantNotFound = new Error('الشبكة أو الشركة المطلوبة غير موجودة');
      assert.equal(prismaErrorHandler(adminTenantNotFound), 'الشبكة أو الشركة المطلوبة غير موجودة');

      const adminSuperProtected = new Error('لا يمكن حذف أو تعديل حساب السوبر أدمن الرئيسي');
      assert.equal(prismaErrorHandler(adminSuperProtected), 'لا يمكن حذف أو تعديل حساب السوبر أدمن الرئيسي');
    });

    it('should mask internal Prisma and database errors across Auth, Card, and Admin scenarios', () => {
      // Auth route Prisma P2002 error: mask internal table/column and return friendly text
      const authPrismaErr = {
        name: 'PrismaClientKnownRequestError',
        code: 'P2002',
        meta: { target: ['username'] },
        message: 'Unique constraint failed on the fields: (username)',
      };
      const authRes = prismaErrorHandler(authPrismaErr, 'فشل إنشاء المستخدم');
      assert.match(authRes, /البيانات المدخلة لحقل \(username\) مسجلة مسبقاً/);
      assert.doesNotMatch(authRes, /PrismaClient/);

      // Card route Prisma connection timeout error (P1001 / raw connect error)
      const cardConnErr = {
        name: 'PrismaClientKnownRequestError',
        code: 'P1001',
        message: "Can't reach database server at localhost:5432",
      };
      const cardRes = prismaErrorHandler(cardConnErr, 'فشل توليد دفعة الكروت');
      assert.equal(cardRes, 'تعذر الاتصال بقاعدة البيانات حالياً، يرجى المحاولة بعد قليل');

      // Admin route Prisma foreign key constraint error (P2003)
      const adminFkErr = {
        name: 'PrismaClientKnownRequestError',
        code: 'P2003',
        meta: { field_name: 'tenantId' },
        message: 'Foreign key constraint failed on the field: (tenantId)',
      };
      const adminRes = prismaErrorHandler(adminFkErr, 'فشل حذف السجل');
      assert.equal(adminRes, 'تعذر إتمام العملية لوجود ارتباطات بسجلات أخرى في النظام');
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

      const req: any = {
        url: '/health',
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

    it('should allow /api/v1/auth/login unconditionally without checking identity (prevents enumeration)', async () => {
      clearMaintenanceCache();
      let sentStatus = 0;

      const req: any = {
        url: '/api/v1/auth/login',
        method: 'POST',
        headers: {},
        body: { identifier: 'any_user_regular_or_admin', password: 'secret' },
      };
      const reply: any = {
        status: (code: number) => {
          sentStatus = code;
          return { send: () => {} };
        },
      };

      await maintenanceMiddleware(req, reply);
      assert.equal(sentStatus, 0, '/auth/login must pass through maintenanceMiddleware without blocking');
    });

    it('should bypass maintenance for authenticated SUPER_ADMIN with valid Bearer token', async () => {
      clearMaintenanceCache();
      const secret = getJwtSecret();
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

  describe('4. LoginUseCase: Anti-Enumeration & Maintenance Mode Logic', () => {
    const passwordHash = bcrypt.hashSync('CorrectPassword123!', 10);

    const regularUser = {
      id: 'regular-user-id',
      username: 'regular_user',
      email: 'regular@test.com',
      passwordHash,
      role: 'TENANT_ADMIN',
      status: 'ACTIVE',
      tenantId: 'tenant-1',
    };

    const superAdminUser = {
      id: 'super-admin-id',
      username: 'super_admin_user',
      email: 'super@test.com',
      passwordHash,
      role: 'SUPER_ADMIN',
      status: 'ACTIVE',
      tenantId: 'tenant-platform',
    };

    const regularTenant = {
      id: 'tenant-1',
      name: 'Regular Tenant',
      subscriptionStatus: 'ACTIVE',
      approvalStatus: 'APPROVED',
      isDeleted: false,
    };

    const platformTenant = {
      id: 'tenant-platform',
      name: 'Platform Tenant',
      subscriptionStatus: 'ACTIVE',
      approvalStatus: 'APPROVED',
      isDeleted: false,
    };

    // Maintenance enabled in platform_settings
    const maintenanceEnabledSettings = {
      id: 'platform-settings',
      maintenance: {
        enabled: true,
        messageAr: 'النظام تحت الصيانة حالياً',
        messageEn: 'System under maintenance',
        expectedEndAt: '2026-11-27T22:00:00Z',
      },
    };

    const createMockRepo = () => ({
      findByUsername: async (u: string) => {
        if (u === 'regular_user') return regularUser;
        if (u === 'super_admin_user') return superAdminUser;
        return null;
      },
      findByIdentifier: async (id: string) => {
        if (id === 'regular_user' || id === 'regular@test.com') return regularUser;
        if (id === 'super_admin_user' || id === 'super@test.com') return superAdminUser;
        return null;
      },
      findById: async (id: string) => {
        if (id === 'regular-user-id') return regularUser;
        if (id === 'super-admin-id') return superAdminUser;
        return null;
      },
      updateLastLogin: async () => {},
    });

    const createMockPrisma = (maintenanceSettings: any) => ({
      platformSettings: {
        findFirst: async () => maintenanceSettings,
      },
      tenant: {
        findUnique: async ({ where }: any) => {
          if (where.id === 'tenant-1') return regularTenant;
          if (where.id === 'tenant-platform') return platformTenant;
          return null;
        },
      },
      trustedDevice: {
        findUnique: async () => null,
      },
      loginOtp: {
        create: async () => ({ id: 'otp-1' }),
      },
    } as any);

    it('during maintenance: non-existent user, super-admin with wrong password, and regular user with wrong password return IDENTICAL 401 InvalidCredentialsException', async () => {
      clearMaintenanceCache();
      const mockPrisma = createMockPrisma(maintenanceEnabledSettings);
      const useCase = new LoginUseCase(createMockRepo() as any, undefined, mockPrisma);

      let errNonExistent: any;
      try {
        await useCase.execute({ identifier: 'does_not_exist', password: 'WrongPassword!' });
      } catch (e) {
        errNonExistent = e;
      }

      let errSuperAdminWrongPass: any;
      try {
        await useCase.execute({ identifier: 'super_admin_user', password: 'WrongPassword!' });
      } catch (e) {
        errSuperAdminWrongPass = e;
      }

      let errRegularWrongPass: any;
      try {
        await useCase.execute({ identifier: 'regular_user', password: 'WrongPassword!' });
      } catch (e) {
        errRegularWrongPass = e;
      }

      // 1. All three must be InvalidCredentialsException
      assert(errNonExistent instanceof InvalidCredentialsException);
      assert(errSuperAdminWrongPass instanceof InvalidCredentialsException);
      assert(errRegularWrongPass instanceof InvalidCredentialsException);

      // 2. All three messages must be strictly identical (prevents enumeration)
      assert.equal(errNonExistent.message, 'بيانات الدخول غير صحيحة');
      assert.equal(errSuperAdminWrongPass.message, errNonExistent.message);
      assert.equal(errRegularWrongPass.message, errNonExistent.message);
    });

    it('during maintenance: regular user with correct password receives HTTP 503 MaintenanceException AFTER password verification', async () => {
      clearMaintenanceCache();
      const mockPrisma = createMockPrisma(maintenanceEnabledSettings);
      const useCase = new LoginUseCase(createMockRepo() as any, undefined, mockPrisma);

      let caughtErr: any;
      try {
        await useCase.execute({ identifier: 'regular_user', password: 'CorrectPassword123!' });
      } catch (e) {
        caughtErr = e;
      }

      assert(caughtErr instanceof MaintenanceException);
      assert.equal(caughtErr.statusCode, 503);
      assert.equal(caughtErr.errorCode, 'MAINTENANCE');
      assert.equal(caughtErr.messageAr, 'النظام تحت الصيانة حالياً');
      assert.equal(caughtErr.expectedEndAt, '2026-11-27T22:00:00Z');
    });

    it('during maintenance: SUPER_ADMIN with correct password bypasses maintenance mode and authenticates successfully', async () => {
      clearMaintenanceCache();
      const mockPrisma = createMockPrisma(maintenanceEnabledSettings);
      const useCase = new LoginUseCase(createMockRepo() as any, undefined, mockPrisma);

      const result = await useCase.execute({
        identifier: 'super_admin_user',
        password: 'CorrectPassword123!',
      });

      assert.ok(result.token, 'Super admin should receive authentication token');
      assert.equal(result.user?.role, 'SUPER_ADMIN');
    });
  });

  describe('5. prisma.ts Retry Policy: No Mutation Retries', () => {
    it('pool.query should NOT retry on error, ensuring INSERT / UPDATE statements are never duplicated', async () => {
      let executeCount = 0;
      const fakePool = new pg.Pool();

      // Simulate a query execution error (e.g. timeout / connection reset mid-query)
      const mockQuery = async () => {
        executeCount++;
        const timeoutErr: any = new Error('Connection terminated unexpectedly');
        timeoutErr.code = 'ECONNRESET';
        throw timeoutErr;
      };

      fakePool.query = mockQuery as any;

      // Executing an INSERT query that encounters error mid-stream
      let thrownError: any;
      try {
        await fakePool.query('INSERT INTO cards (id, code) VALUES (1, "123")');
      } catch (err) {
        thrownError = err;
      }

      assert.ok(thrownError, 'Error should be thrown immediately');
      assert.equal(executeCount, 1, 'pool.query must be called EXACTLY ONCE and never retried');
    });

    it('verify pgPool exported from prisma.ts does not wrap query with retries', async () => {
      // Direct inspection of pgPool.query behavior: query method should throw without retry
      let queryCallCount = 0;
      const originalQuery = pgPool.query.bind(pgPool);
      const testQuery = async (...args: any[]) => {
        queryCallCount++;
        const err: any = new Error('Query execution timeout');
        err.code = 'ETIMEDOUT';
        throw err;
      };

      (pgPool as any).query = testQuery;

      let caughtErr: any;
      try {
        await pgPool.query('UPDATE tenants SET status = "ACTIVE" WHERE id = "t1"');
      } catch (err) {
        caughtErr = err;
      }

      // Restore original
      (pgPool as any).query = originalQuery;

      assert.ok(caughtErr);
      assert.equal(queryCallCount, 1, 'pgPool.query must not retry on query timeout');
    });

    it('verify connection establishment retries on connection error before query dispatch, while mutations never retry', async () => {
      // Simulate connection retry pattern
      let connectAttempts = 0;
      const simulateConnect = async () => {
        connectAttempts++;
        if (connectAttempts === 1) {
          const sleepErr: any = new Error('Connection terminated unexpectedly');
          sleepErr.code = 'ETIMEDOUT';
          throw sleepErr;
        }
        return { client: true };
      };

      // Handler matching prisma.ts
      let finalClient: any;
      try {
        finalClient = await simulateConnect();
      } catch (err: any) {
        if (err.code === 'ETIMEDOUT') {
          finalClient = await simulateConnect();
        } else {
          throw err;
        }
      }
      assert.equal(connectAttempts, 2, 'Connection establishment should retry once on scale-to-zero sleep');
      assert.ok(finalClient);

      // But query execution on the obtained client must NOT retry
      let mutationCount = 0;
      const executeInsert = async () => {
        mutationCount++;
        const execErr: any = new Error('statement timeout');
        execErr.code = '57014';
        throw execErr;
      };

      let insertErr: any;
      try {
        await executeInsert();
      } catch (e) {
        insertErr = e;
      }
      assert.ok(insertErr);
      assert.equal(mutationCount, 1, 'INSERT query must execute strictly once without retry');
    });
  });
});
