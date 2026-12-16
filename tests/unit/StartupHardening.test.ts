import { afterEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import jwt from 'jsonwebtoken';
import {
  DANGEROUS_PRODUCTION_FLAGS,
  DEV_TEST_JWT_SECRET,
  StartupConfigError,
  getJwtSecret,
  validateStartupEnv,
} from '../../src/infrastructure/config/env.js';
import { signToken, verifyToken } from '../../src/infrastructure/security/jwt.js';
import { getMasterKey } from '../../src/infrastructure/security/encryption.js';
import {
  clearMaintenanceCache,
  maintenanceMiddleware,
} from '../../src/presentation/http/middlewares/maintenanceMiddleware.js';
import { prisma } from '../../src/infrastructure/database/prisma.js';
import {
  buildApp,
  ensureProductionSchema,
  getSchemaHealthStatus,
  resetSchemaHealthStatusForTests,
} from '../../src/presentation/http/server.js';

function makeValidProdEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  const base: NodeJS.ProcessEnv = {
    NODE_ENV: 'production',
    DATABASE_URL: 'postgresql://appuser:top-secret-db-pass@db.example.local:5432/jalsah',
    JWT_SECRET: 'prod-jwt-secret-value-at-least-32-characters-long',
    ENCRYPTION_MASTER_KEY: 'a1'.repeat(32),
    SMTP_USER: 'mailer@example.local',
    SMTP_APP_PASSWORD: 'smtp-app-secret-password',
  };
  for (const [k, v] of Object.entries(overrides)) {
    if (v === undefined) {
      delete base[k];
    } else {
      base[k] = v;
    }
  }
  return base;
}

describe('Startup Hardening & Centralized Environment Validation', () => {
  afterEach(() => {
    resetSchemaHealthStatusForTests();
    clearMaintenanceCache();
  });

  describe('1. JWT_SECRET validation and shared dev/test fallback', () => {
    it('uses a single shared fallback constant across jwt.ts and maintenanceMiddleware in non-production', async () => {
      const prevNodeEnv = process.env['NODE_ENV'];
      const prevJwt = process.env['JWT_SECRET'];
      const origFindFirst = prisma.platformSettings.findFirst;

      try {
        process.env['NODE_ENV'] = 'test';
        delete process.env['JWT_SECRET'];

        assert.equal(getJwtSecret(), DEV_TEST_JWT_SECRET);

        // signToken and verifyToken must use DEV_TEST_JWT_SECRET
        const token = signToken({
          userId: 'super-admin-1',
          tenantId: 'platform-tenant',
          role: 'SUPER_ADMIN',
        });
        const decoded = verifyToken(token);
        assert.equal(decoded.userId, 'super-admin-1');
        assert.equal(decoded.role, 'SUPER_ADMIN');

        // Both old split fallback constants must no longer verify tokens
        assert.throws(() => jwt.verify(token, 'jalsah-secret-key-production'));
        assert.throws(() =>
          jwt.verify(token, 'c8e6a10df3a8d9b4b0e5138241fbbfa0821c1743a6d962ef90ba3909e4d58a17')
        );

        // maintenanceMiddleware must accept the token signed with the shared fallback
        (prisma.platformSettings as any).findFirst = async () => ({
          maintenance: { enabled: true, messageAr: 'صيانة', messageEn: 'Maintenance' },
        });
        clearMaintenanceCache();

        let sentStatus = 0;
        const req: any = {
          url: '/api/v1/routers',
          method: 'GET',
          headers: { authorization: `Bearer ${token}` },
        };
        const reply: any = {
          status: (code: number) => {
            sentStatus = code;
            return { send: () => {} };
          },
        };

        await maintenanceMiddleware(req, reply);
        assert.equal(sentStatus, 0, 'SUPER_ADMIN token from jwt.ts must match maintenanceMiddleware fallback');
      } finally {
        (prisma.platformSettings as any).findFirst = origFindFirst;
        if (prevNodeEnv === undefined) delete process.env['NODE_ENV'];
        else process.env['NODE_ENV'] = prevNodeEnv;
        if (prevJwt === undefined) delete process.env['JWT_SECRET'];
        else process.env['JWT_SECRET'] = prevJwt;
      }
    });

    it('rejects missing or short (<32 chars) JWT_SECRET in production without leaking its value', () => {
      assert.throws(
        () => getJwtSecret(makeValidProdEnv({ JWT_SECRET: undefined })),
        (err: unknown) => err instanceof StartupConfigError && err.message.includes('JWT_SECRET')
      );

      const shortSecret = 'short-secret-value-123';
      assert.throws(
        () => getJwtSecret(makeValidProdEnv({ JWT_SECRET: shortSecret })),
        (err: unknown) =>
          err instanceof StartupConfigError &&
          err.message.includes('JWT_SECRET') &&
          !err.message.includes(shortSecret)
      );
    });
  });

  describe('2. Centralized production env validation (without build-time failure)', () => {
    for (const requiredVar of [
      'DATABASE_URL',
      'JWT_SECRET',
      'ENCRYPTION_MASTER_KEY',
      'SMTP_USER',
      'SMTP_APP_PASSWORD',
    ]) {
      it(`fails startup in production when ${requiredVar} is missing`, () => {
        const errors: string[] = [];
        const env = makeValidProdEnv({ [requiredVar]: undefined });
        assert.throws(
          () => validateStartupEnv({ error: (m: string) => errors.push(m) }, env),
          (err: unknown) =>
            err instanceof StartupConfigError &&
            err.missingVars.includes(requiredVar) &&
            err.message.includes(requiredVar) &&
            !err.message.includes('top-secret-db-pass') &&
            !err.message.includes('smtp-app-secret-password')
        );
        assert.equal(errors.length, 1);
      });
    }

    it('fails startup in production when ENCRYPTION_MASTER_KEY is not 64 hex chars', () => {
      const badKeys = ['abc123', 'z'.repeat(64)];
      for (const badKey of badKeys) {
        const env = makeValidProdEnv({ ENCRYPTION_MASTER_KEY: badKey });
        assert.throws(
          () => validateStartupEnv({ error: () => {} }, env),
          (err: unknown) =>
            err instanceof StartupConfigError &&
            err.invalidVars.includes('ENCRYPTION_MASTER_KEY') &&
            !err.message.includes(badKey)
        );
      }

      // getMasterKey also rejects non-hex 64-char strings cleanly
      const prevKey = process.env['ENCRYPTION_MASTER_KEY'];
      try {
        process.env['ENCRYPTION_MASTER_KEY'] = 'g'.repeat(64);
        assert.throws(() => getMasterKey(), /64 hex characters/);
      } finally {
        if (prevKey === undefined) delete process.env['ENCRYPTION_MASTER_KEY'];
        else process.env['ENCRYPTION_MASTER_KEY'] = prevKey;
      }
    });

    it('fails buildApp() immediately at startup in production if env is incomplete', async () => {
      const prevEnv = { ...process.env };
      try {
        process.env['NODE_ENV'] = 'production';
        delete process.env['JWT_SECRET'];
        await assert.rejects(
          () => buildApp(),
          (err: unknown) => err instanceof StartupConfigError && err.message.includes('JWT_SECRET')
        );
      } finally {
        for (const key of Object.keys(process.env)) {
          if (!(key in prevEnv)) delete process.env[key];
        }
        Object.assign(process.env, prevEnv);
      }
    });

    it('succeeds cleanly in production when all required variables are valid', () => {
      const warnings: string[] = [];
      const errors: string[] = [];
      const res = validateStartupEnv(
        {
          warn: (...args: any[]) => warnings.push(args.map(String).join(' ')),
          error: (...args: any[]) => errors.push(args.map(String).join(' ')),
        },
        makeValidProdEnv()
      );
      assert.deepEqual(res.activeDangerousFlags, []);
      assert.equal(warnings.length, 0);
      assert.equal(errors.length, 0);
    });
  });

  describe('3. Dangerous production flags startup warnings', () => {
    it('logs clear warnings when any dangerous flag is true in production', () => {
      const loggedWarnings: Array<{ meta: any; msg: string }> = [];
      const env = makeValidProdEnv(
        Object.fromEntries(DANGEROUS_PRODUCTION_FLAGS.map((flag) => [flag, 'true']))
      );

      const res = validateStartupEnv(
        {
          warn: (meta: any, msg: string) => loggedWarnings.push({ meta, msg }),
        },
        env
      );

      assert.deepEqual(res.activeDangerousFlags, [...DANGEROUS_PRODUCTION_FLAGS]);
      assert.equal(loggedWarnings.length, DANGEROUS_PRODUCTION_FLAGS.length);
      for (const flag of DANGEROUS_PRODUCTION_FLAGS) {
        assert.ok(
          loggedWarnings.some((w) => w.meta?.flag === flag && w.msg.includes(flag)),
          `Expected warning for ${flag}`
        );
      }
    });

    it('does not log dangerous flag warnings outside production', () => {
      const warnings: string[] = [];
      const res = validateStartupEnv(
        { warn: (m: any) => warnings.push(String(m)) },
        {
          NODE_ENV: 'development',
          ALLOW_PRIVATE_ROUTER_IPS: 'true',
          USE_MOCK_ROUTER: 'true',
        }
      );
      assert.deepEqual(res.activeDangerousFlags, []);
      assert.equal(warnings.length, 0);
    });
  });

  describe('4. ensureProductionSchema error logging and /health schema indicator', () => {
    it('logs sanitized error and exposes schema=warn on /health when verification fails', async () => {
      const errorLogs: Array<{ meta: any; msg: string }> = [];
      const leakedSecret = 'postgres://admin:supersecretpw@db.internal:5432/jalsah';

      const status = await ensureProductionSchema(
        {
          error: (meta: any, msg: string) => errorLogs.push({ meta, msg }),
        },
        {
          force: true,
          query: async () => {
            const err: any = new Error(`Connection failed to ${leakedSecret}`);
            err.code = 'ECONNREFUSED';
            throw err;
          },
        }
      );

      assert.equal(status, 'warn');
      assert.equal(getSchemaHealthStatus(), 'warn');
      assert.equal(errorLogs.length, 1);
      assert.equal(errorLogs[0].meta.errorCode, 'ECONNREFUSED');
      assert.ok(!String(errorLogs[0].meta.message).includes('supersecretpw'));
      assert.ok(String(errorLogs[0].meta.message).includes('[REDACTED]'));

      const app = await buildApp();
      try {
        const res = await app.inject({ method: 'GET', url: '/health' });
        assert.equal(res.statusCode, 200);
        const body = res.json();
        assert.equal(body.status, 'ok');
        assert.equal(body.schema, 'warn');
        assert.equal(typeof body.timestamp, 'string');
        assert.ok(!res.body.includes('supersecretpw'));
        assert.ok(!res.body.includes('ECONNREFUSED'));
      } finally {
        await app.close();
      }
    });

    it('sets schema=ok on /health when ensureProductionSchema succeeds', async () => {
      const status = await ensureProductionSchema(
        {
          info: () => {},
          error: () => {
            assert.fail('Should not log error on successful schema check');
          },
        },
        {
          force: true,
          query: async () => ({ rows: [{ tbl: 'exists', column_name: 'receiptUrl' }] }),
          seedPlans: async () => {},
        }
      );

      assert.equal(status, 'ok');
      assert.equal(getSchemaHealthStatus(), 'ok');

      const app = await buildApp();
      try {
        const res = await app.inject({ method: 'GET', url: '/health' });
        assert.equal(res.statusCode, 200);
        const body = res.json();
        assert.equal(body.status, 'ok');
        assert.equal(body.schema, 'ok');
      } finally {
        await app.close();
      }
    });
  });
});
