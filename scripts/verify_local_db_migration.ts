// ============================================================================
// Script: scripts/verify_local_db_migration.ts
// Verification of Backend Endpoints (settings/public, login, admin/settings)
// on Local PostgreSQL Database BEFORE and AFTER applying SQL Migration
// ============================================================================

import assert from 'node:assert/strict';
import { buildApp } from '../src/presentation/http/server.js';
import { pgPool, prisma } from '../src/infrastructure/database/prisma.js';
import { signToken } from '../src/infrastructure/security/jwt.js';
import { hashPassword } from '../src/infrastructure/security/password.js';
import { clearMaintenanceCache } from '../src/presentation/http/middlewares/maintenanceMiddleware.js';

async function main() {
  console.log('--- STARTING LOCAL DB MIGRATION TEST ---');
  const app = await buildApp();

  // 1. SETUP TEST USERS & TENANTS IN LOCAL DB
  console.log('[Setup] Preparing test tenant and users in local DB...');
  const testTenantId = 'test-local-tenant-' + Date.now();
  await pgPool.query(`
    INSERT INTO "tenants" ("id", "name", "slug", "subscriptionStatus", "approvalStatus", "maxRoutersLimit", "createdAt", "updatedAt")
    VALUES ($1, 'Local Test Network', $2, 'ACTIVE', 'APPROVED', 10, NOW(), NOW())
    ON CONFLICT ("id") DO NOTHING;
  `, [testTenantId, 'slug-' + Date.now()]);

  const regularUserId = 'test-reg-user-' + Date.now();
  const superAdminUserId = 'test-super-user-' + Date.now();
  const passHash = await hashPassword('LocalPass123!');

  await pgPool.query(`
    INSERT INTO "users" ("id", "tenantId", "username", "email", "passwordHash", "fullName", "role", "status", "createdAt", "updatedAt")
    VALUES 
      ($1, $2, $3, $4, $5, 'Regular User', 'TENANT_ADMIN', 'ACTIVE', NOW(), NOW()),
      ($6, $2, $7, $8, $5, 'Super Admin', 'SUPER_ADMIN', 'ACTIVE', NOW(), NOW())
    ON CONFLICT ("id") DO NOTHING;
  `, [
    regularUserId, testTenantId, 'reg_' + Date.now(), 'reg_' + Date.now() + '@local.net', passHash,
    superAdminUserId, 'super_' + Date.now(), 'super_' + Date.now() + '@local.net'
  ]);

  const regUserRow = (await pgPool.query('SELECT username FROM users WHERE id = $1', [regularUserId])).rows[0];
  const superUserRow = (await pgPool.query('SELECT username FROM users WHERE id = $1', [superAdminUserId])).rows[0];

  const superAdminToken = signToken({
    userId: superAdminUserId,
    tenantId: testTenantId,
    role: 'SUPER_ADMIN',
  });

  // --------------------------------------------------------------------------
  // STAGE 1: BEFORE APPLYING SQL MIGRATION
  // --------------------------------------------------------------------------
  console.log('\n=== STAGE 1: Testing Endpoints BEFORE SQL Migration ===');

  // Verify columns do NOT exist initially (or drop them if previously present for clean baseline)
  await pgPool.query(`
    ALTER TABLE "public"."platform_settings"
      DROP COLUMN IF EXISTS "maintenance",
      DROP COLUMN IF EXISTS "update";
  `);

  const colCheckBefore = await pgPool.query(`
    SELECT column_name FROM information_schema.columns 
    WHERE table_name = 'platform_settings' AND column_name IN ('maintenance', 'update');
  `);
  console.log(`[Before SQL] Existing columns count: ${colCheckBefore.rowCount} (Expected: 0)`);
  assert.equal(colCheckBefore.rowCount, 0, 'Columns should not exist before SQL application');

  // Test 1a: GET /api/v1/settings/public
  clearMaintenanceCache();
  const resSettingsBefore = await app.inject({
    method: 'GET',
    url: '/api/v1/settings/public',
  });
  console.log(`[Before SQL] GET /settings/public status: ${resSettingsBefore.statusCode}`);
  assert.equal(resSettingsBefore.statusCode, 200);
  const jsonSettingsBefore = resSettingsBefore.json();
  assert.equal(jsonSettingsBefore.data.maintenance.enabled, false);
  assert.equal(jsonSettingsBefore.data.update.latestVersionCode, 1);

  // Test 1b: POST /api/v1/auth/login (Regular User & Super Admin)
  const resLoginBefore = await app.inject({
    method: 'POST',
    url: '/api/v1/auth/login',
    payload: {
      identifier: regUserRow.username,
      password: 'LocalPass123!',
    },
  });
  console.log(`[Before SQL] POST /auth/login (Regular user) status: ${resLoginBefore.statusCode}`);
  assert.equal(resLoginBefore.statusCode, 200);

  // Test 1c: PATCH /api/v1/admin/settings
  const resAdminSettingsBefore = await app.inject({
    method: 'PATCH',
    url: '/api/v1/admin/settings',
    headers: {
      authorization: `Bearer ${superAdminToken}`,
    },
    payload: {
      appName: 'Jalsah Local Test',
    },
  });
  console.log(`[Before SQL] PATCH /admin/settings status: ${resAdminSettingsBefore.statusCode}`, resAdminSettingsBefore.json());
  assert.equal(resAdminSettingsBefore.statusCode, 200);

  console.log('✓ Stage 1 Passed: All 3 endpoints function smoothly BEFORE SQL migration.');

  // --------------------------------------------------------------------------
  // STAGE 2: APPLY SQL MIGRATION
  // --------------------------------------------------------------------------
  console.log('\n=== STAGE 2: Applying SQL Migration on Local Database ===');
  const migrationSql = `
    ALTER TABLE "public"."platform_settings"
      ADD COLUMN IF NOT EXISTS "maintenance" JSONB,
      ADD COLUMN IF NOT EXISTS "update" JSONB;
  `;
  await pgPool.query(migrationSql);

  const colCheckAfter = await pgPool.query(`
    SELECT column_name, data_type FROM information_schema.columns 
    WHERE table_name = 'platform_settings' AND column_name IN ('maintenance', 'update');
  `);
  console.log(`[After SQL] Columns created:`, colCheckAfter.rows);
  assert.equal(colCheckAfter.rowCount, 2, 'Both columns must now exist');

  // --------------------------------------------------------------------------
  // STAGE 3: AFTER APPLYING SQL MIGRATION
  // --------------------------------------------------------------------------
  console.log('\n=== STAGE 3: Testing Endpoints AFTER SQL Migration ===');

  // Test 3a: PATCH /api/v1/admin/settings to activate maintenance
  const resAdminSettingsAfter = await app.inject({
    method: 'PATCH',
    url: '/api/v1/admin/settings',
    headers: {
      authorization: `Bearer ${superAdminToken}`,
    },
    payload: {
      maintenance: {
        enabled: true,
        messageAr: 'نظام جلسة المحلي تحت الصيانة',
        expectedEndAt: '2026-11-28T00:00:00Z',
      },
      update: {
        latestVersionCode: 5,
        minVersionCode: 2,
        updateUrl: 'https://jalsah.sd/download/app.apk',
      },
    },
  });
  console.log(`[After SQL] PATCH /admin/settings (Enabling maintenance) status: ${resAdminSettingsAfter.statusCode}`);
  assert.equal(resAdminSettingsAfter.statusCode, 200);

  // Test 3b: GET /api/v1/settings/public
  const resSettingsAfter = await app.inject({
    method: 'GET',
    url: '/api/v1/settings/public',
  });
  console.log(`[After SQL] GET /settings/public status: ${resSettingsAfter.statusCode}`);
  assert.equal(resSettingsAfter.statusCode, 200);
  const jsonSettingsAfter = resSettingsAfter.json();
  assert.equal(jsonSettingsAfter.data.maintenance.enabled, true);
  assert.equal(jsonSettingsAfter.data.maintenance.messageAr, 'نظام جلسة المحلي تحت الصيانة');
  assert.equal(jsonSettingsAfter.data.update.latestVersionCode, 5);

  // Test 3c: POST /api/v1/auth/login under Maintenance:
  // 1. Regular user with CORRECT password -> 503 MAINTENANCE
  const resRegLogin = await app.inject({
    method: 'POST',
    url: '/api/v1/auth/login',
    payload: {
      identifier: regUserRow.username,
      password: 'LocalPass123!',
    },
  });
  console.log(`[After SQL] Regular user login during maintenance: ${resRegLogin.statusCode} (Expected: 503)`);
  assert.equal(resRegLogin.statusCode, 503);
  assert.equal(resRegLogin.json().errorCode, 'MAINTENANCE');
  assert.equal(resRegLogin.json().messageAr, 'نظام جلسة المحلي تحت الصيانة');

  // 2. Regular user with WRONG password -> 401 INVALID_CREDENTIALS
  const resRegWrong = await app.inject({
    method: 'POST',
    url: '/api/v1/auth/login',
    payload: {
      identifier: regUserRow.username,
      password: 'WrongPassword!',
    },
  });
  console.log(`[After SQL] Regular user wrong password: ${resRegWrong.statusCode} (Expected: 401)`);
  assert.equal(resRegWrong.statusCode, 401);
  assert.equal(resRegWrong.json().errorCode, 'INVALID_CREDENTIALS');

  // 3. Super admin with WRONG password -> 401 INVALID_CREDENTIALS
  const resSuperWrong = await app.inject({
    method: 'POST',
    url: '/api/v1/auth/login',
    payload: {
      identifier: superUserRow.username,
      password: 'WrongPassword!',
    },
  });
  console.log(`[After SQL] Super Admin wrong password: ${resSuperWrong.statusCode} (Expected: 401)`);
  assert.equal(resSuperWrong.statusCode, 401);
  assert.equal(resSuperWrong.json().errorCode, 'INVALID_CREDENTIALS');

  // 4. Non-existent user -> 401 INVALID_CREDENTIALS
  const resNonExistent = await app.inject({
    method: 'POST',
    url: '/api/v1/auth/login',
    payload: {
      identifier: 'ghost_user_' + Date.now(),
      password: 'WrongPassword!',
    },
  });
  console.log(`[After SQL] Non-existent user: ${resNonExistent.statusCode} (Expected: 401)`);
  assert.equal(resNonExistent.statusCode, 401);
  assert.equal(resNonExistent.json().errorCode, 'INVALID_CREDENTIALS');

  // Verify all 3 wrong/non-existent returns are identical
  assert.deepEqual(resRegWrong.json(), resSuperWrong.json());
  assert.deepEqual(resSuperWrong.json(), resNonExistent.json());
  console.log('✓ Anti-enumeration verified: Non-existent, SuperAdmin wrong pass, and Regular wrong pass return identical 401.');

  // 5. Super admin with CORRECT password -> 200 OK (bypasses maintenance!)
  const resSuperCorrect = await app.inject({
    method: 'POST',
    url: '/api/v1/auth/login',
    payload: {
      identifier: superUserRow.username,
      password: 'LocalPass123!',
    },
  });
  console.log(`[After SQL] Super Admin correct password during maintenance: ${resSuperCorrect.statusCode} (Expected: 200)`);
  assert.equal(resSuperCorrect.statusCode, 200);
  assert.ok(resSuperCorrect.json().data.token || resSuperCorrect.json().data.tempToken);

  // Clean up: turn off maintenance
  await app.inject({
    method: 'PATCH',
    url: '/api/v1/admin/settings',
    headers: { authorization: `Bearer ${superAdminToken}` },
    payload: { maintenance: { enabled: false } },
  });

  // Verify regular user can log in again
  const resRegAfterRestore = await app.inject({
    method: 'POST',
    url: '/api/v1/auth/login',
    payload: {
      identifier: regUserRow.username,
      password: 'LocalPass123!',
    },
  });
  assert.equal(resRegAfterRestore.statusCode, 200);

  // Clean test records
  await pgPool.query('DELETE FROM users WHERE id IN ($1, $2)', [regularUserId, superAdminUserId]);
  await pgPool.query('DELETE FROM tenants WHERE id = $1', [testTenantId]);

  console.log('\n🎉 ALL LOCAL DB BEFORE & AFTER MIGRATION TESTS PASSED SUCCESSFULLY!');
  process.exit(0);
}

main().catch((err) => {
  console.error('Fatal verification error:', err);
  process.exit(1);
});
