// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System (Jalsah)
// File: tests/presentation/LegalRoutes.test.ts
// Presentation Tests: Public Legal HTML Pages (/privacy & /delete-account)
// ============================================================================

import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { FastifyInstance } from 'fastify';
import { buildApp } from '../../src/presentation/http/server.js';

describe('Public Legal Pages (/privacy & /delete-account)', () => {
  let app: FastifyInstance;

  const originalEmail = process.env['LEGAL_CONTACT_EMAIL'];
  const originalWhatsapp = process.env['LEGAL_CONTACT_WHATSAPP'];
  const originalRetention = process.env['ARCHIVE_RETENTION_DAYS'];

  const restoreEnv = () => {
    if (originalEmail === undefined) delete process.env['LEGAL_CONTACT_EMAIL'];
    else process.env['LEGAL_CONTACT_EMAIL'] = originalEmail;

    if (originalWhatsapp === undefined) delete process.env['LEGAL_CONTACT_WHATSAPP'];
    else process.env['LEGAL_CONTACT_WHATSAPP'] = originalWhatsapp;

    if (originalRetention === undefined) delete process.env['ARCHIVE_RETENTION_DAYS'];
    else process.env['ARCHIVE_RETENTION_DAYS'] = originalRetention;
  };

  before(async () => {
    process.env['NODE_ENV'] = 'test';
    app = await buildApp();
    await app.ready();
  });

  afterEach(() => {
    restoreEnv();
  });

  after(async () => {
    restoreEnv();
    await app.close();
  });

  it('GET /privacy returns 200 HTML without auth, with security headers and bilingual toggle', async () => {
    const res = await app.inject({
      method: 'GET',
      url: '/privacy',
    });

    assert.equal(res.statusCode, 200);
    assert.match(String(res.headers['content-type']), /^text\/html;\s*charset=utf-8/i);
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.equal(res.headers['x-frame-options'], 'DENY');
    assert.ok(res.headers['referrer-policy']);
    assert.ok(res.headers['permissions-policy']);
    assert.ok(res.headers['content-security-policy']);
    assert.match(String(res.headers['content-security-policy']), /frame-ancestors 'none'/);

    const html = res.body;
    assert.match(html, /<html lang="ar" dir="rtl">/);
    assert.match(html, /id="langToggle"/);
    assert.match(html, /English/);
    assert.match(html, /Privacy Policy/);
    assert.match(html, /سياسة الخصوصية/);

    // Core data safety & backend-verified content (Arabic & English)
    assert.match(html, /AES-256-GCM/);
    assert.match(html, /deviceFingerprint/);
    assert.match(html, /AuditLog/);
    assert.match(html, /HTTPS\/TLS/);
    assert.match(html, /لا نبيع بيانات المستخدمين/);
    assert.match(html, /We do not sell, rent, or trade user data/i);
    assert.match(html, /\/delete-account/);

    // Updated OTP, MSG91 processor, USDT manual payment snapshot & honest retention disclosures
    assert.match(html, /E\.164/);
    assert.match(html, /MSG91/);
    assert.match(html, /control\.msg91\.com/);
    assert.match(html, /HMAC-SHA256/);
    assert.match(html, /5 دقائق/);
    assert.match(html, /5 minutes/);
    assert.match(html, /otp_events/);
    assert.match(html, /otp_requests/);
    assert.match(html, /otp_whatsapp_state/);
    assert.match(html, /exchangeRateSnapshot/);
    assert.match(html, /USDT/);
    assert.match(html, /trusted_devices/);
    assert.match(html, /لا توجد حالياً مهمة تنظيف مجدولة تلقائياً/);
    assert.match(html, /no automated scheduled background job/i);
  });

  it('GET /privacy?lang=en initializes page in English LTR mode', async () => {
    const res = await app.inject({
      method: 'GET',
      url: '/privacy?lang=en',
    });

    assert.equal(res.statusCode, 200);
    assert.match(res.body, /<html lang="en" dir="ltr">/);
    assert.match(res.body, /العربية/);
  });

  it('GET /delete-account returns 200 HTML without auth, with accurate archive & admin deletion flow', async () => {
    delete process.env['ARCHIVE_RETENTION_DAYS'];

    const res = await app.inject({
      method: 'GET',
      url: '/delete-account',
    });

    assert.equal(res.statusCode, 200);
    assert.match(String(res.headers['content-type']), /^text\/html;\s*charset=utf-8/i);
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.equal(res.headers['x-frame-options'], 'DENY');
    assert.ok(res.headers['content-security-policy']);

    const html = res.body;
    assert.match(html, /<html lang="ar" dir="rtl">/);
    assert.match(html, /id="langToggle"/);
    assert.match(html, /الملف الشخصي/);
    assert.match(html, /طلب حذف الحساب/);
    assert.match(html, /Request Account Deletion/);
    assert.match(html, /الأرشيف فوراً/);
    assert.match(html, /ARCHIVE_RETENTION_DAYS/);
    assert.match(html, /30 يوم/);
    assert.match(html, /30 days/);
    assert.match(html, /بإجراء إداري/);
    assert.match(html, /administrative action/i);
    assert.match(html, /ولا يتم حذف تلقائي مجدول/);
    assert.match(html, /does not perform automatic unattended background purges/i);
    assert.match(html, /otp_events/);
    assert.match(html, /otp_whatsapp_state/);
    assert.match(html, /USDT/);
  });

  it('GET /delete-account reflects custom ARCHIVE_RETENTION_DAYS env value', async () => {
    process.env['ARCHIVE_RETENTION_DAYS'] = '45';

    const res = await app.inject({
      method: 'GET',
      url: '/delete-account?lang=en',
    });

    assert.equal(res.statusCode, 200);
    assert.match(res.body, /<html lang="en" dir="ltr">/);
    assert.match(res.body, /45 days/);
    assert.match(res.body, /45 يوم/);
  });

  it('handles missing LEGAL_CONTACT_EMAIL and LEGAL_CONTACT_WHATSAPP gracefully with in-app support fallback', async () => {
    delete process.env['LEGAL_CONTACT_EMAIL'];
    delete process.env['LEGAL_CONTACT_WHATSAPP'];

    for (const url of ['/privacy', '/delete-account']) {
      const res = await app.inject({ method: 'GET', url });
      assert.equal(res.statusCode, 200);
      assert.match(res.body, /عبر الدعم داخل التطبيق/);
      assert.match(res.body, /Via in-app support/);
      assert.doesNotMatch(res.body, /undefined/);
      assert.doesNotMatch(res.body, /mailto:/);
      assert.doesNotMatch(res.body, /wa\.me/);
    }
  });

  it('renders configured LEGAL_CONTACT_EMAIL and LEGAL_CONTACT_WHATSAPP safely (with HTML escaping)', async () => {
    process.env['LEGAL_CONTACT_EMAIL'] = 'support@example.com';
    process.env['LEGAL_CONTACT_WHATSAPP'] = '+249 90 000 0000 <script>alert(1)</script>';

    for (const url of ['/privacy', '/delete-account']) {
      const res = await app.inject({ method: 'GET', url });
      assert.equal(res.statusCode, 200);
      assert.match(res.body, /mailto:support@example\.com/);
      assert.match(res.body, /https:\/\/wa\.me\/249900000000/);
      assert.doesNotMatch(res.body, /<script>alert\(1\)<\/script>/);
      assert.match(res.body, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
    }
  });

  it('configures Vercel rewrites for /privacy and /delete-account without static public/ shadowing', () => {
    const repoRoot = process.cwd();
    const vercelJsonPath = path.join(repoRoot, 'vercel.json');
    const vercelConfig = JSON.parse(fs.readFileSync(vercelJsonPath, 'utf8'));

    assert.ok(Array.isArray(vercelConfig.rewrites));
    const hasPrivacy = vercelConfig.rewrites.some(
      (r: any) => r.source === '/privacy' && r.destination === '/api/index'
    );
    const hasDeleteAccount = vercelConfig.rewrites.some(
      (r: any) => r.source === '/delete-account' && r.destination === '/api/index'
    );

    assert.equal(hasPrivacy, true, 'vercel.json must rewrite /privacy to /api/index');
    assert.equal(hasDeleteAccount, true, 'vercel.json must rewrite /delete-account to /api/index');

    // Ensure no static public/privacy or public/delete-account files shadow Fastify routes
    assert.equal(fs.existsSync(path.join(repoRoot, 'public', 'privacy')), false);
    assert.equal(fs.existsSync(path.join(repoRoot, 'public', 'privacy.html')), false);
    assert.equal(fs.existsSync(path.join(repoRoot, 'public', 'delete-account')), false);
    assert.equal(fs.existsSync(path.join(repoRoot, 'public', 'delete-account.html')), false);
  });
});
