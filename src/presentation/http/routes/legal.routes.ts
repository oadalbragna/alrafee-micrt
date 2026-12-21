// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System (Jalsah)
// File: src/presentation/http/routes/legal.routes.ts
// Presentation Routes: Public Legal Pages (/privacy & /delete-account)
// ============================================================================

import crypto from 'node:crypto';
import { FastifyInstance, FastifyPluginAsync, FastifyReply, FastifyRequest } from 'fastify';

type SupportedLang = 'ar' | 'en';

interface LegalConfig {
  contactEmail: string | null;
  contactWhatsapp: string | null;
  whatsappUrl: string | null;
  retentionDays: number;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeEmail(raw?: string): string | null {
  const trimmed = raw?.trim();
  if (!trimmed) return null;
  if (/^[^\s<>'"\\]+@[^\s<>'"\\]+\.[^\s<>'"\\]+$/.test(trimmed)) {
    return trimmed;
  }
  return null;
}

function sanitizeWhatsapp(raw?: string): { display: string; url: string | null } | null {
  const trimmed = raw?.trim();
  if (!trimmed) return null;
  const digits = trimmed.replace(/[^\d]/g, '');
  const url = digits.length >= 7 && digits.length <= 16 ? `https://wa.me/${digits}` : null;
  return { display: trimmed, url };
}

function getArchiveRetentionDays(): number {
  const raw = process.env['ARCHIVE_RETENTION_DAYS'];
  if (raw === undefined || raw.trim() === '') return 30;
  const parsed = Number(raw);
  if (Number.isNaN(parsed) || parsed < 0 || !Number.isFinite(parsed)) {
    return 30;
  }
  return Math.floor(parsed);
}

function getLegalConfig(): LegalConfig {
  const email = sanitizeEmail(process.env['LEGAL_CONTACT_EMAIL']);
  const whatsapp = sanitizeWhatsapp(process.env['LEGAL_CONTACT_WHATSAPP']);
  return {
    contactEmail: email,
    contactWhatsapp: whatsapp?.display ?? null,
    whatsappUrl: whatsapp?.url ?? null,
    retentionDays: getArchiveRetentionDays(),
  };
}

function resolveInitialLang(request: FastifyRequest): SupportedLang {
  const query = request.query as Record<string, unknown> | undefined;
  const langParam = typeof query?.['lang'] === 'string' ? query['lang'].toLowerCase() : '';
  return langParam === 'en' ? 'en' : 'ar';
}

function sendHtmlPage(reply: FastifyReply, html: string, nonce: string): FastifyReply {
  const csp = [
    "default-src 'none'",
    `style-src 'nonce-${nonce}'`,
    `script-src 'nonce-${nonce}'`,
    "img-src 'self' data:",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join('; ');

  return reply
    .status(200)
    .header('Content-Type', 'text/html; charset=utf-8')
    .header('X-Content-Type-Options', 'nosniff')
    .header('X-Frame-Options', 'DENY')
    .header('Referrer-Policy', 'strict-origin-when-cross-origin')
    .header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
    .header('Cache-Control', 'no-store, max-age=0')
    .header('Content-Security-Policy', csp)
    .send(html);
}

function renderContactItems(config: LegalConfig, lang: SupportedLang): string {
  const items: string[] = [];

  if (config.contactEmail) {
    const safeEmail = escapeHtml(config.contactEmail);
    const label = lang === 'ar' ? 'البريد الإلكتروني:' : 'Email:';
    items.push(
      `<li><strong>${label}</strong> <a href="mailto:${safeEmail}" class="contact-link">${safeEmail}</a></li>`
    );
  }

  if (config.contactWhatsapp) {
    const safePhone = escapeHtml(config.contactWhatsapp);
    const label = lang === 'ar' ? 'واتساب الدعم:' : 'WhatsApp Support:';
    if (config.whatsappUrl) {
      const safeUrl = escapeHtml(config.whatsappUrl);
      items.push(
        `<li><strong>${label}</strong> <a href="${safeUrl}" target="_blank" rel="noopener noreferrer" class="contact-link" dir="ltr">${safePhone}</a></li>`
      );
    } else {
      items.push(
        `<li><strong>${label}</strong> <span dir="ltr">${safePhone}</span></li>`
      );
    }
  }

  if (items.length === 0) {
    return lang === 'ar'
      ? `<li><strong>قناة التواصل المتاحة:</strong> عبر الدعم داخل التطبيق</li>`
      : `<li><strong>Available Support Channel:</strong> Via in-app support</li>`;
  }

  const inAppHint =
    lang === 'ar'
      ? '<li><strong>داخل التطبيق:</strong> عبر الدعم داخل التطبيق</li>'
      : '<li><strong>In-App:</strong> Via in-app support</li>';
  items.push(inAppHint);

  return items.join('\n');
}

interface DocumentOptions {
  initialLang: SupportedLang;
  nonce: string;
  titleAr: string;
  titleEn: string;
  activePath: '/privacy' | '/delete-account';
  bodyAr: string;
  bodyEn: string;
}

function buildLegalDocument(opts: DocumentOptions): string {
  const isEn = opts.initialLang === 'en';
  const dir = isEn ? 'ltr' : 'rtl';
  const title = isEn ? opts.titleEn : opts.titleAr;
  const toggleText = isEn ? 'العربية' : 'English';
  const arHiddenClass = isEn ? ' is-hidden' : '';
  const enHiddenClass = isEn ? '' : ' is-hidden';

  return `<!DOCTYPE html>
<html lang="${opts.initialLang}" dir="${dir}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="robots" content="index, follow">
  <title>${escapeHtml(title)}</title>
  <style nonce="${opts.nonce}">
    :root {
      --bg: #f1f5f9;
      --surface: #ffffff;
      --surface-alt: #f8fafc;
      --text: #0f172a;
      --text-muted: #475569;
      --border: #e2e8f0;
      --primary: #0f2942;
      --primary-accent: #1d4ed8;
      --accent-soft: #eff6ff;
      --warn-bg: #fffbeb;
      --warn-border: #f59e0b;
      --warn-text: #92400e;
      --good-bg: #ecfdf5;
      --good-border: #10b981;
      --good-text: #065f46;
      --shadow: 0 10px 30px rgba(15, 23, 42, 0.06);
      --radius: 16px;
    }

    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      padding: 0;
      background-color: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Tahoma, Arial, sans-serif;
      line-height: 1.75;
      -webkit-font-smoothing: antialiased;
    }

    .topbar {
      background: linear-gradient(135deg, #0b192c 0%, #1e3e62 100%);
      color: #ffffff;
      padding: 18px 20px;
      border-bottom: 3px solid #eab308;
    }

    .topbar-inner {
      max-width: 900px;
      margin: 0 auto;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }

    .brand {
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    .brand-title {
      font-size: 1.2rem;
      font-weight: 800;
      letter-spacing: 0.3px;
      color: #facc15;
    }

    .brand-sub {
      font-size: 0.85rem;
      color: #cbd5e1;
    }

    .topbar-actions {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }

    .nav-link {
      color: #e2e8f0;
      text-decoration: none;
      font-size: 0.88rem;
      padding: 6px 12px;
      border-radius: 8px;
      border: 1px solid rgba(255, 255, 255, 0.18);
      transition: background-color 0.15s ease;
    }

    .nav-link:hover,
    .nav-link.active {
      background: rgba(255, 255, 255, 0.15);
      color: #ffffff;
    }

    .lang-btn {
      background: #facc15;
      color: #0b192c;
      border: none;
      border-radius: 8px;
      padding: 8px 16px;
      font-weight: 700;
      font-size: 0.9rem;
      cursor: pointer;
      transition: transform 0.1s ease, opacity 0.15s ease;
    }

    .lang-btn:hover {
      opacity: 0.92;
    }

    .lang-btn:active {
      transform: scale(0.98);
    }

    .container {
      max-width: 900px;
      margin: 24px auto 40px;
      padding: 0 16px;
    }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      box-shadow: var(--shadow);
      padding: 28px;
    }

    h1 {
      margin: 0 0 8px;
      font-size: 1.65rem;
      line-height: 1.35;
      color: var(--primary);
    }

    .lead {
      margin: 0 0 22px;
      color: var(--text-muted);
      font-size: 0.98rem;
    }

    .badges {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 24px;
    }

    .badge {
      display: inline-block;
      font-size: 0.8rem;
      font-weight: 700;
      padding: 4px 12px;
      border-radius: 999px;
      background: var(--accent-soft);
      color: var(--primary-accent);
      border: 1px solid #bfdbfe;
    }

    section {
      margin-top: 24px;
      padding-top: 20px;
      border-top: 1px solid var(--border);
    }

    h2 {
      margin: 0 0 10px;
      font-size: 1.18rem;
      color: var(--primary);
    }

    h3 {
      margin: 14px 0 6px;
      font-size: 1rem;
      color: #1e293b;
    }

    p {
      margin: 0 0 12px;
      color: #334155;
    }

    ul, ol {
      margin: 8px 0 14px;
      padding-inline-start: 22px;
      color: #334155;
    }

    li {
      margin-bottom: 8px;
    }

    .callout {
      padding: 14px 16px;
      border-radius: 12px;
      margin: 14px 0;
      font-size: 0.94rem;
    }

    .callout-info {
      background: var(--accent-soft);
      border-inline-start: 4px solid var(--primary-accent);
      color: #1e3a8a;
    }

    .callout-good {
      background: var(--good-bg);
      border-inline-start: 4px solid var(--good-border);
      color: var(--good-text);
    }

    .callout-warn {
      background: var(--warn-bg);
      border-inline-start: 4px solid var(--warn-border);
      color: var(--warn-text);
    }

    .grid-2 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 14px;
      margin-top: 12px;
    }

    .mini-card {
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
    }

    .mini-card h3 {
      margin-top: 0;
    }

    .contact-link {
      color: var(--primary-accent);
      font-weight: 700;
      text-decoration: none;
      word-break: break-word;
    }

    .contact-link:hover {
      text-decoration: underline;
    }

    .footer {
      text-align: center;
      margin-top: 24px;
      color: var(--text-muted);
      font-size: 0.85rem;
    }

    .footer a {
      color: var(--primary-accent);
      text-decoration: none;
      margin: 0 8px;
    }

    .footer a:hover {
      text-decoration: underline;
    }

    .is-hidden {
      display: none !important;
    }

    @media (max-width: 600px) {
      .card {
        padding: 20px 16px;
      }

      h1 {
        font-size: 1.38rem;
      }

      .topbar {
        padding: 14px 16px;
      }
    }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">
        <span class="brand-title">جلسة | Jalsah</span>
        <span class="brand-sub" data-lang="ar"${arHiddenClass ? ' hidden' : ''}>منصة إدارة شبكات مايكروتك وكروت الهوتسبوت</span>
        <span class="brand-sub" data-lang="en"${enHiddenClass ? ' hidden' : ''}>MikroTik Network &amp; HotSpot Card Management Platform</span>
      </div>
      <div class="topbar-actions">
        <a href="/privacy" class="nav-link${opts.activePath === '/privacy' ? ' active' : ''}" data-lang="ar"${arHiddenClass ? ' hidden' : ''}>سياسة الخصوصية</a>
        <a href="/privacy?lang=en" class="nav-link${opts.activePath === '/privacy' ? ' active' : ''}" data-lang="en"${enHiddenClass ? ' hidden' : ''}>Privacy Policy</a>
        <a href="/delete-account" class="nav-link${opts.activePath === '/delete-account' ? ' active' : ''}" data-lang="ar"${arHiddenClass ? ' hidden' : ''}>حذف الحساب</a>
        <a href="/delete-account?lang=en" class="nav-link${opts.activePath === '/delete-account' ? ' active' : ''}" data-lang="en"${enHiddenClass ? ' hidden' : ''}>Delete Account</a>
        <button id="langToggle" type="button" class="lang-btn" aria-label="Switch language">${escapeHtml(toggleText)}</button>
      </div>
    </div>
  </header>

  <main class="container">
    <article class="card">
      <div id="content-ar" class="${arHiddenClass.trim()}" data-lang-panel="ar">
        ${opts.bodyAr}
      </div>
      <div id="content-en" class="${enHiddenClass.trim()}" data-lang-panel="en">
        ${opts.bodyEn}
      </div>
    </article>

    <footer class="footer">
      <div data-lang="ar"${arHiddenClass ? ' hidden' : ''}>
        <span>منصة جلسة (Jalsah) — إدارة شبكات مايكروتك</span>
        · <a href="/privacy">سياسة الخصوصية</a>
        · <a href="/delete-account">حذف الحساب</a>
      </div>
      <div data-lang="en"${enHiddenClass ? ' hidden' : ''}>
        <span>Jalsah Platform — MikroTik Network Management</span>
        · <a href="/privacy?lang=en">Privacy Policy</a>
        · <a href="/delete-account?lang=en">Delete Account</a>
      </div>
    </footer>
  </main>

  <script nonce="${opts.nonce}">
    (function () {
      var currentLang = ${JSON.stringify(opts.initialLang)};
      var titles = {
        ar: ${JSON.stringify(opts.titleAr)},
        en: ${JSON.stringify(opts.titleEn)}
      };
      var toggleBtn = document.getElementById('langToggle');
      var panelAr = document.getElementById('content-ar');
      var panelEn = document.getElementById('content-en');

      function applyLang(lang) {
        currentLang = lang === 'en' ? 'en' : 'ar';
        document.documentElement.lang = currentLang;
        document.documentElement.dir = currentLang === 'en' ? 'ltr' : 'rtl';
        document.title = titles[currentLang];

        if (panelAr && panelEn) {
          if (currentLang === 'ar') {
            panelAr.classList.remove('is-hidden');
            panelEn.classList.add('is-hidden');
          } else {
            panelEn.classList.remove('is-hidden');
            panelAr.classList.add('is-hidden');
          }
        }

        var langNodes = document.querySelectorAll('[data-lang]');
        for (var i = 0; i < langNodes.length; i++) {
          var node = langNodes[i];
          if (node.getAttribute('data-lang') === currentLang) {
            node.removeAttribute('hidden');
          } else {
            node.setAttribute('hidden', '');
          }
        }

        if (toggleBtn) {
          toggleBtn.textContent = currentLang === 'ar' ? 'English' : 'العربية';
        }
      }

      if (toggleBtn) {
        toggleBtn.addEventListener('click', function () {
          applyLang(currentLang === 'ar' ? 'en' : 'ar');
        });
      }

      applyLang(currentLang);
    })();
  </script>
</body>
</html>`;
}

function renderPrivacyHtml(initialLang: SupportedLang, nonce: string): string {
  const config = getLegalConfig();
  const contactAr = renderContactItems(config, 'ar');
  const contactEn = renderContactItems(config, 'en');

  const bodyAr = `
    <h1>سياسة الخصوصية — تطبيق ومنصة جلسة (Jalsah)</h1>
    <p class="lead">توضح هذه السياسة البيانات التي يجمعها تطبيق جلسة (<code>com.softzone.jalsah</code>) وخادمه الخلفي، وكيفية استخدامها وحمايتها، وحقوقك الكاملة في التحكم ببياناتك.</p>
    <div class="badges">
      <span class="badge">لا بيع للبيانات</span>
      <span class="badge">لا إعلانات ولا SDKs تتبّع</span>
      <span class="badge">تشفير HTTPS/TLS</span>
      <span class="badge">كلمات مرور الراوتر AES-256-GCM</span>
    </div>

    <section>
      <h2>1. البيانات التي نجمعها</h2>
      <p>يجمع التطبيق البيانات الضرورية فقط لتشغيل حسابك وإدارة شبكات مايكروتك وكروت الهوتسبوت:</p>
      <ul>
        <li><strong>بيانات الهوية والحساب ورقم الهاتف:</strong> الاسم الكامل واسم الشبكة/المؤسسة، واسم المستخدم، والبريد الإلكتروني (مطلوب لتسجيل الشبكة واستعادة كلمة المرور والتحقق برمز OTP)، ورقم الهاتف بصيغة <code>E.164</code> (اختياري افتراضياً عند التسجيل أو إلزامي عند تفعيل متغير <code>REQUIRE_PHONE_ON_REGISTER</code>، ويمكن توثيقه من الملف الشخصي) وذلك لأغراض <strong>توثيق الحساب واستعادة كلمة المرور وحماية الأجهزة الجديدة والتواصل مع الدعم</strong>.</li>
        <li><strong>المعرّفات والأدوار:</strong> معرّف المستخدم (<code>userId</code>)، ومعرّف الشبكة/المستأجر (<code>tenantId</code>)، والدور الوظيفي لعزل بيانات كل شبكة وتطبيق الصلاحيات.</li>
        <li><strong>بيانات الجهاز الموثوق وبصمته الأمنية (<code>trusted_devices</code>):</strong> معرّف أمان يولّده التطبيق محلياً (<code>deviceFingerprint</code>) ووصف نظام التشغيل (<code>deviceLabel</code>) وتاريخ آخر استخدام (<code>lastUsedAt</code>) للتحقق من الأجهزة الجديدة وحماية الحساب عبر رمز تحقق OTP. <strong>لا نجمع</strong> معرّف إعلانات Google (AAID) أو رقم IMEI أو الرقم التسلسلي للعتاد أو عنوان MAC لتتبع المستخدم.</li>
        <li><strong>رموز التحقق (OTP) وسجلات الحماية:</strong> تُخزَّن رموز البريد والهاتف بصيغة <strong>مجزّأة غير قابلة للاسترجاع (HMAC-SHA256 مع salt</strong> وتوافق مؤقت مع bcrypt للرموز القديمة) وتُبطَل فور نجاح التحقق أو تنتهي صلاحيتها تلقائياً خلال <strong>5 دقائق</strong>. كما يُسجِّل الخادم أحداث الأمان في <code>otp_events</code> <strong>بوجهة مقنّعة فقط (آخر 3 أرقام من الهاتف دون حفظ أي رمز أو رقم كامل)</strong> مع عنوان IP والغرض والقناة والنتيجة، ويتابع الطلبات وحالة قيود الواتساب في <code>otp_requests</code> و<code>otp_whatsapp_state</code> وعدادات يومية مجمّعة بلا بيانات شخصية في <code>otp_daily_quotas</code>.</li>
        <li><strong>الصور وبيانات الاشتراك والدفع اليدوي (<code>subscription_requests</code>):</strong> صورة الملف الشخصي الاختيارية (تُرفع بطلب المستخدم)، وعند طلب تفعيل الاشتراك يدوياً (بالجنيه السوداني SDG أو عبر تحويل يدوي بـ USDT) تُحفظ صورة إشعار التحويل (<code>receiptUrl</code>) واسم المُرسل ورقم المرجع والملاحظات و<strong>لقطة التسعير وسعر الصرف</strong> (<code>priceSnapshot</code>، <code>currencySnapshot</code>، <code>basePriceUsdt</code>، <code>exchangeRateSnapshot</code>، <code>paidCurrency</code>، <code>snapshotExpiresAt</code>). لا يعالج التطبيق بطاقات ائتمان ولا بوابات دفع تلقائية.</li>
        <li><strong>بيانات اعتماد أجهزة الراوتر:</strong> اسم المستخدم وكلمة المرور وعنوان الاتصال بالراوتر. تُحفظ محلياً في تخزين مشفّر على الجهاز، وعند مزامنتها مع الخادم تُحفظ في جدول معزول وتُشفَّر كلمات مرور الراوتر على الخادم بخوارزمية <strong>AES-256-GCM</strong> بمفتاح تشفير خارجي، بينما تُحفظ كلمات مرور حساب المستخدم وأكواد التحقق مُجزّأة (Hashed).</li>
        <li><strong>سجلات التدقيق الأمني والتشغيلي (<code>AuditLog</code>):</strong> سجلات العمليات الحساسة (مثل تسجيل الدخول والخروج، إنشاء الدفعات، المبيعات، وتعديلات الإعدادات) متضمّنة معرّف المستخدم والراوتر وعنوان IP ووكيل المستخدم والوقت، إضافة إلى وقت وعنوان آخر تسجيل دخول.</li>
      </ul>
    </section>

    <section>
      <h2>2. الغرض من جمع البيانات</h2>
      <ul>
        <li>تشغيل وظائف التطبيق الأساسية: إدارة الراوترات، والباقات، ودفعات كروت الهوتسبوت، والمبيعات، وتقارير الشبكة مع عزل تام بين الشبكات (Multi-Tenant Isolation).</li>
        <li>المصادقة وإدارة الحسابات والصلاحيات، وإرسال رموز التحقق (OTP) لاستعادة كلمة المرور أو توثيق الأجهزة الجديدة.</li>
        <li>التحقق اليدوي من طلبات تفعيل الاشتراكات وإيصالات التحويل المقدمة من المستخدم.</li>
        <li>تعزيز الأمان ومنع الاحتيال ومراجعة العمليات عبر سجلات التدقيق.</li>
      </ul>
    </section>

    <section>
      <h2>3. عدم بيع البيانات والإعلانات والأطراف الثالثة</h2>
      <div class="callout callout-good">
        <strong>التزام صريح:</strong> لا نبيع بيانات المستخدمين ولا نؤجرها ولا نتاجر بها لأي جهة كانت. كما يخلو التطبيق تماماً من شبكات الإعلانات، وحزم التتبع التسويقي، ومكتبات التحليلات أو تتبع الأعطال التابعة لأطراف ثالثة.
      </div>
      <p>تصنيف الخدمات التقنية المستخدمة فعلياً في البنية التحتية للتطبيق:</p>
      <ul>
        <li><strong>الاستضافة وقواعد البيانات السحابية:</strong> يُشغَّل الخادم الخلفي عبر بيئة استضافة سحابية وقاعدة بيانات PostgreSQL لحفظ بيانات الحسابات والشبكات بأمان.</li>
        <li><strong>خدمة البريد الإلكتروني (SMTP):</strong> تُستخدم لإرسال رموز التحقق الأمنية (OTP) عبر البريد الإلكتروني (القناة الافتراضية) ورسائل الترحيب عند التسجيل.</li>
        <li><strong>مزوّد التحقق عبر واتساب — MSG91 (طرف ثالث معالِج للخدمة):</strong> يُستخدم <strong>فقط عند تفعيل قناة الواتساب من إدارة المنصة</strong> (<code>WHATSAPP</code> أو <code>USER_CHOICE</code>) وباستدعاء مباشر من الخادم الخلفي فقط إلى <code>control.msg91.com</code> (لا يتضمن التطبيق أي SDK أو مفاتيح لـ MSG91). تقتصر البيانات المُرسلة إلى MSG91 على <strong>رقم الهاتف ورمز/طلب التحقق</strong> لإيصال الرمز والتحقق منه فقط.</li>
        <li><strong>اتصالات الراوتر والروابط اليدوية:</strong> يتصل التطبيق بأجهزة MikroTik الخاصة بمدير الشبكة بناءً على إعداده، ولا يفتح روابط خارجية (مثل واتساب الدعم أو مشاركة ملف PDF/HTML) إلا بنقرة صريحة من المستخدم.</li>
      </ul>
    </section>

    <section>
      <h2>4. التشفير أثناء النقل والتخزين</h2>
      <ul>
        <li><strong>أثناء النقل (In Transit):</strong> جميع اتصالات التطبيق بالخادم السحابي تُفرض حصراً عبر <strong>HTTPS/TLS</strong> (مع تعطيل الاتصال غير المشفر للخادم السحابي في إعدادات أمان الشبكة على أندرويد).</li>
        <li><strong>ملاحظة الشبكة المحلية (LAN):</strong> عند اختيار مدير الشبكة الاتصال المباشر براوتر MikroTik داخل شبكته المحلية الخاصة عبر HTTP أو المنفذ المحلي (80 / 8728)، يتم ذلك ضمن شبكته المحلية فقط، مع دعم الاتصال المشفر (SSL 8729 / HTTPS / SSH Tunnel) متى ما فعّله المدير على الراوتر.</li>
        <li><strong>أثناء التخزين:</strong> تُشفَّر كلمات مرور الراوترات على الخادم باستخدام <strong>AES-256-GCM</strong>، وتُخزَّن كلمات مرور الحسابات وأكواد OTP بصيغة مجزّأة (Hash) غير قابلة للاسترجاع.</li>
      </ul>
    </section>

    <section>
      <h2>5. الاحتفاظ بالبيانات</h2>
      <ul>
        <li><strong>بيانات الحساب والشبكة والأجهزة الموثوقة وطلبات الاشتراك (<code>trusted_devices</code>، <code>subscription_requests</code>):</strong> تُحفظ طوال فترة نشاط الحساب وتقديم الخدمة، ثم خلال مدة الأرشيف (حالياً <strong>${config.retentionDays} يوم</strong> وفق متغير <code>ARCHIVE_RETENTION_DAYS</code>) بعد طلب الحذف، قبل أن تصبح مؤهلة للحذف النهائي بإجراء إداري.</li>
        <li><strong>صلاحية رموز التحقق (<code>login_otps</code>، <code>password_reset_otps</code>، <code>phone_verification_otps</code>، <code>otp_requests</code>):</strong> تنتهي صلاحية الرمز تلقائياً خلال <strong>5 دقائق</strong> ويُبطَل/يُستهلك (<code>CONSUMED</code>) فور التحقق منه. <em>إفصاح تقني صريح:</em> لا توجد حالياً مهمة تنظيف مجدولة تلقائياً في الخلفية لحذف السجلات المنتهية من جداول OTP بعد انتهاء صلاحيتها.</li>
        <li><strong>سجلات أحداث وحماية OTP (<code>otp_events</code>، <code>otp_whatsapp_state</code>، <code>otp_daily_quotas</code>) وسجلات التدقيق (<code>audit_logs</code>):</strong> تُستخدم لحماية المنصة من إساءة الاستخدام وفرض حدود الإرسال والقفل والتدقيق الأمني. <em>إفصاح تقني صريح:</em> لا تتضمن البرمجية حالياً سياسة حذف زمني تلقائي مجدول لهذه السجلات (عدا حذف <code>audit_logs</code> الخاصة بالشبكة عند تنفيذ الحذف النهائي الإداري للشبكة المؤرشفة).</li>
        <li>للاطلاع على تفاصيل الحذف وما يُحتفظ به، راجع صفحة <a href="/delete-account" class="contact-link">طلب وسياسة حذف الحساب</a>.</li>
      </ul>
    </section>

    <section>
      <h2>6. حقوق المستخدم</h2>
      <ul>
        <li>الاطلاع على بيانات ملفك الشخصي وتحديث الاسم ورقم الهاتف والصورة الشخصية من داخل التطبيق.</li>
        <li>طلب تعطيل أو حذف حسابك من داخل التطبيق (الملف الشخصي ← طلب حذف الحساب) أو عبر قنوات الدعم.</li>
        <li>طلب استعادة الحساب المؤرشف خلال فترة الاحتفاظ بالأرشيف قبل تنفيذ الحذف النهائي.</li>
      </ul>
    </section>

    <section>
      <h2>7. التواصل والاستفسارات</h2>
      <p>لأي استفسار متعلق بالخصوصية أو حماية البيانات، يمكنك التواصل معنا عبر:</p>
      <ul>
        ${contactAr}
      </ul>
    </section>
  `;

  const bodyEn = `
    <h1>Privacy Policy — Jalsah App &amp; Platform</h1>
    <p class="lead">This policy explains what data the Jalsah application (<code>com.softzone.jalsah</code>) and its backend collect, how it is used and protected, and your rights over your information.</p>
    <div class="badges">
      <span class="badge">No Data Selling</span>
      <span class="badge">No Ads or Tracking SDKs</span>
      <span class="badge">HTTPS/TLS in Transit</span>
      <span class="badge">AES-256-GCM Router Passwords</span>
    </div>

    <section>
      <h2>1. Data We Collect</h2>
      <p>We collect only the data strictly required to operate your account and manage MikroTik networks and HotSpot cards:</p>
      <ul>
        <li><strong>Identity, Account &amp; Phone Information:</strong> Full name, network/company name, username, email address (required for network registration, password recovery, and OTP verification), and phone number normalized to <code>E.164</code> format (optional by default on registration, or required when <code>REQUIRE_PHONE_ON_REGISTER</code> is enabled; verifiable from Profile) collected specifically for <strong>account verification, password recovery, new-device protection, and support communication</strong>.</li>
        <li><strong>Identifiers &amp; Roles:</strong> User ID (<code>userId</code>), Tenant/Network ID (<code>tenantId</code>), and role to enforce multi-tenant isolation and access permissions.</li>
        <li><strong>Trusted Devices &amp; Security Fingerprint (<code>trusted_devices</code>):</strong> An app-generated security identifier (<code>deviceFingerprint</code>), OS device label (<code>deviceLabel</code>), and last-used timestamp (<code>lastUsedAt</code>) stored to trigger OTP checks on unrecognized logins. We do <strong>not</strong> collect Google Advertising ID (AAID), IMEI, hardware serial numbers, or MAC addresses for ad tracking.</li>
        <li><strong>Verification Codes (OTP) &amp; Abuse-Protection Logs:</strong> Email/local verification codes are stored as irreversible <strong>HMAC-SHA256 hashes with per-code salt</strong> (with temporary bcrypt compatibility for legacy codes), invalidated upon verification, and expire automatically after <strong>5 minutes</strong>. Security logs in <code>otp_events</code> store only <strong>masked phone destinations (last 3 digits; never raw OTP codes or full phone numbers)</strong> with IP, purpose, channel, and outcome; active/historical OTP requests, WhatsApp strike/lock state, and non-personal daily channel counters are stored in <code>otp_requests</code>, <code>otp_whatsapp_state</code>, and <code>otp_daily_quotas</code>.</li>
        <li><strong>Optional Photos &amp; Manual Subscription/Payment Data (<code>subscription_requests</code>):</strong> Optional user-selected profile avatar photo, and optional manual payment verification records (for SDG bank transfers or manual USDT transfers) including transfer receipt image (<code>receiptUrl</code>), sender name, reference number, notes, and <strong>pricing/exchange-rate snapshots</strong> (<code>priceSnapshot</code>, <code>currencySnapshot</code>, <code>basePriceUsdt</code>, <code>exchangeRateSnapshot</code>, <code>paidCurrency</code>, <code>snapshotExpiresAt</code>). No credit cards or automatic payment gateways are processed.</li>
        <li><strong>MikroTik Router Credentials:</strong> Router host, port, username, and password. Stored locally on device in encrypted storage, and when synced to the cloud server stored in an isolated table with router passwords encrypted server-side using <strong>AES-256-GCM</strong> and an external master key. Account passwords and OTPs are stored hashed.</li>
        <li><strong>Security &amp; Audit Logs (<code>AuditLog</code>):</strong> Operational and security audit events (such as login, logout, batch generation, sales, and configuration changes) recording user ID, router ID, IP address, user agent, and timestamps, along with last login timestamp and IP.</li>
      </ul>
    </section>

    <section>
      <h2>2. Purpose of Processing</h2>
      <ul>
        <li>Deliver core platform functionality: managing routers, internet packages, HotSpot card batches, sales, and reports with strict tenant isolation.</li>
        <li>Authenticate accounts, enforce role permissions, and send one-time verification codes (OTP) for password resets and new-device logins.</li>
        <li>Verify manual subscription activation requests and payment receipts submitted by network owners.</li>
        <li>Maintain security, fraud prevention, and operational accountability through audit logs.</li>
      </ul>
    </section>

    <section>
      <h2>3. No Data Selling, No Ads &amp; Third-Party Classification</h2>
      <div class="callout callout-good">
        <strong>Explicit Commitment:</strong> We do not sell, rent, or trade user data to any party. The app contains zero advertising SDKs, zero third-party analytics or crash-reporting trackers, and zero data brokers.
      </div>
      <p>Classification of essential technical infrastructure used by the service:</p>
      <ul>
        <li><strong>Cloud Hosting &amp; Database:</strong> Serverless backend hosting and PostgreSQL database used solely to operate the API and persist your account and network records.</li>
        <li><strong>Transactional Email (SMTP):</strong> Used to deliver OTP verification codes over email (the default channel) and registration welcome emails.</li>
        <li><strong>WhatsApp OTP Service Processor — MSG91:</strong> Used <strong>only when WhatsApp OTP delivery is explicitly enabled by platform administrators</strong> (<code>WHATSAPP</code> or <code>USER_CHOICE</code>) and invoked strictly server-to-server against <code>control.msg91.com</code> (the mobile app embeds zero MSG91 SDKs or keys). Data transmitted to MSG91 is limited strictly to the <strong>recipient phone number and OTP verification code/request</strong>.</li>
        <li><strong>Router Connections &amp; User-Initiated Links:</strong> The app connects to your own MikroTik routers as configured by you, and external actions (support links or sharing exported PDF/HTML files) occur only when explicitly tapped by the user.</li>
      </ul>
    </section>

    <section>
      <h2>4. Encryption in Transit &amp; At Rest</h2>
      <ul>
        <li><strong>In Transit:</strong> All cloud API traffic enforces <strong>HTTPS/TLS</strong> (cleartext traffic to the cloud API domain is blocked in Android network security configuration).</li>
        <li><strong>Local LAN Note:</strong> When an administrator explicitly chooses plain local LAN access (HTTP port 80 / RouterOS port 8728) to reach private LAN routers, traffic stays on the administrator's private Wi-Fi/LAN. Encrypted router methods (RouterOS SSL 8729 / HTTPS / SSH Tunnel) are supported whenever enabled on the router.</li>
        <li><strong>At Rest:</strong> Cloud-synced router passwords are encrypted using <strong>AES-256-GCM</strong>, and account passwords/OTPs are stored using secure one-way hashing.</li>
      </ul>
    </section>

    <section>
      <h2>5. Data Retention</h2>
      <ul>
        <li><strong>Account, Network, Trusted Devices &amp; Subscription Requests (<code>trusted_devices</code>, <code>subscription_requests</code>):</strong> Retained while your account remains active and during the configured archive window (currently <strong>${config.retentionDays} days</strong> via <code>ARCHIVE_RETENTION_DAYS</code>) after a deletion request, prior to administrative permanent deletion.</li>
        <li><strong>OTP Verification Validity (<code>login_otps</code>, <code>password_reset_otps</code>, <code>phone_verification_otps</code>, <code>otp_requests</code>):</strong> Verification codes expire automatically after <strong>5 minutes</strong> and are invalidated/marked <code>CONSUMED</code> upon successful use. <em>Explicit technical disclosure:</em> There is currently no automated scheduled background job that purges expired rows from OTP tables after expiration.</li>
        <li><strong>OTP Security/Rate-Limit Logs (<code>otp_events</code>, <code>otp_whatsapp_state</code>, <code>otp_daily_quotas</code>) &amp; Audit Logs (<code>audit_logs</code>):</strong> Used for abuse prevention, WhatsApp rate limiting/locks, and security auditing. <em>Explicit technical disclosure:</em> The backend does not currently enforce an automated time-based purge schedule for these tables (aside from deleting tenant-scoped <code>audit_logs</code> during administrative permanent deletion of an archived tenant).</li>
        <li>For full details on deletion and retention scopes, see our <a href="/delete-account?lang=en" class="contact-link">Account Deletion Policy &amp; Instructions</a>.</li>
      </ul>
    </section>

    <section>
      <h2>6. Your Rights</h2>
      <ul>
        <li>Access and update your profile information (full name, phone number, and profile avatar) directly inside the app.</li>
        <li>Request account deactivation or deletion via the app (Profile → Request Account Deletion) or via support channels.</li>
        <li>Request restoration of an archived network account during the archive retention window prior to permanent administrative deletion.</li>
      </ul>
    </section>

    <section>
      <h2>7. Contact Information</h2>
      <p>For privacy inquiries or data protection requests, please reach us through:</p>
      <ul>
        ${contactEn}
      </ul>
    </section>
  `;

  return buildLegalDocument({
    initialLang,
    nonce,
    titleAr: 'سياسة الخصوصية | منصة جلسة (Jalsah)',
    titleEn: 'Privacy Policy | Jalsah Platform',
    activePath: '/privacy',
    bodyAr,
    bodyEn,
  });
}

function renderDeleteAccountHtml(initialLang: SupportedLang, nonce: string): string {
  const config = getLegalConfig();
  const contactAr = renderContactItems(config, 'ar');
  const contactEn = renderContactItems(config, 'en');

  const bodyAr = `
    <h1>طلب وسياسة حذف الحساب — جلسة (Jalsah)</h1>
    <p class="lead">تشرح هذه الصفحة خطوات طلب حذف حسابك في تطبيق جلسة (<code>com.softzone.jalsah</code>)، وما يحدث لبياناتك فور الطلب وبعد انتهاء مدة الأرشيف.</p>
    <div class="badges">
      <span class="badge">أرشفة وتعطيل فوري للدخول</span>
      <span class="badge">مدة الأرشيف: ${config.retentionDays} يوم</span>
      <span class="badge">حذف نهائي بإجراء إداري</span>
    </div>

    <section>
      <h2>1. كيف تطلب حذف الحساب؟</h2>
      <div class="grid-2">
        <div class="mini-card">
          <h3>أولاً: من داخل التطبيق (الطريقة المباشرة)</h3>
          <ol>
            <li>افتح تطبيق <strong>جلسة</strong> وسجّل الدخول بحسابك.</li>
            <li>انتقل إلى <strong>الملف الشخصي</strong> ← اختر <strong>طلب حذف الحساب</strong>.</li>
            <li>أدخل كلمة المرور الحالية لتأكيد الهوية وإرسال الطلب.</li>
          </ol>
        </div>
        <div class="mini-card">
          <h3>ثانياً: عبر فريق الدعم</h3>
          <p>إذا تعذّر عليك الوصول إلى التطبيق أو رغبت بمتابعة الحذف النهائي بعد الأرشفة، تواصل معنا مع تزويدنا باسم الشبكة والبريد المسجّل:</p>
          <ul>
            ${contactAr}
          </ul>
        </div>
      </div>
    </section>

    <section>
      <h2>2. ماذا يحدث بعد تقديم الطلب؟</h2>
      <div class="callout callout-info">
        <strong>الآلية الفعلية في النظام:</strong>
        <ul>
          <li><strong>حساب مالك الشبكة (<code>TENANT_ADMIN</code>):</strong> يُنقل الحساب والشبكة بالكامل إلى <strong>الأرشيف فوراً</strong> (<code>isDeleted = true</code>، <code>status = INACTIVE</code>) و<strong>يُعطّل تسجيل الدخول فوراً</strong> لك ولكافة مستخدمي الشبكة.</li>
          <li><strong>فترة الأرشيف والمراجعة:</strong> يبقى الحساب في الأرشيف لمدة <strong>${config.retentionDays} يوم</strong> (<code>ARCHIVE_RETENTION_DAYS</code>)؛ ويمكنك خلالها التواصل مع الدعم لاستعادة الحساب إذا تم الطلب بالخطأ.</li>
          <li><strong>الحذف النهائي:</strong> بعد انقضاء مدة الأرشيف (${config.retentionDays} يوم)، يصبح الحساب مؤهلاً للحذف النهائي من قاعدة البيانات <strong>بإجراء إداري</strong> من إدارة المنصة (ولا يتم حذف تلقائي مجدول في الخلفية بدون مراجعة وإجراء إداري).</li>
          <li><strong>حساب الموظف / المشغل / الوكيل / المحاسب:</strong> يتم تعطيل حساب الموظف فوراً (<code>status = INACTIVE</code>) ومنعه من الدخول دون حذف شبكة المالك؛ وللحذف النهائي يُرجى التواصل مع مالك الشبكة أو الدعم.</li>
          <li><strong>حساب مدير المنصة العام (<code>SUPER_ADMIN</code>):</strong> لا يُسمح بحذفه ذاتياً عبر واجهة الطلب الذاتي.</li>
        </ul>
      </div>
    </section>

    <section>
      <h2>3. ما يُحذف وما يُحتفظ به وسببه</h2>
      <div class="callout callout-warn">
        <strong>تنويه حول فترة الأرشيف:</strong> خلال مدة الأرشيف (${config.retentionDays} يوم)، تبقى البيانات مجمدة ومعطلة الدخول لإتاحة الاستعادة والمراجعة المالية/الأمنية قبل التنفيذ الإداري للحذف النهائي.
      </div>
      <h3>أ) البيانات التي تُحذف عند تنفيذ الحذف النهائي الإداري للشبكة المؤرشفة:</h3>
      <ul>
        <li>بيانات المستخدمين الشخصية (الاسم الكامل، اسم المستخدم، البريد الإلكتروني، رقم الهاتف، الصورة الشخصية، وتجزئة كلمة المرور) بحيث يُحرَّر البريد واسم المستخدم.</li>
        <li>الأجهزة الموثوقة وبصمة الجهاز (<code>TrustedDevice</code>)، وأكواد التحقق (<code>LoginOtp</code>، <code>PasswordResetOtp</code>)، والإشعارات وقراءاتها.</li>
        <li>أجهزة الراوتر (<code>Router</code>) وبيانات اعتمادها المشفرة (<code>RouterCredentials</code>).</li>
        <li>الباقات، ودفعات الكروت، والكروت، وسجلات الجلسات، وفواتير المبيعات (<code>Sale</code>، <code>SaleItem</code>)، وطلبات تفعيل الاشتراك وإيصالاتها، وسجلات التدقيق الخاصة بالشبكة، وسجل الشبكة نفسه.</li>
      </ul>

      <h3>ب) البيانات التي قد يُحتفظ بها وسبب الاحتفاظ:</h3>
      <ul>
        <li><strong>سجلات التدقيق الأمني على مستوى المنصة:</strong> عند الحذف النهائي، يُنشئ النظام سجل تدقيق إداري على مستوى المنصة يوثّق واقعة الحذف وتاريخها ومُلخص البيانات/المالك المرتبط بها، وذلك لأغراض الأمان ومنع التلاعب وإثبات الامتثال لطلب الحذف.</li>
        <li><strong>البيانات التشغيلية والأمنية التي لا تُحذف تلقائياً حالياً:</strong> سجلات حماية ومكافحة إساءة استخدام OTP على مستوى المنصة (<code>otp_events</code> بوجهة مقنّعة فقط، <code>otp_requests</code>، <code>otp_whatsapp_state</code>، <code>phone_verification_otps</code>، وعدادات <code>otp_daily_quotas</code> المجمّعة بلا بيانات شخصية) لا تتضمن حالياً حذفاً تلقائياً مجدولاً أو مسحاً تلقائياً عند حذف الشبكة وتخضع لإدارة وحذف إداري عند اللزوم.</li>
        <li><strong>السجلات المالية وأكواد التراخيص:</strong> خلال فترة الأرشيف تبقى سجلات المبيعات وطلبات الاشتراك (بما فيها لقطات التسعير وسعر الصرف وإيصالات التحويل اليدوي بـ SDG أو USDT) محفوظة لأغراض المراجعة المالية والالتزامات المحاسبية؛ وبعد الحذف النهائي تُحذف طلبات الاشتراك المرتبطة بالشبكة بينما تبقى سجلات أكواد التراخيص العامة منفصلة عن هوية الشبكة المحذوفة (<code>usedByTenantId = null</code>) لضمان سلامة السجلات المالية العامة للمنصة.</li>
      </ul>
    </section>

    <section>
      <h2>4. التواصل والمساعدة</h2>
      <p>للاستفسار عن حالة طلب حذف الحساب أو طلب الاستعادة خلال مدة الأرشيف:</p>
      <ul>
        ${contactAr}
      </ul>
    </section>
  `;

  const bodyEn = `
    <h1>Account Deletion Request &amp; Policy — Jalsah</h1>
    <p class="lead">This page explains how to request deletion of your Jalsah account (<code>com.softzone.jalsah</code>), what happens immediately upon submission, and how permanent deletion works after the archive period.</p>
    <div class="badges">
      <span class="badge">Immediate Archiving &amp; Login Block</span>
      <span class="badge">Archive Retention: ${config.retentionDays} Days</span>
      <span class="badge">Permanent Deletion via Admin Action</span>
    </div>

    <section>
      <h2>1. How to Request Account Deletion</h2>
      <div class="grid-2">
        <div class="mini-card">
          <h3>Option A: In-App Self-Service</h3>
          <ol>
            <li>Open the <strong>Jalsah</strong> app and sign in to your account.</li>
            <li>Go to <strong>Profile</strong> → select <strong>Request Account Deletion</strong>.</li>
            <li>Enter your current password to confirm and submit the request.</li>
          </ol>
        </div>
        <div class="mini-card">
          <h3>Option B: Via Support</h3>
          <p>If you cannot access the app or wish to follow up on permanent deletion after archiving, contact us with your network name and registered email:</p>
          <ul>
            ${contactEn}
          </ul>
        </div>
      </div>
    </section>

    <section>
      <h2>2. What Happens When You Request Deletion</h2>
      <div class="callout callout-info">
        <strong>Actual System Behavior:</strong>
        <ul>
          <li><strong>Network Owner (<code>TENANT_ADMIN</code>):</strong> Your account and network are <strong>archived immediately</strong> (<code>isDeleted = true</code>, <code>status = INACTIVE</code>), and <strong>login access is disabled immediately</strong> for you and all network users.</li>
          <li><strong>Archive Retention Window:</strong> Your archived data is held for <strong>${config.retentionDays} days</strong> (configured via <code>ARCHIVE_RETENTION_DAYS</code>). During this window, you may contact support to restore your account.</li>
          <li><strong>Permanent Deletion:</strong> Once the ${config.retentionDays}-day archive period has elapsed, the archived account becomes eligible for <strong>permanent deletion via an administrative action</strong> by platform administrators. The platform does not perform automatic unattended background purges without administrative review and execution.</li>
          <li><strong>Staff Accounts (Operator / Reseller / Accountant):</strong> Self-deletion immediately deactivates the staff user account (<code>status = INACTIVE</code>) and blocks login without deleting the owner's network. Contact your network owner or support for full record removal.</li>
          <li><strong>Platform Super Admin (<code>SUPER_ADMIN</code>):</strong> Self-service deletion is disabled for platform super-admin accounts.</li>
        </ul>
      </div>
    </section>

    <section>
      <h2>3. What Is Deleted vs. What Is Retained (and Why)</h2>
      <div class="callout callout-warn">
        <strong>During the ${config.retentionDays}-day archive window:</strong> Account data remains frozen with login disabled to support accidental-deletion recovery and financial/security review prior to administrative permanent deletion.
      </div>
      <h3>A. Data Deleted Upon Administrative Permanent Deletion of an Archived Network:</h3>
      <ul>
        <li>All user profile records (full name, username, email, phone number, avatar URL, and password hashes), freeing the email and username.</li>
        <li>Trusted devices &amp; device fingerprints (<code>TrustedDevice</code>), OTP records (<code>LoginOtp</code>, <code>PasswordResetOtp</code>), and notification records.</li>
        <li>MikroTik routers (<code>Router</code>) and their encrypted credentials (<code>RouterCredentials</code>).</li>
        <li>Internet packages, card batches, HotSpot cards, session logs, sales records (<code>Sale</code>, <code>SaleItem</code>), subscription activation requests/receipts, tenant-scoped audit logs, and the tenant record itself.</li>
      </ul>

      <h3>B. Data That May Be Retained and Why:</h3>
      <ul>
        <li><strong>Platform-Level Security Audit Log:</strong> Upon permanent deletion, the platform records a summary administrative audit log entry (recording the deletion timestamp, counts, and owner/tenant reference) for security integrity, anti-fraud accountability, and compliance verification.</li>
        <li><strong>OTP Security &amp; Anti-Abuse Records Without Automated Purge:</strong> Platform-level OTP anti-abuse/telemetry tables (<code>otp_events</code> storing masked destinations only, <code>otp_requests</code>, <code>otp_whatsapp_state</code>, <code>phone_verification_otps</code>, and non-personal aggregate <code>otp_daily_quotas</code>) do not currently have an automated retention purge or automatic tenant-deletion cascade and are handled administratively if removal is requested.</li>
        <li><strong>Financial &amp; Licensing Records:</strong> During the archive period, sales and manual subscription request records (including SDG/USDT pricing snapshots, exchange-rate snapshots, and manual transfer receipts) are preserved for accounting and financial verification. Upon permanent deletion, tenant subscription requests are deleted while general platform license code records remain detached from the deleted tenant (<code>usedByTenantId = null</code>) to preserve platform financial ledger integrity.</li>
      </ul>
    </section>

    <section>
      <h2>4. Support &amp; Contact</h2>
      <p>For questions about account deletion or restoration during the archive period:</p>
      <ul>
        ${contactEn}
      </ul>
    </section>
  `;

  return buildLegalDocument({
    initialLang,
    nonce,
    titleAr: 'طلب وسياسة حذف الحساب | منصة جلسة (Jalsah)',
    titleEn: 'Account Deletion | Jalsah Platform',
    activePath: '/delete-account',
    bodyAr,
    bodyEn,
  });
}

export const legalRoutes: FastifyPluginAsync = async (
  fastify: FastifyInstance
): Promise<void> => {
  fastify.get('/privacy', async (request, reply) => {
    const nonce = crypto.randomBytes(16).toString('base64');
    const initialLang = resolveInitialLang(request);
    const html = renderPrivacyHtml(initialLang, nonce);
    return sendHtmlPage(reply, html, nonce);
  });

  fastify.get('/delete-account', async (request, reply) => {
    const nonce = crypto.randomBytes(16).toString('base64');
    const initialLang = resolveInitialLang(request);
    const html = renderDeleteAccountHtml(initialLang, nonce);
    return sendHtmlPage(reply, html, nonce);
  });
};
