-- ============================================================================
-- Platform: Commercial MikroTik Network & HotSpot Card Management System (Jalsah)
-- File: prisma/migrations_sql/00_release_v2_all.sql
-- Release: release/backend-v2 (from myfork/main 824fa98 -> feature/legal-pages-2)
-- Safety Guarantees:
--   - Executed atomically inside a single transaction (BEGIN ... COMMIT).
--   - 100% additive and idempotent (ADD COLUMN IF NOT EXISTS / CREATE IF NOT EXISTS).
--   - Zero DROP, zero TRUNCATE, zero DELETE, zero UPDATE of existing rows.
--   - Safe to re-run multiple times and backward-compatible with previous app/backend code.
-- ============================================================================

BEGIN;

-- ----------------------------------------------------------------------------
-- Section 1: Platform Settings — Maintenance & App Update JSONB Columns
-- Source: prisma/migrations_sql/add_maintenance_and_update_to_platform_settings.sql
-- ----------------------------------------------------------------------------
ALTER TABLE "public"."platform_settings"
  ADD COLUMN IF NOT EXISTS "maintenance" JSONB,
  ADD COLUMN IF NOT EXISTS "update" JSONB;

-- ----------------------------------------------------------------------------
-- Section 2: USDT Pricing, Exchange Rate Cache, Margin & Subscription Snapshots
-- Source: prisma/migrations_sql/add_usdt_pricing.sql
-- ----------------------------------------------------------------------------
ALTER TABLE "public"."platform_settings"
  ADD COLUMN IF NOT EXISTS "usdtToSdgRate" DECIMAL(18, 4),
  ADD COLUMN IF NOT EXISTS "usdtRateUpdatedAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "usdtRateSource" TEXT,
  ADD COLUMN IF NOT EXISTS "usdtRateMode" TEXT,
  ADD COLUMN IF NOT EXISTS "usdtMarginPercent" DECIMAL(5, 2);

ALTER TABLE "public"."subscription_plans"
  ADD COLUMN IF NOT EXISTS "priceUsdt" DECIMAL(10, 2);

ALTER TABLE "public"."subscription_requests"
  ADD COLUMN IF NOT EXISTS "basePriceUsdt" DECIMAL(10, 2),
  ADD COLUMN IF NOT EXISTS "exchangeRateSnapshot" DECIMAL(18, 4),
  ADD COLUMN IF NOT EXISTS "paidCurrency" TEXT,
  ADD COLUMN IF NOT EXISTS "snapshotExpiresAt" TIMESTAMP(3);

CREATE INDEX IF NOT EXISTS "manual_payment_methods_isActive_currency_displayOrder_idx"
  ON "public"."manual_payment_methods"("isActive", "currency", "displayOrder");

-- ----------------------------------------------------------------------------
-- Section 3: OTP Hardening, Phone E.164 Verification, Audit Events & Daily Quotas
-- Source: prisma/migrations_sql/add_otp_hardening.sql
-- ----------------------------------------------------------------------------
ALTER TABLE "public"."users"
  ADD COLUMN IF NOT EXISTS "phoneE164" TEXT,
  ADD COLUMN IF NOT EXISTS "phoneVerifiedAt" TIMESTAMP(3);

CREATE INDEX IF NOT EXISTS "users_phoneE164_idx"
  ON "public"."users"("phoneE164");

ALTER TABLE "public"."login_otps"
  ADD COLUMN IF NOT EXISTS "attempts" INTEGER DEFAULT 0,
  ADD COLUMN IF NOT EXISTS "lockedUntil" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "channel" TEXT,
  ADD COLUMN IF NOT EXISTS "salt" TEXT;

ALTER TABLE "public"."password_reset_otps"
  ADD COLUMN IF NOT EXISTS "attempts" INTEGER DEFAULT 0,
  ADD COLUMN IF NOT EXISTS "lockedUntil" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "channel" TEXT,
  ADD COLUMN IF NOT EXISTS "salt" TEXT;

CREATE TABLE IF NOT EXISTS "public"."phone_verification_otps" (
  "id" TEXT NOT NULL,
  "userId" TEXT NOT NULL,
  "phoneE164" TEXT NOT NULL,
  "otpHash" TEXT NOT NULL,
  "salt" TEXT,
  "channel" TEXT,
  "attempts" INTEGER DEFAULT 0,
  "lockedUntil" TIMESTAMP(3),
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "used" BOOLEAN NOT NULL DEFAULT false,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "phone_verification_otps_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "phone_verification_otps_userId_fkey"
    FOREIGN KEY ("userId") REFERENCES "public"."users"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE INDEX IF NOT EXISTS "phone_verification_otps_userId_used_expiresAt_idx"
  ON "public"."phone_verification_otps"("userId", "used", "expiresAt");

CREATE TABLE IF NOT EXISTS "public"."otp_events" (
  "id" TEXT NOT NULL,
  "userId" TEXT,
  "phoneE164" TEXT,
  "ip" TEXT NOT NULL,
  "purpose" TEXT NOT NULL,
  "channel" TEXT NOT NULL,
  "outcome" TEXT NOT NULL,
  "errorCode" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "otp_events_pkey" PRIMARY KEY ("id")
);

ALTER TABLE "public"."otp_events"
  ADD COLUMN IF NOT EXISTS "errorCode" TEXT;

CREATE INDEX IF NOT EXISTS "otp_events_ip_createdAt_idx"
  ON "public"."otp_events"("ip", "createdAt");

CREATE INDEX IF NOT EXISTS "otp_events_userId_createdAt_idx"
  ON "public"."otp_events"("userId", "createdAt");

CREATE INDEX IF NOT EXISTS "otp_events_phoneE164_createdAt_idx"
  ON "public"."otp_events"("phoneE164", "createdAt");

CREATE INDEX IF NOT EXISTS "otp_events_purpose_outcome_createdAt_idx"
  ON "public"."otp_events"("purpose", "outcome", "createdAt");

CREATE TABLE IF NOT EXISTS "public"."otp_daily_quotas" (
  "day" TEXT NOT NULL,
  "channel" TEXT NOT NULL,
  "count" INTEGER NOT NULL DEFAULT 0,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "otp_daily_quotas_pkey" PRIMARY KEY ("day", "channel")
);

-- ----------------------------------------------------------------------------
-- Section 4: OTP Delivery Channel Mode (EMAIL | WHATSAPP | USER_CHOICE)
-- Source: prisma/migrations_sql/add_otp_channel_mode.sql
-- ----------------------------------------------------------------------------
ALTER TABLE "public"."platform_settings"
  ADD COLUMN IF NOT EXISTS "otpChannelMode" TEXT;

-- ----------------------------------------------------------------------------
-- Section 5: Server-Orchestrated OTP Config, Requests & WhatsApp Strike State
-- Source: prisma/migrations_sql/add_otp_server_orchestrated.sql
-- ----------------------------------------------------------------------------
ALTER TABLE "public"."platform_settings"
  ADD COLUMN IF NOT EXISTS "msg91AuthKeyEnc" TEXT,
  ADD COLUMN IF NOT EXISTS "msg91WidgetId" TEXT,
  ADD COLUMN IF NOT EXISTS "msg91TokenAuthEnc" TEXT,
  ADD COLUMN IF NOT EXISTS "msg91ConfigUpdatedAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "msg91ConfigUpdatedBy" TEXT,
  ADD COLUMN IF NOT EXISTS "otpPolicy" JSONB;

CREATE TABLE IF NOT EXISTS "public"."otp_requests" (
  "id"            TEXT NOT NULL,
  "purpose"       TEXT NOT NULL,
  "channel"       TEXT NOT NULL,
  "userId"        TEXT,
  "phoneE164"     TEXT,
  "email"         TEXT,
  "providerReqId" TEXT,
  "status"        TEXT NOT NULL DEFAULT 'SENT',
  "attempts"      INTEGER NOT NULL DEFAULT 0,
  "lockedUntil"   TIMESTAMP(3),
  "expiresAt"     TIMESTAMP(3) NOT NULL,
  "createdAt"     TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "otp_requests_pkey" PRIMARY KEY ("id")
);

CREATE INDEX IF NOT EXISTS "otp_requests_userId_purpose_createdAt_idx"
  ON "public"."otp_requests"("userId", "purpose", "createdAt");

CREATE INDEX IF NOT EXISTS "otp_requests_phoneE164_purpose_createdAt_idx"
  ON "public"."otp_requests"("phoneE164", "purpose", "createdAt");

CREATE INDEX IF NOT EXISTS "otp_requests_status_expiresAt_idx"
  ON "public"."otp_requests"("status", "expiresAt");

CREATE TABLE IF NOT EXISTS "public"."otp_whatsapp_state" (
  "id"                     TEXT NOT NULL,
  "phoneE164"              TEXT NOT NULL,
  "sendsInWindow"          INTEGER NOT NULL DEFAULT 0,
  "windowStartedAt"        TIMESTAMP(3),
  "blockedUntil"           TIMESTAMP(3),
  "strikes"                INTEGER NOT NULL DEFAULT 0,
  "strikesWindowStartedAt" TIMESTAMP(3),
  "lockedAt"               TIMESTAMP(3),
  "lockedReason"           TEXT,
  "unlockedBy"             TEXT,
  "updatedAt"              TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "otp_whatsapp_state_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX IF NOT EXISTS "otp_whatsapp_state_phoneE164_key"
  ON "public"."otp_whatsapp_state"("phoneE164");

CREATE INDEX IF NOT EXISTS "otp_whatsapp_state_lockedAt_idx"
  ON "public"."otp_whatsapp_state"("lockedAt");

COMMIT;
