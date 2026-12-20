-- ============================================================================
-- Additive Migration: Server-Orchestrated OTP Widget, Encrypted Config,
--                     OTP Requests, and WhatsApp Policy/Strike State
-- Run ONLY on local test DB during development; idempotent & additive.
-- ============================================================================

ALTER TABLE "public"."platform_settings"
  ADD COLUMN IF NOT EXISTS "otpChannelMode" TEXT,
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
