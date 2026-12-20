-- ============================================================================
-- Platform: Commercial MikroTik Network & HotSpot Card Management System
-- File: prisma/migrations_sql/add_otp_hardening.sql
-- Description: Optional columns & audit/quota tables for OTP hardening,
--              phone E.164 normalization/verification, attempt locking,
--              HMAC-SHA256 salt storage, and multi-channel OTP delivery.
-- Safety: Strictly non-destructive ADD COLUMN IF NOT EXISTS / CREATE IF NOT EXISTS.
-- ============================================================================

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
