-- ============================================================================
-- Platform: Commercial MikroTik Network & HotSpot Card Management System
-- File: prisma/migrations_sql/add_usdt_pricing.sql
-- Description: Optional columns & index for USDT pricing, exchange rate cache,
--              margin, and subscription request currency snapshots.
-- Safety: Strictly non-destructive ADD COLUMN IF NOT EXISTS; no risky defaults.
-- ============================================================================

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
