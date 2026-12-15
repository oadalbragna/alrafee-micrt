-- ============================================================================
-- Platform: Commercial MikroTik Network & HotSpot Card Management System
-- File: prisma/migrations_sql/add_maintenance_and_update_to_platform_settings.sql
-- Description: Add optional maintenance and update columns to platform_settings (JSONB without default)
-- Status: SQL migration script for local and production deployment
-- ============================================================================

ALTER TABLE "public"."platform_settings"
  ADD COLUMN IF NOT EXISTS "maintenance" JSONB,
  ADD COLUMN IF NOT EXISTS "update" JSONB;
