-- ============================================================================
-- Platform: Commercial MikroTik Network & HotSpot Card Management System
-- File: prisma/migrations_sql/add_maintenance_and_update_to_platform_settings.sql
-- Description: Add maintenance and update columns to platform_settings (JSONB)
-- Status: SQL draft for user approval - No automatic migration run
-- ============================================================================

ALTER TABLE "public"."platform_settings"
  ADD COLUMN IF NOT EXISTS "maintenance" JSONB DEFAULT '{"enabled": false, "messageAr": "النظام تحت الصيانة حالياً، يرجى المحاولة لاحقاً", "messageEn": "System is currently under maintenance, please try again later", "expectedEndAt": null}'::jsonb,
  ADD COLUMN IF NOT EXISTS "update" JSONB DEFAULT '{"latestVersionCode": 1, "minVersionCode": 1, "updateUrl": "", "changelogAr": "", "changelogEn": ""}'::jsonb;
