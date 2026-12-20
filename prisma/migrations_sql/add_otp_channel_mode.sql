-- Additive migration: PlatformSettings.otpChannelMode for Super Admin OTP channel selection
-- Channels: EMAIL | SMS | WHATSAPP | MSG91_WIDGET (nullable for full backward compatibility)

ALTER TABLE "public"."platform_settings"
  ADD COLUMN IF NOT EXISTS "otpChannelMode" TEXT;
