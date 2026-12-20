// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/infrastructure/security/encryption.ts
// Security: AES-256-GCM Credential Encryption & Decryption
// ============================================================================

import crypto from 'node:crypto';

export interface EncryptedData {
  encryptedPassword: string;
  encryptionIv: string;
  encryptionTag: string;
}

export function getMasterKey(): Buffer {
  const keyHex = process.env['ENCRYPTION_MASTER_KEY']?.trim();
  if (!keyHex) {
    throw new Error('ENCRYPTION_MASTER_KEY is not defined in environment variables');
  }
  if (!/^[0-9a-fA-F]{64}$/.test(keyHex)) {
    throw new Error('ENCRYPTION_MASTER_KEY must be exactly 32 bytes (64 hex characters)');
  }
  return Buffer.from(keyHex, 'hex');
}

export function encryptPassword(password: string): EncryptedData {
  const key = getMasterKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);

  let encrypted = cipher.update(password, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const tag = cipher.getAuthTag();

  return {
    encryptedPassword: encrypted,
    encryptionIv: iv.toString('hex'),
    encryptionTag: tag.toString('hex'),
  };
}

export function decryptPassword(encrypted: EncryptedData): string {
  const key = getMasterKey();
  const iv = Buffer.from(encrypted.encryptionIv, 'hex');
  const tag = Buffer.from(encrypted.encryptionTag, 'hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);

  let decrypted = decipher.update(encrypted.encryptedPassword, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return decrypted;
}

/**
 * Encrypts an arbitrary secret string using AES-256-GCM (ENCRYPTION_MASTER_KEY)
 * into a compact single-column token: `v1:<ivHex>:<tagHex>:<cipherHex>`.
 */
export function encryptSecretString(plaintext: string): string {
  const { encryptedPassword, encryptionIv, encryptionTag } = encryptPassword(plaintext);
  return `v1:${encryptionIv}:${encryptionTag}:${encryptedPassword}`;
}

/**
 * Decrypts a value produced by `encryptSecretString`.
 */
export function decryptSecretString(packed: string): string {
  const parts = packed.split(':');
  if (parts.length !== 4 || parts[0] !== 'v1' || !parts[1] || !parts[2] || parts[3] === undefined) {
    throw new Error('Invalid encrypted secret payload format');
  }
  return decryptPassword({
    encryptionIv: parts[1],
    encryptionTag: parts[2],
    encryptedPassword: parts[3],
  });
}
