// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/presentation/http/errors/prismaErrorHandler.ts
// Utility: Prisma & Database Error Sanitizer (Prevents Internal Leaks)
// ============================================================================

import { Prisma } from '@prisma/client/wasm.js';

/**
 * Maps raw database / Prisma engine errors to safe, user-friendly messages
 * to prevent leaking internal database schemas, column names, connection strings,
 * and SQL syntax to API clients.
 *
 * Preserves domain exception messages untouched while sanitizing database-level crashes.
 * Does NOT alter any existing HTTP status codes or errorCodes.
 */
export function prismaErrorHandler(err: unknown, fallbackMessage?: string): string {
  if (!err) {
    return fallbackMessage || 'حدث خطأ غير متوقع أثناء معالجة الطلب';
  }

  // 1. Prisma Known Request Errors (P2002, P2025, P2003, P1001, etc.)
  if (
    err instanceof Prisma.PrismaClientKnownRequestError ||
    (err as any)?.name === 'PrismaClientKnownRequestError'
  ) {
    const code = (err as any).code;
    switch (code) {
      case 'P2002': {
        const target = (err as any).meta?.target;
        const fields = Array.isArray(target) ? target.join(', ') : target;
        return fields
          ? `البيانات المدخلة لحقل (${fields}) مسجلة مسبقاً وتتعارض مع سجل آخر`
          : 'البيانات المدخلة مسجلة مسبقاً في النظام وتتعارض مع سجل آخر';
      }
      case 'P2025':
        return 'السجل المطلوب غير موجود أو تم حذفه مسبقاً';
      case 'P2003':
        return 'تعذر إتمام العملية لوجود ارتباطات بسجلات أخرى في النظام';
      case 'P2014':
        return 'العملية غير صالحة بسبب قيود العلاقات بين البيانات';
      case 'P1001':
      case 'P1002':
      case 'P1008':
      case 'P1017':
        return 'تعذر الاتصال بقاعدة البيانات حالياً، يرجى المحاولة بعد قليل';
      case 'P2000':
        return 'القيمة المدخلة أطول من الحد المسموح به في الحقل';
      default:
        return fallbackMessage || 'حدث خطأ أثناء معالجة البيانات في قاعدة البيانات';
    }
  }

  // 2. Prisma Engine / Initialization / Validation Errors
  if (
    (err as any)?.name === 'PrismaClientUnknownRequestError' ||
    (err as any)?.name === 'PrismaClientRustPanicError' ||
    (err as any)?.name === 'PrismaClientInitializationError' ||
    (err as any)?.name === 'PrismaClientValidationError'
  ) {
    return fallbackMessage || 'تعذر استكمال العملية بسبب خطأ في معالجة استعلام البيانات';
  }

  // 3. Check for raw SQL / driver strings in generic Error messages
  const rawMsg = (err as any)?.message;
  if (typeof rawMsg === 'string' && rawMsg.trim()) {
    // If the message contains internal database error artifacts, hide them
    if (
      rawMsg.includes('Invalid `prisma.') ||
      rawMsg.includes('PrismaClient') ||
      rawMsg.includes('Unique constraint failed') ||
      rawMsg.includes('Foreign key constraint failed') ||
      rawMsg.includes('SELECT ') ||
      rawMsg.includes('INSERT INTO') ||
      rawMsg.includes('UPDATE ') ||
      rawMsg.includes('DELETE FROM') ||
      rawMsg.includes('connect ECONNREFUSED') ||
      rawMsg.includes('postgres://') ||
      rawMsg.includes('postgresql://')
    ) {
      return fallbackMessage || 'حدث خطأ في قاعدة البيانات أثناء معالجة الطلب';
    }
    return rawMsg;
  }

  return fallbackMessage || 'حدث خطأ غير متوقع أثناء معالجة الطلب';
}
