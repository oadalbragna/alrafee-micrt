// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/presentation/http/errors/prismaErrorHandler.ts
// Utility: Unified Prisma & Database Error Sanitizer / Fastify Error Mapper
// ============================================================================

import { Prisma } from '@prisma/client/wasm.js';
import { FastifyReply, FastifyBaseLogger } from 'fastify';
import { PackageInUseException } from '../../../domain/exceptions/PackageInUseException.js';
import { ConflictException } from '../../../domain/exceptions/ConflictException.js';

/**
 * Maps raw database / Prisma engine errors to safe, user-friendly messages
 * to prevent leaking internal database schemas, column names, connection strings,
 * WASM engine errors, and SQL syntax to API clients.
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

  // 3. Check for raw SQL / WASM / driver strings in generic Error messages
  const rawMsg = (err as any)?.message;
  if (typeof rawMsg === 'string' && rawMsg.trim()) {
    // If the message contains internal database or WASM error artifacts, hide them
    if (
      rawMsg.includes('Invalid `prisma.') ||
      rawMsg.includes('Invalid prisma.') ||
      rawMsg.includes('PrismaClient') ||
      rawMsg.includes('WASM_ERROR') ||
      rawMsg.includes('RestrictViolation') ||
      rawMsg.includes('Unique constraint failed') ||
      rawMsg.includes('Foreign key constraint failed') ||
      rawMsg.includes('violates foreign key') ||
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

/**
 * Safely maps and sanitizes Prisma, WASM, and internal database errors for Fastify routes.
 * Strictly prevents leaking raw internal schemas, SQL queries, or WASM engine crashes to users.
 * Logs the full error stack details on the server for debugging.
 */
export function handlePrismaOrServerError(
  err: any,
  reply: FastifyReply,
  logger: FastifyBaseLogger,
  fallbackMessage = 'فشل تنفيذ العملية بسبب خطأ في الخادم'
) {
  logger.error(err, 'Database or Server execution failure');

  const errStr = String(err?.message || '');
  const errCode = String(err?.code || '');
  const errName = String(err?.name || '');

  // 1. Explicit domain PackageInUseException or conflict
  if (
    err instanceof PackageInUseException ||
    errName === 'PackageInUseException' ||
    err?.errorCode === 'PACKAGE_IN_USE'
  ) {
    return reply.status(409).send({
      success: false,
      errorCode: 'PACKAGE_IN_USE',
      errorMessage: err.message || 'لا يمكن حذف باقة مرتبطة بكروت أو دفعات سابقة',
      details: {
        cardsCount: err.cardsCount ?? 0,
        batchesCount: err.batchesCount ?? 0,
      },
    });
  }

  // 2. Foreign Key Constraint / RestrictViolation (WASM_ERROR, unknown variant RestrictViolation, P2003)
  if (
    errStr.includes('RestrictViolation') ||
    errStr.includes('foreign key constraint') ||
    errStr.includes('Foreign key constraint') ||
    errStr.includes('violates foreign key') ||
    errCode === 'P2003'
  ) {
    return reply.status(409).send({
      success: false,
      errorCode: 'PACKAGE_IN_USE',
      errorMessage: 'لا يمكن حذف باقة مرتبطة بكروت أو دفعات سابقة',
    });
  }

  // 3. Generic ConflictException
  if (err instanceof ConflictException || errName === 'ConflictException') {
    return reply.status(409).send({
      success: false,
      errorCode: err.errorCode || 'CONFLICT',
      errorMessage: err.message,
    });
  }

  // 4. Unique constraint violation (P2002) - Exactly preserves original target/main contract
  if (errCode === 'P2002' || errStr.includes('Unique constraint')) {
    return reply.status(409).send({
      success: false,
      errorCode: 'PACKAGE_CODE_EXISTS',
      errorMessage: 'A package with this code already exists for this tenant',
    });
  }

  // 5. Record not found
  if (errCode === 'P2025' || errStr.toLowerCase().includes('not found')) {
    return reply.status(404).send({
      success: false,
      errorCode: 'PACKAGE_NOT_FOUND',
      errorMessage: 'باقة الكروت غير موجودة',
    });
  }

  // 6. Prisma / WASM Engine / Database Internal Failures
  // Strictly prevent leaking stack traces, WASM errors, or prisma invocations to the client
  return reply.status(500).send({
    success: false,
    errorCode: 'INTERNAL_ERROR',
    errorMessage: fallbackMessage,
  });
}
