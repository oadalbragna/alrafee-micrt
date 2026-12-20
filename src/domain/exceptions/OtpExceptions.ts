// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/domain/exceptions/OtpExceptions.ts
// ============================================================================

export class InvalidOtpException extends Error {
  public readonly code = 'INVALID_OR_EXPIRED_OTP';

  constructor(message = 'كود التحقق غير صحيح أو انتهت صلاحيته') {
    super(message);
    this.name = 'InvalidOtpException';
  }
}

export class OtpLockedException extends Error {
  public readonly code = 'OTP_LOCKED';
  public readonly retryAfterSeconds: number;

  constructor(retryAfterSeconds = 900, message = 'تم تجاوز عدد المحاولات المسموح به. يرجى المحاولة لاحقاً') {
    super(message);
    this.name = 'OtpLockedException';
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export class OtpRateLimitedException extends Error {
  public readonly code = 'OTP_RATE_LIMITED';
  public readonly retryAfterSeconds: number;

  constructor(retryAfterSeconds = 60, message = 'يرجى الانتظار قبل إعادة إرسال رمز التحقق') {
    super(message);
    this.name = 'OtpRateLimitedException';
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export class OtpSendFailedException extends Error {
  public readonly code = 'OTP_SEND_FAILED';

  constructor(message = 'تعذر إرسال رمز التحقق حالياً، يرجى المحاولة لاحقاً') {
    super(message);
    this.name = 'OtpSendFailedException';
  }
}

export class InvalidPhoneException extends Error {
  public readonly code = 'INVALID_PHONE';

  constructor(message = 'رقم الهاتف غير صالح. يرجى إدخال رقم بصيغة دولية أو سودانية صحيحة') {
    super(message);
    this.name = 'InvalidPhoneException';
  }
}
