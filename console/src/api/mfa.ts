import { del, get, patch, post } from './client';

/** MfaEnrollmentService.EnrollmentStatus */
export interface EnrollmentStatus {
  factor: string;
  label?: string;
  enrolled?: boolean;
  count?: number;
  /** 未注册时的引导文案 */
  hint?: string;
  detail?: Record<string, unknown>;
}

/** TotpService.SetupResult */
export interface TotpSetupResult {
  id?: number;
  secret?: string;
  algorithm?: string;
  digits?: number;
  period?: number;
  otpauthUri?: string;
  qrCodeDataUrl?: string;
  deviceName?: string;
}

/** MfaTotpEntity，secretCipher 后端已置空 */
export interface TotpCredential {
  id: number;
  algorithm?: string;
  digits?: number;
  period?: number;
  deviceName?: string;
  verified?: number;
  lastUsedAt?: string;
  status?: string;
  createdAt?: string;
}

/** WebAuthnService.WebAuthnOptions */
export interface WebAuthnRegistrationOptions {
  challengeId: string;
  challenge?: string;
  rpId?: string;
  /** 直接传入 navigator.credentials.create 的 publicKey 对象 */
  publicKey?: Record<string, unknown>;
  expiresInSeconds?: number;
  usernameless?: boolean;
}

/** WebAuthnService.RegisteredCredential */
export interface RegisteredCredential {
  id?: number;
  credentialId?: string;
  aaguid?: string;
  algorithm?: string;
  /** 最终落库的认证器名称：用户填的，或后端按 AAGUID 派生的默认名 */
  authenticatorName?: string;
  /** 注册时所在设备的描述，由 User-Agent 派生 */
  deviceName?: string;
  backupEligible?: boolean;
  backupState?: boolean;
  passkey?: boolean;
}

/** MfaWebAuthnEntity，publicKey 后端已置空 */
export interface PasskeyCredential {
  id: number;
  credentialId?: string;
  algorithm?: string;
  aaguid?: string;
  /** 列表里展示、且可改名的那一个名字 */
  authenticatorName?: string;
  /** 注册时所在设备的描述，只读 */
  deviceName?: string;
  transports?: string;
  backupEligible?: number;
  backupState?: number;
  isPrimary?: number;
  lastUsedAt?: string;
  status?: string;
  createdAt?: string;
}

/** 与 nxi_mfa_webauthn.authenticator_name VARCHAR(128) 对齐；后端超长直接拒绝，不截断 */
export const PASSKEY_NAME_MAX_LENGTH = 128;

/** PushChallengeEntity */
export interface PushChallenge {
  id?: number;
  pushDeviceId?: number;
  challengeId: string;
  numberMatching?: number;
  context?: string;
  status?: string;
  expireAt?: string;
  createdAt?: string;
}

export interface RecoveryCodeStatus {
  remaining?: number;
  enrolled?: boolean;
}

export const mfaApi = {
  enrollments: () => get<EnrollmentStatus[]>('/api/v1/mfa/enrollments', undefined, { silent: true }),

  totpSetup: (deviceName?: string, replaceTotpId?: number) =>
    post<TotpSetupResult>('/api/v1/mfa/totp/setup', { deviceName, replaceTotpId }),
  totpVerify: (totpId: number, code: string) =>
    post<Record<string, unknown>>('/api/v1/mfa/totp/verify', { totpId, code }),
  totpList: () => get<TotpCredential[]>('/api/v1/mfa/totp', undefined, { silent: true }),
  totpDelete: (id: number) => del<void>(`/api/v1/mfa/totp/${id}`),

  /** 留空时后端按 AAGUID 派生默认名，比让列表里全是"未命名认证器"有用 */
  passkeyOptions: (residentKey: boolean, authenticatorName?: string) =>
    post<WebAuthnRegistrationOptions>('/api/v1/mfa/webauthn/registration/options', { residentKey, authenticatorName }),
  passkeyVerify: (challengeId: string, responseJson: string, authenticatorName?: string) =>
    post<RegisteredCredential>('/api/v1/mfa/webauthn/registration/verify', {
      challengeId,
      responseJson,
      authenticatorName,
    }),
  passkeyList: () => get<PasskeyCredential[]>('/api/v1/mfa/webauthn/credentials', undefined, { silent: true }),
  passkeyRename: (id: number, authenticatorName: string) =>
    patch<PasskeyCredential>(`/api/v1/mfa/webauthn/credentials/${id}/name`, { authenticatorName }),
  passkeyDelete: (id: number) => del<void>(`/api/v1/mfa/webauthn/credentials/${id}`),

  recoveryStatus: () => get<RecoveryCodeStatus>('/api/v1/mfa/recovery-codes/status', undefined, { silent: true }),
  /** 明文只在这一次响应里出现 */
  recoveryRegenerate: () =>
    post<{ codes: string[]; count: number; warning: string }>('/api/v1/mfa/recovery-codes/regenerate'),

  pushChallenges: () => get<PushChallenge[]>('/api/v1/mfa/push/challenges', undefined, { silent: true }),
  pushApprove: (challengeId: string, numberMatching?: number) =>
    post<PushChallenge>(`/api/v1/mfa/push/challenges/${encodeURIComponent(challengeId)}/approve`, { numberMatching }),
  pushDeny: (challengeId: string) =>
    post<PushChallenge>(`/api/v1/mfa/push/challenges/${encodeURIComponent(challengeId)}/deny`),
};
