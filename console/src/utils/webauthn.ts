/**
 * WebAuthn 浏览器侧编解码。
 *
 * 服务端用 webauthn4j 的 JSON 转换器收发选项与响应，二进制字段一律是 base64url 字符串；
 * 而 W3C WebAuthn API 要的是 ArrayBuffer。两个方向都得转，少转一处就是
 * "Failed to execute 'get' on 'CredentialsContainer'"。
 */

export interface PasskeyAssertion {
  credentialId: string;
  /** 提交给后端的认证响应 JSON 原文 */
  responseJson: string;
}

export interface PasskeyAttestation {
  credentialId: string;
  responseJson: string;
}

export function isPasskeySupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    !!navigator.credentials &&
    typeof navigator.credentials.get === 'function'
  );
}

export function base64UrlToBytes(value: string): Uint8Array {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

export function bytesToBase64Url(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = '';
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function toDescriptors(raw: unknown): PublicKeyCredentialDescriptor[] | undefined {
  if (!Array.isArray(raw) || raw.length === 0) {
    return undefined;
  }
  return raw.map((entry) => {
    const item = entry as Record<string, unknown>;
    return {
      type: 'public-key' as const,
      id: base64UrlToBytes(String(item.id ?? '')),
      transports: Array.isArray(item.transports)
        ? (item.transports as string[]).filter(Boolean) as AuthenticatorTransport[]
        : undefined,
    };
  });
}

/** 用后端下发的断言选项唤起浏览器 Passkey / 安全密钥认证。 */
export async function getPasskeyAssertion(publicKey: Record<string, unknown>): Promise<PasskeyAssertion> {
  if (!isPasskeySupported()) {
    throw new Error('当前浏览器不支持 Passkey，请改用其他登录方式');
  }
  const options: PublicKeyCredentialRequestOptions = {
    challenge: base64UrlToBytes(String(publicKey.challenge ?? '')),
    timeout: typeof publicKey.timeout === 'number' ? publicKey.timeout : 60_000,
    rpId: publicKey.rpId == null ? undefined : String(publicKey.rpId),
    allowCredentials: toDescriptors(publicKey.allowCredentials),
    userVerification: (publicKey.userVerification as UserVerificationRequirement | undefined) ?? 'preferred',
  };

  const credential = await navigator.credentials.get({ publicKey: options });
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error('浏览器未返回有效的 Passkey 断言');
  }
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    credentialId: credential.id,
    responseJson: JSON.stringify({
      id: credential.id,
      rawId: bytesToBase64Url(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment ?? null,
      response: {
        clientDataJSON: bytesToBase64Url(response.clientDataJSON),
        authenticatorData: bytesToBase64Url(response.authenticatorData),
        signature: bytesToBase64Url(response.signature),
        userHandle: response.userHandle ? bytesToBase64Url(response.userHandle) : null,
      },
      clientExtensionResults: credential.getClientExtensionResults(),
    }),
  };
}

/**
 * 把 navigator.credentials 抛出的 DOMException 翻成用户能看懂的话，登录与绑定流程共用。
 *
 * SecurityError 值得单独点出来：WebAuthn 要求安全上下文，用内网 IP + http 直连部署时
 * 浏览器会直接拒绝，而原生报错只有一个词，运维人员根本看不出是部署方式的问题。
 */
export function describePasskeyError(error: unknown): string {
  if (error instanceof DOMException) {
    switch (error.name) {
      case 'NotAllowedError':
        return '操作已取消或超时，请重试';
      case 'NotSupportedError':
        return '当前浏览器或设备不支持该操作';
      case 'InvalidStateError':
        return '该认证器已经注册过了，换一个或直接使用即可';
      case 'SecurityError':
        return '浏览器拒绝了本次操作：WebAuthn 要求 HTTPS 或 localhost 访问';
      default:
        break;
    }
  }
  return error instanceof Error && error.message ? error.message : '操作失败';
}

/** 注册新的 Passkey / 安全密钥，用于个人设置里的因子绑定。 */
export async function createPasskeyCredential(
  publicKey: Record<string, unknown>,
): Promise<PasskeyAttestation> {
  if (!isPasskeySupported()) {
    throw new Error('当前浏览器不支持 Passkey');
  }
  const user = (publicKey.user ?? {}) as Record<string, unknown>;
  const rp = (publicKey.rp ?? {}) as Record<string, unknown>;
  const selection = publicKey.authenticatorSelection as AuthenticatorSelectionCriteria | undefined;

  const options: PublicKeyCredentialCreationOptions = {
    challenge: base64UrlToBytes(String(publicKey.challenge ?? '')),
    rp: { id: rp.id == null ? undefined : String(rp.id), name: String(rp.name ?? '') },
    user: {
      id: base64UrlToBytes(String(user.id ?? '')),
      name: String(user.name ?? ''),
      displayName: String(user.displayName ?? user.name ?? ''),
    },
    pubKeyCredParams: ((publicKey.pubKeyCredParams ?? []) as { type: string; alg: number }[]).map((param) => ({
      type: 'public-key' as const,
      alg: param.alg,
    })),
    timeout: typeof publicKey.timeout === 'number' ? publicKey.timeout : 60_000,
    attestation: (publicKey.attestation as AttestationConveyancePreference | undefined) ?? 'none',
    authenticatorSelection: selection,
    excludeCredentials: toDescriptors(publicKey.excludeCredentials),
  };

  const credential = await navigator.credentials.create({ publicKey: options });
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error('浏览器未返回有效的 Passkey 凭证');
  }
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    credentialId: credential.id,
    responseJson: JSON.stringify({
      id: credential.id,
      rawId: bytesToBase64Url(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment ?? null,
      response: {
        clientDataJSON: bytesToBase64Url(response.clientDataJSON),
        attestationObject: bytesToBase64Url(response.attestationObject),
        transports: typeof response.getTransports === 'function' ? response.getTransports() : [],
      },
      clientExtensionResults: credential.getClientExtensionResults(),
    }),
  };
}
