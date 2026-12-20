// Passkeys in the browser: the server sends WebAuthn options as JSON with
// base64url byte fields; the browser API wants ArrayBuffers and answers
// with ArrayBuffers, which go back as base64url. No checks happen here:
// the server (webauthn-rs) verifies everything.

type Json = Record<string, unknown>;

export function fromB64u(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

export function toB64u(b: ArrayBuffer | ArrayBufferView): string {
  const bytes = b instanceof ArrayBuffer ? new Uint8Array(b) : new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
  let bin = '';
  for (const x of bytes) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function credentialList(list: unknown): PublicKeyCredentialDescriptor[] | undefined {
  if (!Array.isArray(list)) return undefined;
  return list.map((c: Json) => ({ ...(c as object), id: fromB64u(String(c.id)) }) as PublicKeyCredentialDescriptor);
}

/** `navigator.credentials.create` options from the server's JSON. */
export function creationOptions(json: { publicKey: Json }): CredentialCreationOptions {
  const pk = json.publicKey;
  const user = pk.user as Json;
  return {
    publicKey: {
      ...(pk as object),
      challenge: fromB64u(String(pk.challenge)),
      user: { ...(user as object), id: fromB64u(String(user.id)) },
      excludeCredentials: credentialList(pk.excludeCredentials),
    } as PublicKeyCredentialCreationOptions,
  };
}

/** `navigator.credentials.get` options from the server's JSON. */
export function requestOptions(json: { publicKey: Json }): CredentialRequestOptions {
  const pk = json.publicKey;
  return {
    publicKey: {
      ...(pk as object),
      challenge: fromB64u(String(pk.challenge)),
      allowCredentials: credentialList(pk.allowCredentials),
    } as PublicKeyCredentialRequestOptions,
  };
}

/** The new credential, for the server. */
export function registrationJson(c: PublicKeyCredential): Json {
  const r = c.response as AuthenticatorAttestationResponse;
  return {
    id: c.id,
    rawId: toB64u(c.rawId),
    type: c.type,
    response: {
      attestationObject: toB64u(r.attestationObject),
      clientDataJSON: toB64u(r.clientDataJSON),
      transports: typeof r.getTransports === 'function' ? r.getTransports() : undefined,
    },
    extensions: {},
  };
}

/** The signed assertion, for the server. */
export function assertionJson(c: PublicKeyCredential): Json {
  const r = c.response as AuthenticatorAssertionResponse;
  return {
    id: c.id,
    rawId: toB64u(c.rawId),
    type: c.type,
    response: {
      authenticatorData: toB64u(r.authenticatorData),
      clientDataJSON: toB64u(r.clientDataJSON),
      signature: toB64u(r.signature),
      userHandle: r.userHandle ? toB64u(r.userHandle) : null,
    },
    extensions: {},
  };
}

export const passkeysSupported = (): boolean =>
  typeof window !== 'undefined' && typeof window.PublicKeyCredential === 'function' && !!navigator.credentials;

/** A cancelled or timed-out prompt, in words for people. */
export function promptError(e: unknown): string {
  if (e instanceof DOMException && (e.name === 'NotAllowedError' || e.name === 'AbortError')) {
    return 'The passkey prompt was cancelled or timed out.';
  }
  if (e instanceof DOMException && e.name === 'InvalidStateError') {
    return 'This device already holds a passkey for this account.';
  }
  return e instanceof Error ? e.message : String(e);
}
