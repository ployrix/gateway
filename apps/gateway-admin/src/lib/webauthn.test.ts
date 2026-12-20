import { describe, expect, it } from 'vitest';
import { assertionJson, creationOptions, fromB64u, registrationJson, requestOptions, toB64u } from './webauthn';

const bytes = (b: ArrayBuffer) => Array.from(new Uint8Array(b));

describe('webauthn', () => {
  it('round-trips base64url without padding', () => {
    for (const n of [0, 1, 2, 3, 31, 32, 33]) {
      const b = new Uint8Array(n).map((_, i) => (i * 37 + 250) % 256);
      const s = toB64u(b);
      expect(s).not.toMatch(/[+/=]/);
      expect(bytes(fromB64u(s))).toEqual(Array.from(b));
    }
  });

  it('turns byte fields of the options into buffers and keeps the rest', () => {
    const c = creationOptions({
      publicKey: {
        challenge: 'AQID',
        rp: { id: 'admin.example.com', name: 'Ployrix Gateway' },
        user: { id: 'BAUG', name: 'o@example.com', displayName: 'o@example.com' },
        excludeCredentials: [{ type: 'public-key', id: 'BwgJ' }],
        authenticatorSelection: { userVerification: 'required' },
      },
    }).publicKey!;
    expect(bytes(c.challenge as ArrayBuffer)).toEqual([1, 2, 3]);
    expect(bytes(c.user.id as ArrayBuffer)).toEqual([4, 5, 6]);
    expect(bytes(c.excludeCredentials![0]!.id as ArrayBuffer)).toEqual([7, 8, 9]);
    expect(c.rp.id).toBe('admin.example.com');
    expect(c.authenticatorSelection?.userVerification).toBe('required');

    const r = requestOptions({ publicKey: { challenge: 'AQID', allowCredentials: [{ type: 'public-key', id: 'BwgJ' }] } }).publicKey!;
    expect(bytes(r.allowCredentials![0]!.id as ArrayBuffer)).toEqual([7, 8, 9]);
  });

  it('encodes the browser answers for the server', () => {
    const buf = (...x: number[]) => new Uint8Array(x).buffer;
    const reg = registrationJson({
      id: 'BwgJ',
      rawId: buf(7, 8, 9),
      type: 'public-key',
      response: { attestationObject: buf(1), clientDataJSON: buf(2), getTransports: () => ['internal'] },
    } as unknown as PublicKeyCredential);
    expect(reg).toMatchObject({ rawId: 'BwgJ', response: { attestationObject: 'AQ', clientDataJSON: 'Ag', transports: ['internal'] } });
    const a = assertionJson({
      id: 'BwgJ',
      rawId: buf(7, 8, 9),
      type: 'public-key',
      response: { authenticatorData: buf(1), clientDataJSON: buf(2), signature: buf(3), userHandle: null },
    } as unknown as PublicKeyCredential);
    expect(a).toMatchObject({ response: { authenticatorData: 'AQ', signature: 'Aw', userHandle: null } });
  });
});
