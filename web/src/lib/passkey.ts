import { api, type Me, type Passkey } from './api';

// The server speaks WebAuthn's JSON form (binary values as base64url), the
// browser wants buffers. Converted here rather than with the browser's own
// parse…FromJSON and toJSON, which older browsers and some password managers lack.

function toBuffer(s: string): ArrayBuffer {
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function fromBuffer(b: ArrayBuffer | null): string {
  let bin = '';
  for (const c of new Uint8Array(b ?? new ArrayBuffer(0))) bin += String.fromCharCode(c);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Why passkeys cannot work at this address or in this browser ('' when they can). */
export function passkeyProblem(): string {
  const host = location.hostname;
  if (/^\d+(\.\d+){3}$/.test(host) || host.startsWith('[')) {
    return host.startsWith('127.') || host === '[::1]'
      ? `Browsers do not allow passkeys at an IP address. Open CECI at ${location.origin.replace(host, 'localhost')} instead.`
      : 'Browsers do not allow passkeys at an IP address. Open CECI at a host name over HTTPS.';
  }
  if (!window.isSecureContext) return 'Browsers allow passkeys only over HTTPS.';
  if (!window.PublicKeyCredential) return 'This browser does not support passkeys.';
  return '';
}

/** Turns the browser's error into words, or null when the user cancelled. */
function explain(e: unknown): Error | null {
  if (!(e instanceof DOMException)) return e instanceof Error ? e : new Error(String(e));
  switch (e.name) {
    case 'NotAllowedError': // also a timeout; browsers do not say which
    case 'AbortError':
      return null;
    case 'InvalidStateError':
      return new Error('This device or password manager already has a passkey for your account here.');
    case 'SecurityError':
      return new Error('The browser does not allow passkeys at this address. The address must be a name, with a certificate the browser trusts.');
  }
  return new Error(e.message);
}

/** Signs in with a passkey. Returns null when the user cancelled. */
export async function signInWithPasskey(): Promise<Me | null> {
  const { publicKey: o } = await api.post('/v1/auth/passkey/login/start', { origin: location.origin });
  let c: PublicKeyCredential;
  try {
    c = (await navigator.credentials.get({ publicKey: { ...o, challenge: toBuffer(o.challenge) } })) as PublicKeyCredential;
  } catch (e) {
    const err = explain(e);
    if (err) throw err;
    return null;
  }
  const r = c.response as AuthenticatorAssertionResponse;
  return api.post<Me>('/v1/auth/passkey/login/finish', {
    id: c.id, rawId: fromBuffer(c.rawId), type: c.type,
    response: {
      clientDataJSON: fromBuffer(r.clientDataJSON), authenticatorData: fromBuffer(r.authenticatorData),
      signature: fromBuffer(r.signature), userHandle: fromBuffer(r.userHandle),
    },
  });
}

/** Makes a passkey for the signed-in user. Returns null when the user cancelled. */
export async function addPasskey(name: string, password: string, totp: string): Promise<Passkey | null> {
  const { publicKey: o } = await api.post('/v1/auth/passkeys/start', { name, password, totp, origin: location.origin });
  let c: PublicKeyCredential;
  try {
    c = (await navigator.credentials.create({
      publicKey: {
        ...o,
        challenge: toBuffer(o.challenge),
        user: { ...o.user, id: toBuffer(o.user.id) },
        excludeCredentials: (o.excludeCredentials ?? []).map((x: { id: string }) => ({ ...x, id: toBuffer(x.id) })),
      },
    })) as PublicKeyCredential;
  } catch (e) {
    const err = explain(e);
    if (err) throw err;
    return null;
  }
  const r = c.response as AuthenticatorAttestationResponse;
  return api.post<Passkey>('/v1/auth/passkeys/finish', {
    id: c.id, rawId: fromBuffer(c.rawId), type: c.type,
    response: {
      clientDataJSON: fromBuffer(r.clientDataJSON), attestationObject: fromBuffer(r.attestationObject),
      transports: r.getTransports?.() ?? [],
    },
  });
}
