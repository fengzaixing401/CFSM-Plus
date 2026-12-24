// The probe secret is shared with agents and the JWT secret lives in D1.
// Neither is a vault key. A database backup alone must not decrypt SSH logins.
const utf8 = new TextEncoder();
export function vaultReady(env) {
  return typeof env.OPS_CREDENTIAL_KEY === 'string' && /^[a-f0-9]{64}$/i.test(env.OPS_CREDENTIAL_KEY);
}

export function validLogin({ method, credential }) {
  const limit = method === 'password' ? 4096 : method === 'publickey' ? 49152 : 0;
  return typeof credential === 'string' && credential.length > 0 && !credential.includes('\0') &&
    utf8.encode(credential).length <= limit;
}

async function key(env) {
  if (!vaultReady(env)) throw new Error('vault_unavailable');
  const raw = Uint8Array.from(env.OPS_CREDENTIAL_KEY.match(/../g), (x) => parseInt(x, 16));
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

function params(iv, { server, version, host, port, username, fingerprint, method }) {
  const context = ['cfsm-ssh-v1', server, version, host, port, username, fingerprint, method];
  return { name: 'AES-GCM', iv, additionalData: utf8.encode(JSON.stringify(context)) };
}

export async function sealLogin(env, target, credential) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(params(iv, target), await key(env), utf8.encode(credential));
  const bytes = new Uint8Array(12 + ciphertext.byteLength);
  bytes.set(iv);
  bytes.set(new Uint8Array(ciphertext), 12);
  let binary = '';
  for (let n = 0; n < bytes.length; n += 4096) binary += String.fromCharCode(...bytes.subarray(n, n + 4096));
  return btoa(binary);
}

export async function openLogin(env, row) {
  const bytes = Uint8Array.from(atob(row.sealed), (x) => x.charCodeAt(0));
  const plain = await crypto.subtle.decrypt(params(bytes.slice(0, 12), row), await key(env), bytes.slice(12));
  const auth = { method: row.method, credential: new TextDecoder('utf-8', { fatal: true }).decode(plain) };
  if (!validLogin(auth)) throw new Error('invalid_login');
  return auth;
}

// Translate the one initial saved-login frame inside the DO only. Never send a
// decrypted login back to a browser, into a ticket, or through an MCP response.
export function loginReceiver(bridge, auth, files) {
  let initial = true;
  return (frame) => {
    if (!initial || !auth) return bridge.receive(frame);
    initial = false;
    try {
      if (typeof frame !== 'string' || frame.length > 256) throw new Error();
      const msg = JSON.parse(frame);
      const fields = files ? ['type', 'method'] : ['type', 'method', 'cols', 'rows'];
      if (msg.type !== 'auth' || msg.method !== 'saved' || Object.keys(msg).some((k) => !fields.includes(k)))
        throw new Error();
      return bridge.receive(JSON.stringify({ ...msg, ...auth }));
    } catch {
      bridge.close('bad_frame');
      return Promise.resolve();
    } finally {
      auth = null;
    }
  };
}
