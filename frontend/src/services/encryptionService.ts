/**
 * Colakin DeX Standalone Security Studio — Application Layer Encryption (ALE) Service
 * Hybrid RSA-OAEP (SHA-256) + AES-256-GCM using Web Crypto API.
 */

export interface EncryptedEnvelope {
  encrypted_key: string;
  iv: string;
  tag: string;
  ciphertext: string;
}

const KEY_CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes

let serverPublicKey: CryptoKey | null = null;
let serverPublicKeyFetchedAt = 0;
let serverKeyFetchPromise: Promise<CryptoKey> | null = null;

let clientPrivateKey: CryptoKey | null = null;
let clientPublicKeyPemHeader: string | null = null;
let clientKeyPromise: Promise<{ privateKey: CryptoKey; publicKeyHeader: string }> | null = null;

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function base64ToUint8Array(base64: string): Uint8Array<ArrayBuffer> {
  const clean = base64.replace(/\s+/g, '');
  const binary = atob(clean);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function toExactArrayBuffer(view: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(new ArrayBuffer(view.byteLength));
  copy.set(view);
  return copy.buffer;
}

function stripPemHeaders(pem: string): string {
  return pem
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/[\r\n\s]+/g, '');
}

export function isAleEnabled(): boolean {
  if (import.meta.env.VITE_ENABLE_ALE === 'false') {
    return false;
  }
  return typeof window !== 'undefined' && Boolean(window.crypto?.subtle);
}

export function clearServerKeyCache(): void {
  serverPublicKey = null;
  serverPublicKeyFetchedAt = 0;
  serverKeyFetchPromise = null;
}

async function ensureClientKeyPair(): Promise<{ privateKey: CryptoKey; publicKeyHeader: string }> {
  if (clientPrivateKey && clientPublicKeyPemHeader) {
    return { privateKey: clientPrivateKey, publicKeyHeader: clientPublicKeyPemHeader };
  }
  if (clientKeyPromise) {
    return clientKeyPromise;
  }

  clientKeyPromise = (async () => {
    const keyPair = await window.crypto.subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['encrypt', 'decrypt']
    );

    const spki = await window.crypto.subtle.exportKey('spki', keyPair.publicKey);
    const spkiBase64 = arrayBufferToBase64(spki);
    const headerPem = `-----BEGIN PUBLIC KEY-----${spkiBase64}-----END PUBLIC KEY-----`;

    clientPrivateKey = keyPair.privateKey;
    clientPublicKeyPemHeader = headerPem;
    return { privateKey: keyPair.privateKey, publicKeyHeader: headerPem };
  })();

  try {
    return await clientKeyPromise;
  } finally {
    clientKeyPromise = null;
  }
}

export async function getClientPublicKeyHeader(): Promise<string> {
  const { publicKeyHeader } = await ensureClientKeyPair();
  return publicKeyHeader;
}

async function fetchPublicKeyFromBackend(apiBase: string): Promise<string> {
  const cleanBase = apiBase.replace(/\/+$/, '');
  const rootBase = cleanBase.replace(/\/api\/v1$/, '');
  const candidates = [`${cleanBase}/meta/public-key`];
  if (rootBase !== cleanBase) {
    candidates.push(`${rootBase}/v1/meta/public-key`);
  } else if (!cleanBase.endsWith('/v1')) {
    candidates.push('/v1/meta/public-key');
  }

  let lastError: Error | null = null;
  for (const url of candidates) {
    try {
      const resp = await fetch(url, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        credentials: 'omit',
      });
      if (!resp.ok) {
        lastError = new Error(`Failed to fetch public key (${resp.status})`);
        continue;
      }
      const data = await resp.json();
      if (data?.public_key && typeof data.public_key === 'string') {
        return data.public_key;
      }
    } catch (err) {
      lastError = err instanceof Error ? err : new Error(String(err));
    }
  }
  throw lastError || new Error('Unable to retrieve server RSA public key for ALE.');
}

async function getServerPublicKey(apiBase: string): Promise<CryptoKey> {
  if (serverPublicKey && Date.now() - serverPublicKeyFetchedAt < KEY_CACHE_TTL_MS) {
    return serverPublicKey;
  }
  if (serverKeyFetchPromise) {
    return serverKeyFetchPromise;
  }

  serverKeyFetchPromise = (async () => {
    const pem = await fetchPublicKeyFromBackend(apiBase);
    const derBytes = base64ToUint8Array(stripPemHeaders(pem));
    const imported = await window.crypto.subtle.importKey(
      'spki',
      toExactArrayBuffer(derBytes),
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      false,
      ['encrypt']
    );
    serverPublicKey = imported;
    serverPublicKeyFetchedAt = Date.now();
    return imported;
  })();

  try {
    return await serverKeyFetchPromise;
  } finally {
    serverKeyFetchPromise = null;
  }
}

export async function encryptPayload(payload: unknown, apiBase: string): Promise<EncryptedEnvelope> {
  const pubKey = await getServerPublicKey(apiBase);
  const plaintextStr = typeof payload === 'string' ? payload : JSON.stringify(payload);
  const plaintextBytes = new TextEncoder().encode(plaintextStr);

  const aesKey = await window.crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
  const iv = window.crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12)));

  const encryptedFull = await window.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128 },
    aesKey,
    toExactArrayBuffer(plaintextBytes)
  );

  const encryptedBytes = new Uint8Array(encryptedFull);
  const tagStart = encryptedBytes.byteLength - 16;
  const ciphertextBytes = encryptedBytes.slice(0, tagStart);
  const tagBytes = encryptedBytes.slice(tagStart);

  const rawAesKey = await window.crypto.subtle.exportKey('raw', aesKey);
  const encryptedAesKey = await window.crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pubKey, rawAesKey);

  return {
    encrypted_key: arrayBufferToBase64(encryptedAesKey),
    iv: arrayBufferToBase64(iv.buffer),
    tag: arrayBufferToBase64(tagBytes.buffer),
    ciphertext: arrayBufferToBase64(ciphertextBytes.buffer),
  };
}

export async function decryptResponse<T = unknown>(envelope: EncryptedEnvelope): Promise<T> {
  const { privateKey } = await ensureClientKeyPair();
  const encryptedAesKey = base64ToUint8Array(envelope.encrypted_key);
  const iv = base64ToUint8Array(envelope.iv);
  const tag = base64ToUint8Array(envelope.tag);
  const ciphertext = base64ToUint8Array(envelope.ciphertext);

  const rawAesKey = await window.crypto.subtle.decrypt(
    { name: 'RSA-OAEP' },
    privateKey,
    toExactArrayBuffer(encryptedAesKey)
  );

  const aesKey = await window.crypto.subtle.importKey(
    'raw',
    rawAesKey,
    { name: 'AES-GCM' },
    false,
    ['decrypt']
  );

  const combined = new Uint8Array(new ArrayBuffer(ciphertext.byteLength + tag.byteLength));
  combined.set(ciphertext, 0);
  combined.set(tag, ciphertext.byteLength);

  const decryptedBuffer = await window.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toExactArrayBuffer(iv), tagLength: 128 },
    aesKey,
    combined.buffer
  );

  const decodedText = new TextDecoder().decode(decryptedBuffer);
  return JSON.parse(decodedText) as T;
}

export async function prepareAleHeadersAndBody(
  apiBase: string,
  method: string,
  headers: Record<string, string>,
  body?: BodyInit | null,
  options: { skipRequestEncryption?: boolean; skipResponseEncryption?: boolean } = {}
): Promise<{ headers: Record<string, string>; body?: BodyInit | null; payloadEncrypted: boolean }> {
  const nextHeaders = { ...headers };
  if (!isAleEnabled()) {
    return { headers: nextHeaders, body, payloadEncrypted: false };
  }

  const isFormData = typeof FormData !== 'undefined' && body instanceof FormData;
  if (!options.skipResponseEncryption) {
    nextHeaders['X-Client-Public-Key'] = await getClientPublicKeyHeader();
  }

  const upperMethod = (method || 'GET').toUpperCase();
  const hasEncryptableBody =
    !options.skipRequestEncryption &&
    !isFormData &&
    ['POST', 'PUT', 'PATCH'].includes(upperMethod) &&
    body !== undefined &&
    body !== null &&
    String(body).length > 0;

  if (hasEncryptableBody) {
    const envelope = await encryptPayload(body, apiBase);
    nextHeaders['Content-Type'] = 'application/json';
    nextHeaders['X-Encrypted-Payload'] = 'true';
    return {
      headers: nextHeaders,
      body: JSON.stringify(envelope),
      payloadEncrypted: true,
    };
  }

  return { headers: nextHeaders, body, payloadEncrypted: false };
}

export async function parseAleResponseJson<T = unknown>(resp: Response): Promise<T> {
  const data = await resp.json();
  const isEncryptedResp = (resp.headers.get('x-encrypted-response') || '').toLowerCase() === 'true';
  if (
    isEncryptedResp &&
    data &&
    typeof data === 'object' &&
    'encrypted_key' in data &&
    'ciphertext' in data
  ) {
    return decryptResponse<T>(data as EncryptedEnvelope);
  }
  return data as T;
}
