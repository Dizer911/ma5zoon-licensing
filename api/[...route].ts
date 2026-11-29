import { createHash, createPrivateKey, createPublicKey, sign, timingSafeEqual, verify } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createClient, type Client, type Transaction } from '@libsql/client';

const DAY_SECONDS = 24 * 60 * 60;
const MAX_OFFLINE_SECONDS = 2 * DAY_SECONDS;
const DEFAULT_MIN_SUPPORTED_VERSION = '1.0.42';
const TOKEN_ISSUER = 'ma5zoon-wms';
const TOKEN_AUDIENCE = 'ma5zoon-client';

type LicenseStatus = 'ACTIVE' | 'SUSPENDED' | 'REVOKED' | 'EXPIRED';

interface LicenseRecord {
  licenseKey: string;
  status: LicenseStatus;
  customerName?: string;
  maxDevices: number;
  offlineGraceDays?: number;
  expiresAt: string | null;
  minSupportedVersion: string;
  createdAt?: string;
  updatedAt?: string;
}

interface DeviceRecord {
  licenseKey: string;
  deviceId: string;
  displayDeviceId?: string;
  platform: 'desktop' | 'web';
  lastSyncAt: string;
  lastSeenAt: string;
  appVersion: string;
}

interface LicenseRequest extends IncomingMessage {
  body?: unknown;
}

interface ApiResponse {
  statusCode: number;
  body: Record<string, unknown>;
}

interface TokenClaims {
  licenseKey: string;
  deviceId: string;
  platform: 'desktop' | 'web';
  appVersion: string;
  iat: number;
  exp: number;
  iss: string;
  aud: string;
  issuedAt: string;
  offlineExpiresAt: string;
}

interface HandlerDependencies {
  env?: NodeJS.ProcessEnv;
  getClient?: () => Client;
}

class ConfigurationError extends Error {}

let sharedClient: Client | undefined;
let sharedClientIdentity = '';

function getTursoClient(env: NodeJS.ProcessEnv): Client {
  const url = String(env.TURSO_DATABASE_URL || '').trim();
  const authToken = String(env.TURSO_AUTH_TOKEN || '').trim();
  if (!url || !authToken) {
    throw new ConfigurationError('Turso is not configured.');
  }

  const identity = `${url}\0${authToken}`;
  if (!sharedClient || sharedClientIdentity !== identity) {
    sharedClient = createClient({ url, authToken });
    sharedClientIdentity = identity;
  }
  return sharedClient;
}

function readPem(value: string | undefined): string {
  return String(value || '').trim().replace(/\\n/g, '\n');
}

function getSigningKeys(env: NodeJS.ProcessEnv): {
  privateKey: ReturnType<typeof createPrivateKey>;
  publicKey: ReturnType<typeof createPublicKey>;
} {
  const privatePem = readPem(env.LICENSE_PRIVATE_KEY);
  const publicPem = readPem(env.LICENSE_PUBLIC_KEY);
  if (!privatePem || !publicPem) {
    throw new ConfigurationError('RS256 keys are not configured.');
  }

  try {
    const privateKey = createPrivateKey(privatePem);
    const publicKey = createPublicKey(publicPem);
    if (privateKey.asymmetricKeyType !== 'rsa' || publicKey.asymmetricKeyType !== 'rsa') {
      throw new ConfigurationError('RS256 keys must be RSA keys.');
    }

    const derivedPublicKey = createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
    const configuredPublicKey = publicKey.export({ format: 'der', type: 'spki' });
    if (
      !Buffer.isBuffer(derivedPublicKey) ||
      !Buffer.isBuffer(configuredPublicKey) ||
      derivedPublicKey.length !== configuredPublicKey.length ||
      !timingSafeEqual(derivedPublicKey, configuredPublicKey)
    ) {
      throw new ConfigurationError('RS256 keys do not match.');
    }
    return { privateKey, publicKey };
  } catch (error) {
    if (error instanceof ConfigurationError) throw error;
    throw new ConfigurationError('RS256 keys are invalid.');
  }
}

function normalizeLicenseKey(value: unknown): string {
  return String(value || '').trim().toUpperCase();
}

function normalizeDeviceId(value: unknown): string {
  return String(value || '').trim();
}

function hashDeviceId(deviceId: string): string {
  return createHash('sha256').update(deviceId).digest('hex');
}

function parseJson(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  try {
    return JSON.parse(value);
  } catch {
    return null;
  }
}

function asLicenseRecord(value: unknown, licenseKey: string): LicenseRecord | null {
  const parsed = parseJson(value);
  if (!parsed || typeof parsed !== 'object') return null;
  const record = parsed as Partial<LicenseRecord>;
  if (normalizeLicenseKey(record.licenseKey) !== licenseKey) return null;
  if (!['ACTIVE', 'SUSPENDED', 'REVOKED', 'EXPIRED'].includes(String(record.status))) return null;
  if (!Number.isFinite(Number(record.maxDevices)) || Number(record.maxDevices) < 1) return null;
  return record as LicenseRecord;
}

function asDeviceRecord(value: unknown): DeviceRecord | null {
  const parsed = parseJson(value);
  if (!parsed || typeof parsed !== 'object') return null;
  const record = parsed as Partial<DeviceRecord>;
  if (!record.licenseKey || !record.deviceId) return null;
  if (record.platform !== 'desktop' && record.platform !== 'web') return null;
  return record as DeviceRecord;
}

async function loadLicense(tx: Transaction, licenseKey: string): Promise<LicenseRecord | null> {
  const result = await tx.execute({
    sql: 'SELECT payload_json FROM erp_records WHERE collection = ? AND record_id = ? LIMIT 1',
    args: ['licenses', licenseKey],
  });
  return asLicenseRecord(result.rows[0]?.payload_json, licenseKey);
}

async function loadDevices(tx: Transaction, licenseKey: string): Promise<DeviceRecord[]> {
  const prefix = `${licenseKey}:`;
  const result = await tx.execute({
    sql: 'SELECT payload_json FROM erp_records WHERE collection = ? AND substr(record_id, 1, ?) = ?',
    args: ['license_devices', prefix.length, prefix],
  });
  return result.rows
    .map((row) => asDeviceRecord(row.payload_json))
    .filter((record): record is DeviceRecord => record !== null && normalizeLicenseKey(record.licenseKey) === licenseKey);
}

function getGraceSeconds(license: LicenseRecord): number {
  const parsed = Number(license.offlineGraceDays);
  const days = Number.isFinite(parsed) ? Math.floor(parsed) : 2;
  return Math.min(Math.max(days, 1), 2) * DAY_SECONDS;
}

function compareVersions(left: string, right: string): number {
  const a = left.split('.').map((part) => Number.parseInt(part, 10) || 0);
  const b = right.split('.').map((part) => Number.parseInt(part, 10) || 0);
  for (let index = 0; index < Math.max(a.length, b.length, 3); index++) {
    const delta = (a[index] || 0) - (b[index] || 0);
    if (delta !== 0) return delta;
  }
  return 0;
}

function makeOfflineToken(
  privateKey: ReturnType<typeof createPrivateKey>,
  license: LicenseRecord,
  deviceKey: string,
  platform: 'desktop' | 'web',
  appVersion: string,
  now: Date,
): string {
  const issuedAt = Math.floor(now.getTime() / 1000);
  const expiresAt = issuedAt + Math.min(getGraceSeconds(license), MAX_OFFLINE_SECONDS);
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({
    licenseKey: license.licenseKey,
    deviceId: deviceKey,
    platform,
    appVersion,
    iat: issuedAt,
    exp: expiresAt,
    iss: TOKEN_ISSUER,
    aud: TOKEN_AUDIENCE,
    issuedAt: now.toISOString(),
    offlineExpiresAt: new Date(expiresAt * 1000).toISOString(),
  })).toString('base64url');
  const signingInput = `${header}.${payload}`;
  const signature = sign('RSA-SHA256', Buffer.from(signingInput), privateKey).toString('base64url');
  return `${signingInput}.${signature}`;
}

function verifyOfflineToken(
  token: string,
  publicKey: ReturnType<typeof createPublicKey>,
): TokenClaims | null {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts.every(Boolean)) return null;
  try {
    const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')) as { alg?: string };
    if (header.alg !== 'RS256') return null;
    const signingInput = `${parts[0]}.${parts[1]}`;
    if (!verify('RSA-SHA256', Buffer.from(signingInput), publicKey, Buffer.from(parts[2], 'base64url'))) return null;

    const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as Partial<TokenClaims>;
    const issuedAtMs = Date.parse(String(claims.issuedAt || ''));
    const offlineExpiresAtMs = Date.parse(String(claims.offlineExpiresAt || ''));
    if (
      claims.iss !== TOKEN_ISSUER ||
      claims.aud !== TOKEN_AUDIENCE ||
      !claims.licenseKey ||
      !claims.deviceId ||
      (claims.platform !== 'desktop' && claims.platform !== 'web') ||
      !Number.isInteger(claims.iat) ||
      !Number.isInteger(claims.exp) ||
      !Number.isFinite(issuedAtMs) ||
      !Number.isFinite(offlineExpiresAtMs) ||
      offlineExpiresAtMs > issuedAtMs + MAX_OFFLINE_SECONDS * 1000 ||
      Number(claims.exp) * 1000 > offlineExpiresAtMs ||
      Number(claims.exp) - Number(claims.iat) > MAX_OFFLINE_SECONDS ||
      Number(claims.exp) <= Math.floor(Date.now() / 1000)
    ) {
      return null;
    }
    return claims as TokenClaims;
  } catch {
    return null;
  }
}

function publicLicense(license: LicenseRecord): Record<string, unknown> {
  return {
    licenseKey: license.licenseKey,
    status: license.status,
    customerName: license.customerName || '',
    maxDevices: Number(license.maxDevices),
    offlineGraceDays: Math.min(Math.max(Math.floor(Number(license.offlineGraceDays) || 2), 1), 2),
    expiresAt: license.expiresAt || null,
    minSupportedVersion: license.minSupportedVersion || DEFAULT_MIN_SUPPORTED_VERSION,
    createdAt: license.createdAt || '',
    updatedAt: license.updatedAt || '',
  };
}

function failure(status: string, message: string, statusCode = 403): ApiResponse {
  return { statusCode, body: { success: false, status, message } };
}

function checkLicense(license: LicenseRecord | null, appVersion: string): ApiResponse | null {
  if (!license) return failure('NOT_FOUND', 'رقم الترخيص غير موجود.', 404);
  if (license.status !== 'ACTIVE') {
    return failure(license.status, 'هذا الترخيص غير نشط حاليًا.');
  }
  if (license.expiresAt) {
    const expiresAt = Date.parse(license.expiresAt);
    if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
      return failure('EXPIRED', 'انتهت صلاحية الترخيص.');
    }
  }
  const minimumVersion = license.minSupportedVersion || DEFAULT_MIN_SUPPORTED_VERSION;
  if (compareVersions(appVersion, minimumVersion) < 0) {
    return failure('UPDATE_REQUIRED', `يجب تحديث التطبيق إلى الإصدار ${minimumVersion} على الأقل.`);
  }
  return null;
}

async function writeDevice(tx: Transaction, record: DeviceRecord): Promise<void> {
  const recordId = `${record.licenseKey}:${record.deviceId}`;
  const payload = JSON.stringify(record);
  const checksum = createHash('sha256').update(payload).digest('hex');
  await tx.execute({
    sql: `INSERT INTO erp_records (collection, record_id, branch_id, updated_at, payload_json, checksum)
          VALUES (?, ?, NULL, ?, ?, ?)
          ON CONFLICT(collection, record_id) DO UPDATE SET
            updated_at = excluded.updated_at,
            payload_json = excluded.payload_json,
            checksum = excluded.checksum`,
    args: ['license_devices', recordId, record.lastSyncAt, payload, checksum],
  });
}

async function inWriteTransaction(
  client: Client,
  operation: (tx: Transaction) => Promise<ApiResponse>,
): Promise<ApiResponse> {
  const tx = await client.transaction('write');
  try {
    const result = await operation(tx);
    if (result.statusCode >= 400) {
      await tx.rollback();
      return result;
    }
    await tx.commit();
    return result;
  } catch (error) {
    try {
      await tx.rollback();
    } catch (rollbackError) {
      console.error('[LICENSING API] Turso transaction rollback failed.', rollbackError instanceof Error ? rollbackError.name : 'unknown');
    }
    throw error;
  }
}

function validateInput(body: Record<string, unknown>): {
  licenseKey: string;
  deviceId: string;
  appVersion: string;
  platform: 'desktop' | 'web';
} | null {
  const licenseKey = normalizeLicenseKey(body.licenseKey);
  const deviceId = normalizeDeviceId(body.deviceId);
  const appVersion = String(body.appVersion || '').trim();
  const platform = body.platform === 'web' ? 'web' : 'desktop';
  if (
    !licenseKey ||
    licenseKey.length > 128 ||
    deviceId.length < 16 ||
    deviceId.length > 256 ||
    !/^\d+\.\d+\.\d+$/.test(appVersion) ||
    (body.platform !== undefined && body.platform !== 'desktop' && body.platform !== 'web')
  ) {
    return null;
  }
  return { licenseKey, deviceId, appVersion, platform };
}

async function activate(
  client: Client,
  env: NodeJS.ProcessEnv,
  input: NonNullable<ReturnType<typeof validateInput>>,
): Promise<ApiResponse> {
  const keys = getSigningKeys(env);
  return inWriteTransaction(client, async (tx) => {
    const license = await loadLicense(tx, input.licenseKey);
    const invalidLicense = checkLicense(license, input.appVersion);
    if (invalidLicense) return invalidLicense;
    if (!license) return failure('NOT_FOUND', 'رقم الترخيص غير موجود.', 404);

    const deviceKey = hashDeviceId(input.deviceId);
    const devices = await loadDevices(tx, input.licenseKey);
    const existingDevice = devices.find((device) => device.deviceId === deviceKey);
    if (!existingDevice && devices.length >= Number(license.maxDevices)) {
      return failure('DEVICE_LIMIT', 'تم الوصول إلى الحد المسموح للأجهزة بهذا الترخيص.');
    }

    const now = new Date();
    const record: DeviceRecord = {
      licenseKey: input.licenseKey,
      deviceId: deviceKey,
      displayDeviceId: input.deviceId,
      platform: input.platform,
      lastSyncAt: now.toISOString(),
      lastSeenAt: now.toISOString(),
      appVersion: input.appVersion,
    };
    const token = makeOfflineToken(keys.privateKey, license, deviceKey, input.platform, input.appVersion, now);
    await writeDevice(tx, record);
    return {
      statusCode: 200,
      body: { success: true, token, license: publicLicense(license), serverTime: now.toISOString() },
    };
  });
}

async function sync(
  client: Client,
  env: NodeJS.ProcessEnv,
  input: NonNullable<ReturnType<typeof validateInput>>,
): Promise<ApiResponse> {
  const keys = getSigningKeys(env);
  return inWriteTransaction(client, async (tx) => {
    const license = await loadLicense(tx, input.licenseKey);
    const invalidLicense = checkLicense(license, input.appVersion);
    if (invalidLicense) return invalidLicense;
    if (!license) return failure('NOT_FOUND', 'رقم الترخيص غير موجود.', 404);

    const deviceKey = hashDeviceId(input.deviceId);
    const devices = await loadDevices(tx, input.licenseKey);
    if (!devices.some((device) => device.deviceId === deviceKey)) {
      return failure('DEVICE_NOT_REGISTERED', 'تم تصفير أجهزة هذا الترخيص. يلزم تفعيل الجهاز مرة أخرى.');
    }

    const now = new Date();
    const token = makeOfflineToken(keys.privateKey, license, deviceKey, input.platform, input.appVersion, now);
    await writeDevice(tx, {
      licenseKey: input.licenseKey,
      deviceId: deviceKey,
      displayDeviceId: input.deviceId,
      platform: input.platform,
      lastSyncAt: now.toISOString(),
      lastSeenAt: now.toISOString(),
      appVersion: input.appVersion,
    });
    return { statusCode: 200, body: { success: true, status: 'ACTIVE', token, serverTime: now.toISOString() } };
  });
}

function parseBody(req: LicenseRequest): Record<string, unknown> | null {
  const value = req.body;
  if (value && typeof value === 'object' && !Buffer.isBuffer(value) && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  if (typeof value === 'string' || Buffer.isBuffer(value)) {
    try {
      const parsed = JSON.parse(String(value));
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        ? parsed as Record<string, unknown>
        : null;
    } catch {
      return null;
    }
  }
  return null;
}

function sendJson(res: ServerResponse, statusCode: number, body: Record<string, unknown>): void {
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.end(JSON.stringify(body));
}

function errorResponse(error: unknown): ApiResponse {
  if (error instanceof ConfigurationError) {
    return {
      statusCode: 503,
      body: { success: false, status: 'SERVER_MISCONFIGURED', message: 'خادم الترخيص غير مهيأ بإعدادات Turso ومفاتيح RS256 صالحة.' },
    };
  }
  console.error('[LICENSING API] Request failed.', error instanceof Error ? error.name : 'unknown');
  return {
    statusCode: 503,
    body: { success: false, status: 'SERVICE_UNAVAILABLE', message: 'تعذر الاتصال بخدمة الترخيص. حاول مرة أخرى.' },
  };
}

export function createLicensingHandler(dependencies: HandlerDependencies = {}) {
  const env = dependencies.env || process.env;
  const getClient = dependencies.getClient || (() => getTursoClient(env));

  return async (req: LicenseRequest, res: ServerResponse): Promise<void> => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    const pathname = new URL(req.url || '/', 'https://vercel.invalid').pathname.replace(/\/+$/, '').toLowerCase();
    const method = String(req.method || 'GET').toUpperCase();

    if (pathname === '/api/licensing/public-config' && method === 'GET') {
      sendJson(res, 200, {
        serverTime: new Date().toISOString(),
        minSupportedVersion: DEFAULT_MIN_SUPPORTED_VERSION,
        offlineGraceDays: 2,
      });
      return;
    }

    const isActivate = pathname === '/api/licensing/activate';
    const isSync = pathname === '/api/licensing/sync' || pathname === '/api/licensing/heartbeat';
    const isVerify = pathname === '/api/licensing/verify';
    if (!isActivate && !isSync && !isVerify) {
      sendJson(res, 404, { success: false, message: 'المسار المطلوب غير موجود.' });
      return;
    }
    if (method !== 'POST') {
      sendJson(res, 405, { success: false, message: 'طريقة الطلب غير مسموحة.' });
      return;
    }

    const body = parseBody(req);
    if (!body) {
      sendJson(res, 400, { success: false, status: 'INVALID_REQUEST', message: 'بيانات الطلب غير صالحة.' });
      return;
    }

    let input = validateInput(body);
    if (isVerify) {
      const token = String(body.token || '').trim();
      if (!token || token.length > 8192) {
        sendJson(res, 400, { success: false, status: 'INVALID_REQUEST', message: 'رمز الترخيص غير صالح.' });
        return;
      }
      try {
        const { publicKey } = getSigningKeys(env);
        const claims = verifyOfflineToken(token, publicKey);
        if (!claims || claims.deviceId !== hashDeviceId(normalizeDeviceId(body.deviceId))) {
          sendJson(res, 401, { success: false, status: 'INVALID_TOKEN', message: 'رمز الترخيص غير صالح أو منتهي.' });
          return;
        }
        input = validateInput({
          licenseKey: claims.licenseKey,
          deviceId: body.deviceId,
          appVersion: claims.appVersion,
          platform: claims.platform,
        });
      } catch (error) {
        const response = errorResponse(error);
        sendJson(res, response.statusCode, response.body);
        return;
      }
    }

    if (!input) {
      sendJson(res, 400, { success: false, status: 'INVALID_REQUEST', message: 'رقم الترخيص أو معرف الجهاز أو إصدار التطبيق غير صالح.' });
      return;
    }

    try {
      const result = isActivate
        ? await activate(getClient(), env, input)
        : await sync(getClient(), env, input);
      sendJson(res, result.statusCode, result.body);
    } catch (error) {
      const response = errorResponse(error);
      sendJson(res, response.statusCode, response.body);
    }
  };
}

export default createLicensingHandler();
