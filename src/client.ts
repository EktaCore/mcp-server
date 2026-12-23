import { isIP } from "node:net";
import {
  MAX_ERROR_TEXT_LENGTH,
  sanitizeAttestationResponse,
  sanitizeDetectionResponse,
  sanitizeProfileResponse,
  sanitizeText,
} from "./sanitize.js";
import type {
  SanitizedAttestationResult,
  SanitizedDetectionResult,
  SanitizedProfileAlbumResult,
} from "./sanitize.js";

export const DEFAULT_API_BASE = "https://ektacore.com";
export const DEFAULT_TIMEOUT_MS = 30_000;
export const MAX_IMAGE_BYTES = 15 * 1024 * 1024;
export const MAX_IMAGE_BASE64_LENGTH = 21_000_000;
export const MAX_ERROR_RESPONSE_CHARS = MAX_ERROR_TEXT_LENGTH;

export class EktaCoreConfigError extends Error {
  readonly code: string;

  constructor(message: string, code = "MISSING_API_KEY") {
    super(message);
    this.name = "EktaCoreConfigError";
    this.code = code;
  }
}

export class EktaCoreValidationError extends Error {
  readonly code: string;

  constructor(message: string, code = "VALIDATION_ERROR") {
    super(message);
    this.name = "EktaCoreValidationError";
    this.code = code;
  }
}

export class EktaCoreApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly detail: unknown;
  readonly retryAfterSeconds?: number;

  constructor(
    message: string,
    status: number,
    code: string,
    detail?: unknown,
    retryAfterSeconds?: number,
  ) {
    super(message);
    this.name = "EktaCoreApiError";
    this.status = status;
    this.code = code;
    this.detail = detail;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export interface EktaCoreConfig {
  apiKey: string;
  apiBase: string;
  timeoutMs: number;
}

export interface EktaCoreClientOptions {
  apiKey: string;
  apiBase?: string;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
}

export interface VerifyFaceAuthenticityInput {
  image_url?: string;
  image_base64?: string;
  strict_mode?: boolean;
  enforce_ingress_contract?: boolean;
  shadow_soft_ingress?: boolean;
}

export interface VerifyProfileAlbumInput {
  profile_id?: string;
  image_urls: string[];
  strict_mode?: boolean;
  enforce_ingress_contract?: boolean;
  shadow_soft_ingress?: boolean;
}

export interface IssueArt50AttestationInput {
  image_url?: string;
  image_base64?: string;
  strict_mode?: boolean;
  enforce_ingress_contract?: boolean;
  shadow_soft_ingress?: boolean;
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split(".").map((octet) => Number(octet));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateOrReservedIp(host: string): boolean {
  const cleanHost = host.split("%")[0];
  const ipVersion = isIP(cleanHost);
  if (ipVersion === 4) {
    return isPrivateOrReservedIpv4(cleanHost);
  }
  if (ipVersion === 6) {
    const lower = cleanHost.toLowerCase();
    if (lower === "::" || lower === "::1") {
      return true;
    }
    if (lower.startsWith("::ffff:")) {
      const mapped = lower.slice("::ffff:".length);
      if (isIP(mapped) === 4) {
        return isPrivateOrReservedIpv4(mapped);
      }
      const hexParts = mapped.split(":");
      if (hexParts.length === 2) {
        const hi = Number.parseInt(hexParts[0], 16);
        const lo = Number.parseInt(hexParts[1], 16);
        if (Number.isFinite(hi) && Number.isFinite(lo)) {
          const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return isPrivateOrReservedIpv4(ipv4);
        }
      }
      return true;
    }
    const firstHextet = Number.parseInt(lower.split(":")[0] || "0", 16);
    if (!Number.isFinite(firstHextet)) {
      return true;
    }
    if ((firstHextet & 0xfe00) === 0xfc00) return true;
    if ((firstHextet & 0xffc0) === 0xfe80) return true;
    if ((firstHextet & 0xff00) === 0xff00) return true;
    if (lower.startsWith("100::") || lower.startsWith("2001:db8:")) return true;
  }
  return false;
}

export function validateApiBaseUrl(rawBase: string): string {
  const candidate = rawBase.trim() || DEFAULT_API_BASE;
  if (candidate.includes("?") || candidate.includes("#")) {
    throw new EktaCoreConfigError(
      "EKTACORE_API_BASE must not contain query strings or URL fragments.",
      "INVALID_API_BASE",
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new EktaCoreConfigError(
      `Invalid EKTACORE_API_BASE "${sanitizeText(candidate, 256)}". Expected an https:// URL.`,
      "INVALID_API_BASE",
    );
  }

  if (parsed.username || parsed.password) {
    throw new EktaCoreConfigError(
      "EKTACORE_API_BASE must not contain embedded URL credentials.",
      "INVALID_API_BASE",
    );
  }
  if (parsed.search || parsed.hash) {
    throw new EktaCoreConfigError(
      "EKTACORE_API_BASE must not contain query strings or URL fragments.",
      "INVALID_API_BASE",
    );
  }

  const rawHost = parsed.hostname.toLowerCase().replace(/\.$/, "");
  const bareHost =
    rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
  const isLocalhost = bareHost === "localhost" || bareHost === "127.0.0.1";

  if (parsed.protocol === "http:") {
    if (!isLocalhost) {
      throw new EktaCoreConfigError(
        'Invalid EKTACORE_API_BASE protocol "http:". Only https:// is supported (http:// is permitted only for localhost or 127.0.0.1).',
        "INVALID_API_BASE",
      );
    }
  } else if (parsed.protocol !== "https:") {
    throw new EktaCoreConfigError(
      `Invalid EKTACORE_API_BASE protocol "${sanitizeText(parsed.protocol, 32)}". Only https:// is supported.`,
      "INVALID_API_BASE",
    );
  }

  if (!isLocalhost && isPrivateOrReservedIp(bareHost)) {
    throw new EktaCoreConfigError(
      `Invalid EKTACORE_API_BASE host "${sanitizeText(bareHost, 128)}". Private or reserved IP literals are not permitted.`,
      "INVALID_API_BASE",
    );
  }

  return parsed.toString().replace(/\/+$/, "");
}

export function resolveConfig(
  env: Record<string, string | undefined> = process.env,
): EktaCoreConfig {
  const apiKey = env.EKTACORE_API_KEY?.trim() ?? "";
  if (!apiKey) {
    throw new EktaCoreConfigError(
      "EKTACORE_API_KEY environment variable is required. " +
        "Set EKTACORE_API_KEY to your EktaCore API key (ek_test_... or ek_live_...). " +
        "Request API access at https://ektacore.com/#api (URL and profile endpoints require a B2B key).",
      "MISSING_API_KEY",
    );
  }

  const apiBase = validateApiBaseUrl(env.EKTACORE_API_BASE ?? "");

  let timeoutMs = DEFAULT_TIMEOUT_MS;
  const rawTimeout = env.EKTACORE_TIMEOUT_MS?.trim();
  if (rawTimeout) {
    const parsedTimeout = Number(rawTimeout);
    if (!Number.isFinite(parsedTimeout) || parsedTimeout <= 0) {
      throw new EktaCoreConfigError(
        `Invalid EKTACORE_TIMEOUT_MS "${sanitizeText(rawTimeout, 64)}". Must be a positive number in milliseconds.`,
        "INVALID_TIMEOUT",
      );
    }
    timeoutMs = parsedTimeout;
  }

  return { apiKey, apiBase, timeoutMs };
}

export function validateHttpUrl(rawUrl: string, fieldName = "image_url"): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new EktaCoreValidationError(`${fieldName} must be a non-empty URL.`);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new EktaCoreValidationError(`${fieldName} is not a valid URL.`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new EktaCoreValidationError(
      `${fieldName} must use http:// or https:// protocol.`,
    );
  }
  return trimmed;
}

export function decodeBase64Image(input: string): {
  bytes: Uint8Array;
  mimeType: string;
  filename: string;
} {
  if (input.length > MAX_IMAGE_BASE64_LENGTH) {
    throw new EktaCoreValidationError(
      `image_base64 length (${input.length} characters) exceeds maximum allowed limit (${MAX_IMAGE_BASE64_LENGTH}).`,
    );
  }
  const trimmed = input.trim();
  if (!trimmed) {
    throw new EktaCoreValidationError("image_base64 must not be empty.");
  }

  let declaredMime: string | undefined;
  let b64Payload = trimmed;

  const dataUriMatch = /^data:(image\/[a-zA-Z0-9.+-]+);base64,(.+)$/s.exec(trimmed);
  if (dataUriMatch) {
    declaredMime = dataUriMatch[1].toLowerCase();
    b64Payload = dataUriMatch[2];
  } else if (trimmed.startsWith("data:")) {
    throw new EktaCoreValidationError(
      "image_base64 data URI must have format data:image/<type>;base64,<payload>.",
    );
  }

  const compact = b64Payload.replace(/\s+/g, "");
  if (!compact || compact.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(compact)) {
    throw new EktaCoreValidationError("image_base64 is not valid base64-encoded data.");
  }

  const buf = Buffer.from(compact, "base64");
  if (buf.byteLength === 0) {
    throw new EktaCoreValidationError("Decoded image_base64 payload is empty.");
  }
  if (buf.byteLength > MAX_IMAGE_BYTES) {
    throw new EktaCoreValidationError(
      `Decoded image size (${buf.byteLength} bytes) exceeds 15 MB limit.`,
    );
  }

  const detected = detectMimeAndFilename(buf, declaredMime);
  return {
    bytes: new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength),
    mimeType: detected.mimeType,
    filename: detected.filename,
  };
}

function detectMimeAndFilename(
  buf: Buffer,
  declaredMime?: string,
): { mimeType: string; filename: string } {
  if (
    buf.length >= 4 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47
  ) {
    return { mimeType: "image/png", filename: "portrait.png" };
  }
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { mimeType: "image/jpeg", filename: "portrait.jpg" };
  }
  if (
    buf.length >= 12 &&
    buf.toString("ascii", 0, 4) === "RIFF" &&
    buf.toString("ascii", 8, 12) === "WEBP"
  ) {
    return { mimeType: "image/webp", filename: "portrait.webp" };
  }

  if (declaredMime === "image/png") {
    return { mimeType: "image/png", filename: "portrait.png" };
  }
  if (declaredMime === "image/webp") {
    return { mimeType: "image/webp", filename: "portrait.webp" };
  }
  return { mimeType: declaredMime || "image/jpeg", filename: "portrait.jpg" };
}

function parseRetryAfter(headerValue: string | null, bodyObj: Record<string, unknown> | null): number | undefined {
  if (bodyObj && typeof bodyObj.retry_after_seconds === "number" && Number.isFinite(bodyObj.retry_after_seconds)) {
    return bodyObj.retry_after_seconds;
  }
  if (headerValue) {
    const parsed = Number(headerValue);
    if (Number.isFinite(parsed) && parsed >= 0) {
      return parsed;
    }
  }
  return undefined;
}

function extractErrorDetailText(detail: unknown): string {
  if (typeof detail === "string") {
    return detail;
  }
  if (detail && typeof detail === "object") {
    const record = detail as Record<string, unknown>;
    const msg = typeof record.message === "string" ? record.message : "";
    const err = typeof record.error === "string" ? record.error : "";
    if (err && msg) return `${err}: ${msg}`;
    if (msg) return msg;
    if (err) return err;
    return JSON.stringify(detail);
  }
  return "";
}

async function readLimitedResponseText(
  response: Response,
  maxChars = MAX_ERROR_RESPONSE_CHARS,
): Promise<string> {
  try {
    if (response.body && typeof response.body.getReader === "function") {
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let collected = "";
      try {
        while (collected.length < maxChars) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) {
            collected += decoder.decode(value, { stream: true });
          }
        }
        collected += decoder.decode();
      } finally {
        await reader.cancel().catch(() => {});
      }
      return collected.slice(0, maxChars);
    }
    const text = await response.text();
    return text.slice(0, maxChars);
  } catch {
    return "";
  }
}

async function mapHttpErrorResponse(response: Response): Promise<EktaCoreApiError> {
  const status = response.status;
  const rawText = await readLimitedResponseText(response, MAX_ERROR_RESPONSE_CHARS);
  let parsedBody: Record<string, unknown> | null = null;
  if (rawText) {
    try {
      const parsed: unknown = JSON.parse(rawText);
      if (parsed && typeof parsed === "object") {
        parsedBody = parsed as Record<string, unknown>;
      }
    } catch {
      parsedBody = null;
    }
  }

  const sanitizedRawText = sanitizeText(rawText, MAX_ERROR_RESPONSE_CHARS);
  const sanitizedStatusText = sanitizeText(response.statusText || "", 128);
  const detail = parsedBody?.detail ?? parsedBody?.error ?? (sanitizedRawText || sanitizedStatusText);
  const detailText = sanitizeText(extractErrorDetailText(detail), MAX_ERROR_RESPONSE_CHARS);
  const retryAfter = parseRetryAfter(response.headers.get("retry-after"), parsedBody);

  if (status === 400) {
    return new EktaCoreApiError(
      detailText || "Bad request: invalid image or URL parameter.",
      status,
      "INVALID_REQUEST",
      detail,
    );
  }
  if (status === 401 || status === 403) {
    return new EktaCoreApiError(
      detailText ||
        "Authentication failed: check that EKTACORE_API_KEY is valid and authorized for this endpoint.",
      status,
      "AUTH_ERROR",
      detail,
    );
  }
  if (status === 413) {
    return new EktaCoreApiError(
      detailText || "Image payload exceeds the 15 MB upload limit.",
      status,
      "PAYLOAD_TOO_LARGE",
      detail,
    );
  }
  if (status === 422) {
    const guidance =
      " Submit a higher-resolution, clearly framed portrait image, or set shadow_soft_ingress=true.";
    return new EktaCoreApiError(
      sanitizeText(
        (detailText || "Input failed optical ingress resolution contract.") + guidance,
        MAX_ERROR_RESPONSE_CHARS,
      ),
      status,
      "INGRESS_CONTRACT_VIOLATION",
      detail,
    );
  }
  if (status === 429) {
    return new EktaCoreApiError(
      detailText || "Rate limit or scan quota exceeded. Retry later or upgrade your API plan.",
      status,
      "RATE_LIMIT_OR_QUOTA_EXCEEDED",
      detail,
      retryAfter,
    );
  }
  if (status >= 500) {
    return new EktaCoreApiError(
      detailText || "EktaCore API is temporarily unavailable. Please retry shortly.",
      status,
      "SERVICE_UNAVAILABLE",
      detail,
      retryAfter ?? 30,
    );
  }

  return new EktaCoreApiError(
    detailText || `EktaCore API returned unexpected HTTP ${status}.`,
    status,
    "UPSTREAM_HTTP_ERROR",
    detail,
  );
}

export class EktaCoreClient {
  readonly apiKey: string;
  readonly apiBase: string;
  readonly timeoutMs: number;
  private readonly fetchFn: typeof fetch;

  constructor(options: EktaCoreClientOptions) {
    const apiKey = options.apiKey?.trim() ?? "";
    if (!apiKey) {
      throw new EktaCoreConfigError(
        "EKTACORE_API_KEY is required. " +
          "Set EKTACORE_API_KEY to your EktaCore API key (ek_test_... or ek_live_...).",
        "MISSING_API_KEY",
      );
    }

    const base = validateApiBaseUrl(options.apiBase ?? "");
    this.apiKey = apiKey;
    this.apiBase = base;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchFn = options.fetchFn ?? globalThis.fetch;

    if (typeof this.fetchFn !== "function") {
      throw new EktaCoreConfigError(
        "Global fetch is unavailable. Node.js 18+ is required.",
        "FETCH_UNAVAILABLE",
      );
    }
  }

  private async requestJson(path: string, init: RequestInit): Promise<unknown> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const headers = new Headers(init.headers);
      headers.set("X-API-Key", this.apiKey);
      headers.set("Accept", "application/json");
      headers.set("User-Agent", "ektacore-mcp-server/1.0.4");

      const response = await this.fetchFn(`${this.apiBase}${path}`, {
        ...init,
        headers,
        redirect: "error",
        signal: controller.signal,
      });

      if (!response.ok) {
        throw await mapHttpErrorResponse(response);
      }

      return await response.json();
    } catch (error) {
      if (error instanceof EktaCoreApiError) {
        throw error;
      }
      if (error instanceof Error && error.name === "AbortError") {
        throw new EktaCoreApiError(
          `Request to EktaCore API timed out after ${this.timeoutMs} ms.`,
          504,
          "TIMEOUT",
        );
      }
      const message = sanitizeText(
        error instanceof Error ? error.message : String(error),
        MAX_ERROR_RESPONSE_CHARS,
      );
      throw new EktaCoreApiError(
        `Network error communicating with EktaCore API: ${message}`,
        503,
        "NETWORK_ERROR",
      );
    } finally {
      clearTimeout(timer);
    }
  }

  private async analyzeSingleImage(
    input: VerifyFaceAuthenticityInput,
    includeAttestation: boolean,
  ): Promise<unknown> {
    const hasUrl = typeof input.image_url === "string" && input.image_url.trim().length > 0;
    const hasBase64 =
      typeof input.image_base64 === "string" && input.image_base64.trim().length > 0;

    if (!hasUrl && !hasBase64) {
      throw new EktaCoreValidationError(
        "At least one of image_url or image_base64 must be provided.",
      );
    }
    if (hasUrl && hasBase64) {
      throw new EktaCoreValidationError(
        "Provide either image_url or image_base64, not both.",
      );
    }

    const strictMode = Boolean(input.strict_mode);
    const enforceIngress = Boolean(input.enforce_ingress_contract);
    const shadowSoft = Boolean(input.shadow_soft_ingress);

    if (hasUrl) {
      const imageUrl = validateHttpUrl(input.image_url!, "image_url");
      return await this.requestJson("/api/v1/analyze/url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          image_url: imageUrl,
          strict_mode: strictMode,
          include_heatmap: false,
          enforce_ingress_contract: enforceIngress,
          shadow_soft_ingress: shadowSoft,
          include_attestation: includeAttestation,
        }),
      });
    }

    const decoded = decodeBase64Image(input.image_base64!);
    const form = new FormData();
    const copy = new Uint8Array(decoded.bytes.byteLength);
    copy.set(decoded.bytes);
    form.append("file", new Blob([copy.buffer], { type: decoded.mimeType }), decoded.filename);

    const params = new URLSearchParams({
      include_heatmap: "false",
      include_attestation: includeAttestation ? "true" : "false",
      strict_mode: strictMode ? "true" : "false",
      enforce_ingress_contract: enforceIngress ? "true" : "false",
      shadow_soft_ingress: shadowSoft ? "true" : "false",
    });

    return await this.requestJson(`/api/v1/analyze?${params.toString()}`, {
      method: "POST",
      body: form,
    });
  }

  async verifyFaceAuthenticity(
    input: VerifyFaceAuthenticityInput,
  ): Promise<SanitizedDetectionResult> {
    const raw = await this.analyzeSingleImage(input, false);
    return sanitizeDetectionResponse(raw);
  }

  async verifyProfileAlbum(
    input: VerifyProfileAlbumInput,
  ): Promise<SanitizedProfileAlbumResult> {
    if (!Array.isArray(input.image_urls) || input.image_urls.length < 2 || input.image_urls.length > 10) {
      throw new EktaCoreValidationError(
        "image_urls must contain between 2 and 10 public HTTP/HTTPS image URLs.",
      );
    }

    const normalizedUrls = input.image_urls.map((u, idx) =>
      validateHttpUrl(String(u ?? ""), `image_urls[${idx}]`),
    );

    const payload: Record<string, unknown> = {
      image_urls: normalizedUrls,
      strict_mode: Boolean(input.strict_mode),
      enforce_ingress_contract: Boolean(input.enforce_ingress_contract),
      shadow_soft_ingress: Boolean(input.shadow_soft_ingress),
    };
    if (typeof input.profile_id === "string" && input.profile_id.trim().length > 0) {
      payload.profile_id = input.profile_id.trim();
    }

    const raw = await this.requestJson("/api/v1/analyze/profile", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    return sanitizeProfileResponse(raw);
  }

  async issueArt50Attestation(
    input: IssueArt50AttestationInput,
  ): Promise<SanitizedAttestationResult> {
    const raw = await this.analyzeSingleImage(input, true);
    return sanitizeAttestationResponse(raw);
  }
}

export function createEktaCoreClientFromEnv(
  env: Record<string, string | undefined> = process.env,
  overrides?: { fetchFn?: typeof fetch },
): EktaCoreClient {
  const config = resolveConfig(env);
  return new EktaCoreClient({
    apiKey: config.apiKey,
    apiBase: config.apiBase,
    timeoutMs: config.timeoutMs,
    fetchFn: overrides?.fetchFn,
  });
}
