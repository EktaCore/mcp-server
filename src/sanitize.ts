/**
 * Client-side response sanitization for EktaCore MCP tools.
 *
 * Enforces the Public/MCP sanitized output contract and bounds output strings.
 */

export const MAX_SUMMARY_LENGTH = 512;
export const MAX_DESCRIPTION_LENGTH = 512;
export const MAX_URL_LENGTH = 2048;
export const MAX_ID_LENGTH = 128;
export const MAX_LABEL_LENGTH = 64;
export const MAX_TOKEN_LENGTH = 4096;
export const MAX_SIGNATURE_LENGTH = 512;
export const MAX_ERROR_TEXT_LENGTH = 2048;

const MAX_PAYLOAD_DEPTH = 16;
const UNSAFE_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export function sanitizeText(value: string, maxLength = MAX_SUMMARY_LENGTH): string {
  const cleaned = value
    .replace(/[\r\n\t]+/g, " ")
    .replace(/[\u0000-\u001F\u007F]/g, "")
    .trim();
  return cleaned.length <= maxLength ? cleaned : cleaned.slice(0, maxLength);
}

export function sanitizeIdentifierOrUrl(value: string, maxLength = MAX_URL_LENGTH): string {
  const cleaned = value.replace(/[\u0000-\u001F\u007F]/g, "").trim();
  return cleaned.length <= maxLength ? cleaned : cleaned.slice(0, maxLength);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function deepStripUnsafeKeys(value: unknown, depth = 0): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (depth >= MAX_PAYLOAD_DEPTH) {
    return null;
  }
  if (Array.isArray(value)) {
    return value.map((item) => deepStripUnsafeKeys(item, depth + 1));
  }
  if (!isPlainObject(value)) {
    return null;
  }
  const clean: Record<string, unknown> = {};
  for (const key of Object.keys(value)) {
    if (UNSAFE_OBJECT_KEYS.has(key)) {
      continue;
    }
    Object.defineProperty(clean, key, {
      value: deepStripUnsafeKeys(value[key], depth + 1),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return clean;
}

export type Verdict = "Authentic" | "Suspicious" | "Uncertain";
export type ConfidenceTier = "high" | "moderate" | "inconclusive";
export type RecommendedAction =
  | "APPROVE"
  | "STEP_UP_LIVENESS"
  | "BLOCK_OR_REVIEW";

export type ProfileVerdict =
  | "VERIFIED_AUTHENTIC"
  | "FLAGGED_SYNTHETIC"
  | "INCONCLUSIVE";
export type ProfileAction = "PASS" | "BLOCK" | "STEP_UP";

export interface SanitizedFinding {
  description: string;
  severity: string;
  group: string;
}

export interface SanitizedDetectionResult {
  verdict: Verdict;
  confidence_tier: ConfidenceTier;
  safe_harbor: boolean;
  recommended_action: RecommendedAction;
  ingress_verdict: string;
  faces_detected: number;
  summary: string;
  findings: SanitizedFinding[];
  processing_time_ms: number;
  model_version: string;
}

export interface SanitizedProfilePhoto {
  photo_index: number;
  image_url: string;
  verdict: Verdict;
  confidence_tier: ConfidenceTier;
  safe_harbor: boolean;
  recommended_action: RecommendedAction;
  faces_detected: number;
  summary: string;
  processing_time_ms: number;
}

export interface SanitizedProfileAlbumResult {
  profile_id: string | null;
  profile_verdict: ProfileVerdict;
  action: ProfileAction;
  confidence_tier: ConfidenceTier;
  safe_harbor: boolean;
  summary: string;
  primary_reason: string;
  photos_submitted: number;
  photos_analyzed: number;
  processing_time_ms: number;
  photos: SanitizedProfilePhoto[];
  model_version: string;
}

export interface SignedAttestationToken {
  token: string;
  payload: Record<string, unknown>;
  signature: string;
  algorithm: string;
}

export interface SanitizedAttestationResult extends SanitizedDetectionResult {
  eu_ai_act_art50: {
    article: string;
    classification:
      | "AUTHENTIC_HUMAN_CAPTURE"
      | "SYNTHETIC_MEDIA_DETECTED"
      | "INCONCLUSIVE_SAFE_HARBOR";
    transparency_disclosure_required: boolean;
    token_issued: boolean;
    token_standard: string;
  };
  attestation_token: SignedAttestationToken | null;
}

function normalizeVerdict(rawVerdict: unknown): Verdict {
  if (rawVerdict === "Authentic" || rawVerdict === "Suspicious" || rawVerdict === "Uncertain") {
    return rawVerdict;
  }
  return "Uncertain";
}

function deriveRecommendedAction(verdict: Verdict, rawAction?: unknown): RecommendedAction {
  if (
    rawAction === "APPROVE" ||
    rawAction === "STEP_UP_LIVENESS" ||
    rawAction === "BLOCK_OR_REVIEW"
  ) {
    return rawAction;
  }
  switch (verdict) {
    case "Authentic":
      return "APPROVE";
    case "Suspicious":
      return "BLOCK_OR_REVIEW";
    case "Uncertain":
      return "STEP_UP_LIVENESS";
  }
}

function deriveConfidenceTier(
  verdict: Verdict,
  verdictConfidence: unknown,
  rawConfidence: unknown,
  serverTier?: unknown,
): ConfidenceTier {
  if (
    serverTier === "high" ||
    serverTier === "moderate" ||
    serverTier === "inconclusive"
  ) {
    return serverTier;
  }
  if (verdict === "Uncertain") {
    return "inconclusive";
  }

  let score: number | null = null;
  if (typeof verdictConfidence === "number" && Number.isFinite(verdictConfidence)) {
    score = verdictConfidence;
  } else if (typeof rawConfidence === "number" && Number.isFinite(rawConfidence)) {
    score = verdict === "Suspicious" ? 1 - rawConfidence : rawConfidence;
  }

  if (score === null) {
    return "moderate";
  }
  return score >= 0.80 ? "high" : "moderate";
}

function sanitizeFindings(rawFindings: unknown): SanitizedFinding[] {
  if (!Array.isArray(rawFindings)) {
    return [];
  }
  const sanitized: SanitizedFinding[] = [];
  for (const item of rawFindings) {
    if (!item || typeof item !== "object") {
      continue;
    }
    const record = item as Record<string, unknown>;
    sanitized.push({
      description:
        typeof record.description === "string"
          ? sanitizeText(record.description, MAX_DESCRIPTION_LENGTH)
          : "",
      severity:
        typeof record.severity === "string"
          ? sanitizeText(record.severity, MAX_LABEL_LENGTH)
          : "low",
      group:
        typeof record.group === "string"
          ? sanitizeText(record.group, MAX_LABEL_LENGTH)
          : "detection",
    });
  }
  return sanitized;
}

function asNonNegativeNumber(value: unknown, fallback = 0): number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : fallback;
}

/**
 * Sanitizes a raw DetectionResponse into the strict 10-field Public/MCP contract.
 */
export function sanitizeDetectionResponse(raw: unknown): SanitizedDetectionResult {
  const data = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;

  const verdict = normalizeVerdict(data.verdict);
  const safeHarbor =
    typeof data.safe_harbor === "boolean" ? data.safe_harbor : verdict === "Uncertain";
  const confidenceTier = deriveConfidenceTier(
    verdict,
    data.verdict_confidence,
    data.confidence,
    data.confidence_tier,
  );

  return {
    verdict,
    confidence_tier: confidenceTier,
    safe_harbor: safeHarbor,
    recommended_action: deriveRecommendedAction(verdict, data.recommended_action),
    ingress_verdict:
      typeof data.ingress_verdict === "string"
        ? sanitizeIdentifierOrUrl(data.ingress_verdict, MAX_ID_LENGTH)
        : "PASSED",
    faces_detected: asNonNegativeNumber(data.faces_detected, 0),
    summary: typeof data.summary === "string" ? sanitizeText(data.summary, MAX_SUMMARY_LENGTH) : "",
    findings: sanitizeFindings(data.findings),
    processing_time_ms: asNonNegativeNumber(data.processing_time_ms, 0),
    model_version:
      typeof data.model_version === "string"
        ? sanitizeIdentifierOrUrl(data.model_version, MAX_ID_LENGTH)
        : "unknown",
  };
}

function normalizeProfileVerdict(rawVerdict: unknown): ProfileVerdict {
  if (
    rawVerdict === "VERIFIED_AUTHENTIC" ||
    rawVerdict === "FLAGGED_SYNTHETIC" ||
    rawVerdict === "INCONCLUSIVE"
  ) {
    return rawVerdict;
  }
  return "INCONCLUSIVE";
}

function normalizeProfileAction(rawAction: unknown, verdict: ProfileVerdict): ProfileAction {
  if (rawAction === "PASS" || rawAction === "BLOCK" || rawAction === "STEP_UP") {
    return rawAction;
  }
  if (verdict === "VERIFIED_AUTHENTIC") return "PASS";
  if (verdict === "FLAGGED_SYNTHETIC") return "BLOCK";
  return "STEP_UP";
}

/**
 * Sanitizes a raw ProfileAnalysisResponse into consensus + per-photo verdicts.
 */
export function sanitizeProfileResponse(raw: unknown): SanitizedProfileAlbumResult {
  const data = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const telemetry =
    data.telemetry && typeof data.telemetry === "object"
      ? (data.telemetry as Record<string, unknown>)
      : undefined;

  const rawPhotos = Array.isArray(data.photos) ? data.photos : [];
  const photos: SanitizedProfilePhoto[] = rawPhotos
    .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === "object"))
    .map((item, idx) => {
      const verdict = normalizeVerdict(item.verdict);
      const rawPhotoSummary =
        typeof item.primary_reason === "string"
          ? item.primary_reason
          : typeof item.summary === "string"
            ? item.summary
            : "";
      return {
        photo_index:
          typeof item.photo_index === "number" && Number.isFinite(item.photo_index)
            ? item.photo_index
            : idx + 1,
        image_url:
          typeof item.image_url === "string"
            ? sanitizeIdentifierOrUrl(item.image_url, MAX_URL_LENGTH)
            : "",
        verdict,
        confidence_tier: deriveConfidenceTier(verdict, undefined, item.confidence, item.confidence_tier),
        safe_harbor: typeof item.safe_harbor === "boolean" ? item.safe_harbor : verdict === "Uncertain",
        recommended_action: deriveRecommendedAction(verdict, item.recommended_action),
        faces_detected: asNonNegativeNumber(item.faces_detected, 0),
        summary: sanitizeText(rawPhotoSummary, MAX_SUMMARY_LENGTH),
        processing_time_ms: asNonNegativeNumber(item.processing_time_ms, 0),
      };
    });

  const profileVerdict = normalizeProfileVerdict(data.profile_verdict);
  const action = normalizeProfileAction(data.action, profileVerdict);
  const safeHarbor = profileVerdict === "INCONCLUSIVE" || action === "STEP_UP";

  const equivalentVerdict: Verdict =
    profileVerdict === "VERIFIED_AUTHENTIC"
      ? "Authentic"
      : profileVerdict === "FLAGGED_SYNTHETIC"
        ? "Suspicious"
        : "Uncertain";

  return {
    profile_id:
      typeof data.profile_id === "string"
        ? sanitizeIdentifierOrUrl(data.profile_id, MAX_ID_LENGTH)
        : null,
    profile_verdict: profileVerdict,
    action,
    confidence_tier: deriveConfidenceTier(equivalentVerdict, data.confidence, undefined),
    safe_harbor: safeHarbor,
    summary: typeof data.summary === "string" ? sanitizeText(data.summary, MAX_SUMMARY_LENGTH) : "",
    primary_reason:
      typeof data.primary_reason === "string"
        ? sanitizeText(data.primary_reason, MAX_SUMMARY_LENGTH)
        : "",
    photos_submitted: asNonNegativeNumber(telemetry?.total_photos_submitted, photos.length),
    photos_analyzed: asNonNegativeNumber(telemetry?.photos_analyzed, photos.length),
    processing_time_ms: asNonNegativeNumber(telemetry?.total_batch_latency_ms, 0),
    photos,
    model_version:
      typeof data.model_version === "string"
        ? sanitizeIdentifierOrUrl(data.model_version, MAX_ID_LENGTH)
        : "unknown",
  };
}

function extractSignedToken(candidate: unknown): SignedAttestationToken | null {
  if (!isPlainObject(candidate)) {
    return null;
  }
  const obj = candidate;
  const signature =
    typeof obj.signature === "string"
      ? sanitizeIdentifierOrUrl(obj.signature, MAX_SIGNATURE_LENGTH)
      : "";
  if (signature.length > 0 && isPlainObject(obj.payload)) {
    return {
      token:
        typeof obj.token === "string"
          ? sanitizeIdentifierOrUrl(obj.token, MAX_TOKEN_LENGTH)
          : "",
      payload: deepStripUnsafeKeys(obj.payload) as Record<string, unknown>,
      signature,
      algorithm:
        typeof obj.algorithm === "string"
          ? sanitizeText(obj.algorithm, MAX_LABEL_LENGTH)
          : "HMAC-SHA256",
    };
  }
  return null;
}

/**
 * Sanitizes either a DetectionResponse (with attestation_token) or a direct
 * AttestationToken response (/api/v1/attest) into a signed token + sanitized verdict.
 */
export function sanitizeAttestationResponse(raw: unknown): SanitizedAttestationResult {
  const data = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;

  const isLegacyAttestEndpointShape =
    typeof data.token_id === "string" &&
    data.attestation_token === undefined &&
    data.faces_detected === undefined;

  let baseVerdict: SanitizedDetectionResult;
  let signedToken: SignedAttestationToken | null;

  if (isLegacyAttestEndpointShape) {
    const verdict = normalizeVerdict(data.verdict);
    const execMetrics =
      data.execution_metrics && typeof data.execution_metrics === "object"
        ? (data.execution_metrics as Record<string, unknown>)
        : undefined;
    const quarantineRationale =
      typeof data.quarantine_rationale === "string"
        ? sanitizeText(data.quarantine_rationale, MAX_SUMMARY_LENGTH)
        : "";

    baseVerdict = {
      verdict,
      confidence_tier: deriveConfidenceTier(verdict, data.confidence, undefined),
      safe_harbor: verdict === "Uncertain",
      recommended_action: deriveRecommendedAction(verdict),
      ingress_verdict: "PASSED",
      faces_detected: 1,
      summary:
        quarantineRationale ||
        (verdict === "Authentic"
          ? "Camera authenticity verified and signed attestation issued."
          : verdict === "Suspicious"
            ? "Synthetic discontinuity detected; attestation marked non-human."
            : "Inconclusive physical attestation routed to Safe Harbor."),
      findings: [],
      processing_time_ms: asNonNegativeNumber(execMetrics?.total_latency_ms, 0),
      model_version: "ektacore-attest-v7",
    };

    signedToken = extractSignedToken(data.v7_token);
  } else {
    baseVerdict = sanitizeDetectionResponse(data);
    signedToken = extractSignedToken(data.attestation_token);
  }

  const classification =
    baseVerdict.verdict === "Authentic"
      ? "AUTHENTIC_HUMAN_CAPTURE"
      : baseVerdict.verdict === "Suspicious"
        ? "SYNTHETIC_MEDIA_DETECTED"
        : "INCONCLUSIVE_SAFE_HARBOR";

  return {
    ...baseVerdict,
    eu_ai_act_art50: {
      article: "Regulation (EU) 2024/1689 Art. 50",
      classification,
      transparency_disclosure_required: baseVerdict.verdict === "Suspicious",
      token_issued: signedToken !== null,
      token_standard: "EktaCore-v7-HMAC-SHA256",
    },
    attestation_token: signedToken,
  };
}
