import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_API_BASE,
  EktaCoreApiError,
  EktaCoreClient,
  EktaCoreConfigError,
  EktaCoreValidationError,
  MAX_IMAGE_BASE64_LENGTH,
  decodeBase64Image,
  resolveConfig,
} from "../src/client.js";
import {
  handleIssueArt50Attestation,
  handleVerifyFaceAuthenticity,
  handleVerifyProfileAlbum,
} from "../src/handlers.js";
import {
  sanitizeAttestationResponse,
  sanitizeDetectionResponse,
  sanitizeProfileResponse,
} from "../src/sanitize.js";

const PNG_1X1_BASE64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

const FORBIDDEN_TOP_LEVEL_KEYS = [
  "internal_eval",
  "raw_metrics",
  "internal_features",
  "telemetry",
  "confidence",
  "verdict_confidence",
  "weighted_real_pct",
  "weighted_fake_pct",
  "weighted_uncertain_pct",
  "real_count",
  "fake_count",
  "uncertain_count",
  "total_raw_metrics",
  "heatmap_image",
  "authentic_count",
  "suspicious_count",
  "failed_ingest_count",
  "raw_risk_estimate_pct",
  "debug_cluster",
  "muted_signals",
  "raw_proofs",
  "execution_metrics",
  "raw_signal_a",
  "sensor_flag",
];

function assertNoForbiddenKeys(obj: unknown, path = "root"): void {
  if (!obj || typeof obj !== "object") return;
  if (Array.isArray(obj)) {
    obj.forEach((item, idx) => assertNoForbiddenKeys(item, `${path}[${idx}]`));
    return;
  }
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (k === "attestation_token") continue;
    assert.equal(
      FORBIDDEN_TOP_LEVEL_KEYS.includes(k),
      false,
      `Forbidden proprietary key "${k}" leaked at ${path}.${k}`,
    );
    assert.equal(
      k.endsWith("_count"),
      false,
      `Forbidden *_count key "${k}" leaked at ${path}.${k}`,
    );
    assert.equal(
      /^weighted_.*_pct$/.test(k),
      false,
      `Forbidden weighted_*_pct key "${k}" leaked at ${path}.${k}`,
    );
    assertNoForbiddenKeys(v, `${path}.${k}`);
  }
}

function makeRawDetectionResponse(overrides: Record<string, unknown> = {}) {
  return {
    verdict: "Authentic",
    confidence: 0.94,
    verdict_confidence: 0.94,
    summary: "Camera authenticity and optical lighting checks passed.",
    primary_reason: "Consistent optical cues verified.",
    real_count: 34,
    fake_count: 1,
    uncertain_count: 2,
    total_raw_metrics: 12,
    processing_time_ms: 358.4,
    raw_metrics: [{ name: "signal_a", value: 0.87, verdict: "REAL" }],
    internal_features: [{ name: "feature_b", group: "optics", value: 0.91 }],
    findings: [
      {
        description: "Consistent camera lighting and texture cues across facial regions.",
        severity: "low",
        group: "noise",
      },
    ],
    heatmap_image: "iVBORw0KGgoAAAANSUhEUg==",
    weighted_real_pct: 91.2,
    weighted_fake_pct: 4.1,
    weighted_uncertain_pct: 4.7,
    is_low_res: false,
    resolution_warning: null,
    internal_eval: {
      score_a: 0.04,
      score_b: 0.06,
      raw_signal_a: 0.31,
    },
    telemetry: {
      profile: "standard",
      quality_score: 0.08,
      face_size: 512,
    },
    model_version: "v7.2",
    scan_id: "scan-uuid-123",
    faces_detected: 1,
    ingress_verdict: "PASSED",
    attestation_token: null,
    ...overrides,
  };
}

function makeSignedV7Token() {
  return {
    token: "ekta7.attest_abc123def456",
    payload: {
      token_id: "attest_abc123def456",
      issued_at: 1797159000.123,
      verdict: "AUTHENTIC",
      attestation_status: "VERIFIED_HARDWARE_ORIGIN",
      image_hash_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      issuer: "EktaCore-Attestation-Authority",
    },
    signature: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    algorithm: "HMAC-SHA256",
  };
}

describe("resolveConfig & auth handling", () => {
  it("requires EKTACORE_API_KEY and defaults EKTACORE_API_BASE to https://ektacore.com", () => {
    assert.throws(
      () => resolveConfig({}),
      (err: unknown) =>
        err instanceof EktaCoreConfigError &&
        err.code === "MISSING_API_KEY" &&
        err.message.includes("EKTACORE_API_KEY"),
    );

    const sandboxCfg = resolveConfig({ EKTACORE_API_KEY: "ekta_sandbox_test123" });
    assert.equal(sandboxCfg.apiKey, "ekta_sandbox_test123");
    assert.equal(sandboxCfg.apiBase, DEFAULT_API_BASE);

    const liveCfg = resolveConfig({
      EKTACORE_API_KEY: "ekta_live_prod456",
      EKTACORE_API_BASE: "https://staging.ektacore.com///",
    });
    assert.equal(liveCfg.apiKey, "ekta_live_prod456");
    assert.equal(liveCfg.apiBase, "https://staging.ektacore.com");
  });

  it("returns actionable MCP error when EKTACORE_API_KEY is missing across all 3 tools", async () => {
    const res1 = await handleVerifyFaceAuthenticity(
      { image_url: "https://example.com/face.jpg" },
      { env: {} },
    );
    assert.equal(res1.isError, true);
    const body1 = JSON.parse(res1.content[0].text);
    assert.equal(body1.error, "MISSING_API_KEY");
    assert.match(body1.message, /EKTACORE_API_KEY/);

    const res2 = await handleVerifyProfileAlbum(
      {
        profile_id: "usr_1",
        image_urls: ["https://example.com/1.jpg", "https://example.com/2.jpg"],
      },
      { env: {} },
    );
    assert.equal(res2.isError, true);
    assert.equal(JSON.parse(res2.content[0].text).error, "MISSING_API_KEY");

    const res3 = await handleIssueArt50Attestation(
      { image_url: "https://example.com/face.jpg" },
      { env: {} },
    );
    assert.equal(res3.isError, true);
    assert.equal(JSON.parse(res3.content[0].text).error, "MISSING_API_KEY");
  });

  it("enforces https:// (allowing http:// only for localhost/127.0.0.1) and rejects credentials/query/hash/private IPs", () => {
    assert.equal(
      resolveConfig({ EKTACORE_API_KEY: "ek_test_1", EKTACORE_API_BASE: "http://localhost:8000/" }).apiBase,
      "http://localhost:8000",
    );
    assert.equal(
      resolveConfig({ EKTACORE_API_KEY: "ek_test_1", EKTACORE_API_BASE: "http://127.0.0.1:8080" }).apiBase,
      "http://127.0.0.1:8080",
    );

    const invalidBases = [
      "http://ektacore.com",
      "http://api.example.com",
      "ftp://ektacore.com",
      "https://user:pass@ektacore.com",
      "https://ektacore.com?token=leak",
      "https://ektacore.com#fragment",
      "https://169.254.169.254",
      "https://10.0.0.1",
      "https://172.16.0.1",
      "https://192.168.1.10",
      "https://100.64.0.1",
      "https://[::1]",
      "https://[::ffff:169.254.169.254]",
      "http://169.254.169.254",
    ];

    for (const badBase of invalidBases) {
      assert.throws(
        () => resolveConfig({ EKTACORE_API_KEY: "ek_test_1", EKTACORE_API_BASE: badBase }),
        (err: unknown) => err instanceof EktaCoreConfigError && err.code === "INVALID_API_BASE",
        `Expected resolveConfig to reject ${badBase}`,
      );
      assert.throws(
        () => new EktaCoreClient({ apiKey: "ek_test_1", apiBase: badBase }),
        (err: unknown) => err instanceof EktaCoreConfigError && err.code === "INVALID_API_BASE",
        `Expected EktaCoreClient constructor to reject ${badBase}`,
      );
    }
  });
});

describe("sanitizeDetectionResponse & field stripping", () => {
  it("enforces exact 10-field Public/MCP contract and strips all proprietary fields", () => {
    const sanitized = sanitizeDetectionResponse(makeRawDetectionResponse());
    assert.deepEqual(Object.keys(sanitized).sort(), [
      "confidence_tier",
      "faces_detected",
      "findings",
      "ingress_verdict",
      "model_version",
      "processing_time_ms",
      "recommended_action",
      "safe_harbor",
      "summary",
      "verdict",
    ]);
    assert.equal(sanitized.verdict, "Authentic");
    assert.equal(sanitized.confidence_tier, "high");
    assert.equal(sanitized.safe_harbor, false);
    assert.equal(sanitized.recommended_action, "APPROVE");
    assertNoForbiddenKeys(sanitized);
  });

  it("routes Uncertain verdicts to Safe Harbor (STEP_UP_LIVENESS)", () => {
    const sanitized = sanitizeDetectionResponse(
      makeRawDetectionResponse({
        verdict: "Uncertain",
        confidence: 0.5,
        verdict_confidence: 0.5,
        ingress_verdict: "SUB_NYQUIST_SHADOW_UNCERTAIN",
      }),
    );
    assert.equal(sanitized.verdict, "Uncertain");
    assert.equal(sanitized.confidence_tier, "inconclusive");
    assert.equal(sanitized.safe_harbor, true);
    assert.equal(sanitized.recommended_action, "STEP_UP_LIVENESS");
    assertNoForbiddenKeys(sanitized);
  });

  it("maps Suspicious verdicts to BLOCK_OR_REVIEW without exposing raw probabilities", () => {
    const sanitized = sanitizeDetectionResponse(
      makeRawDetectionResponse({
        verdict: "Suspicious",
        confidence: 0.08,
        verdict_confidence: 0.92,
      }),
    );
    assert.equal(sanitized.verdict, "Suspicious");
    assert.equal(sanitized.confidence_tier, "high");
    assert.equal(sanitized.safe_harbor, false);
    assert.equal(sanitized.recommended_action, "BLOCK_OR_REVIEW");
    assertNoForbiddenKeys(sanitized);
  });

  it("preserves server-derived safe projection fields while still stripping enterprise telemetry", () => {
    const sanitized = sanitizeDetectionResponse(
      makeRawDetectionResponse({
        confidence_tier: "moderate",
        safe_harbor: false,
        recommended_action: "APPROVE",
      }),
    );
    assert.equal(sanitized.confidence_tier, "moderate");
    assert.equal(sanitized.recommended_action, "APPROVE");
    assertNoForbiddenKeys(sanitized);
  });
});

describe("verify_face_authenticity tool", () => {
  it("calls POST /api/v1/analyze/url with include_heatmap=false and X-API-Key", async () => {
    let capturedUrl = "";
    let capturedInit: RequestInit | undefined;

    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      capturedInit = init;
      return new Response(JSON.stringify(makeRawDetectionResponse()), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const result = await handleVerifyFaceAuthenticity(
      { image_url: "https://cdn.example.com/user/portrait.jpg" },
      {
        env: { EKTACORE_API_KEY: "ekta_sandbox_abc" },
        fetchFn: mockFetch,
      },
    );

    assert.equal(result.isError, undefined);
    assert.equal(capturedUrl, "https://ektacore.com/api/v1/analyze/url");
    assert.equal(capturedInit?.method, "POST");
    assert.equal(capturedInit?.redirect, "error");
    const headers = new Headers(capturedInit?.headers);
    assert.equal(headers.get("X-API-Key"), "ekta_sandbox_abc");
    const sentBody = JSON.parse(String(capturedInit?.body));
    assert.deepEqual(sentBody, {
      image_url: "https://cdn.example.com/user/portrait.jpg",
      strict_mode: false,
      include_heatmap: false,
      enforce_ingress_contract: false,
      shadow_soft_ingress: false,
      include_attestation: false,
    });

    const parsed = JSON.parse(result.content[0].text);
    assert.equal(parsed.verdict, "Authentic");
    assert.equal(parsed.recommended_action, "APPROVE");
    assertNoForbiddenKeys(parsed);
  });

  it("calls multipart POST /api/v1/analyze?include_heatmap=false for image_base64", async () => {
    let capturedUrl = "";
    let capturedInit: RequestInit | undefined;

    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      capturedInit = init;
      return new Response(
        JSON.stringify(makeRawDetectionResponse({ verdict: "Suspicious", confidence: 0.1, verdict_confidence: 0.9 })),
        { status: 200 },
      );
    };

    const result = await handleVerifyFaceAuthenticity(
      { image_base64: `data:image/png;base64,${PNG_1X1_BASE64}` },
      {
        env: {
          EKTACORE_API_KEY: "ekta_live_xyz",
          EKTACORE_API_BASE: "https://api.ektacore.test",
        },
        fetchFn: mockFetch,
      },
    );

    assert.equal(result.isError, undefined);
    assert.equal(
      capturedUrl,
      "https://api.ektacore.test/api/v1/analyze?include_heatmap=false&include_attestation=false&strict_mode=false&enforce_ingress_contract=false&shadow_soft_ingress=false",
    );
    assert.ok(capturedInit?.body instanceof FormData);
    const uploadedFile = (capturedInit?.body as FormData).get("file") as File;
    assert.equal(uploadedFile.type, "image/png");

    const parsed = JSON.parse(result.content[0].text);
    assert.equal(parsed.verdict, "Suspicious");
    assert.equal(parsed.recommended_action, "BLOCK_OR_REVIEW");
    assertNoForbiddenKeys(parsed);
  });

  it("rejects missing or simultaneous image_url and image_base64", async () => {
    const missing = await handleVerifyFaceAuthenticity(
      {},
      { env: { EKTACORE_API_KEY: "ekta_sandbox_abc" }, fetchFn: async () => new Response("{}") },
    );
    assert.equal(missing.isError, true);
    assert.equal(JSON.parse(missing.content[0].text).error, "VALIDATION_ERROR");

    const both = await handleVerifyFaceAuthenticity(
      {
        image_url: "https://example.com/a.jpg",
        image_base64: PNG_1X1_BASE64,
      },
      { env: { EKTACORE_API_KEY: "ekta_sandbox_abc" }, fetchFn: async () => new Response("{}") },
    );
    assert.equal(both.isError, true);
    assert.equal(JSON.parse(both.content[0].text).error, "VALIDATION_ERROR");
  });
});

describe("verify_profile_album tool", () => {
  it("calls POST /api/v1/analyze/profile and strips telemetry, internal per-photo signals, and *_count", async () => {
    let capturedUrl = "";
    let capturedBody: Record<string, unknown> = {};

    const rawProfileResponse = {
      profile_id: "user_84729",
      profile_verdict: "VERIFIED_AUTHENTIC",
      action: "PASS",
      confidence: 0.93,
      summary: "Profile verified authentic across 2 attested photos.",
      primary_reason: "Physical camera optics attested on 2/2 photos.",
      photos: [
        {
          photo_index: 1,
          image_url: "https://cdn.example.com/1.jpg",
          verdict: "Authentic",
          confidence: 0.93,
          raw_signal_a: 0.42,
          sensor_flag: true,
          processing_time_ms: 340.1,
          primary_reason: "Optical cues verified.",
          is_low_res: false,
          faces_detected: 1,
        },
        {
          photo_index: 2,
          image_url: "https://cdn.example.com/2.jpg",
          verdict: "Uncertain",
          confidence: 0.5,
          raw_signal_a: null,
          sensor_flag: null,
          processing_time_ms: 210.5,
          primary_reason: "Heavy social compression.",
          is_low_res: true,
          faces_detected: 1,
        },
      ],
      telemetry: {
        total_photos_submitted: 2,
        photos_analyzed: 2,
        authentic_count: 1,
        suspicious_count: 0,
        uncertain_count: 1,
        failed_ingest_count: 0,
        max_single_photo_latency_ms: 340.1,
        total_batch_latency_ms: 562.4,
        raw_risk_estimate_pct: 9.7,
      },
      model_version: "v7.2",
    };

    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      capturedBody = JSON.parse(String(init?.body));
      return new Response(JSON.stringify(rawProfileResponse), { status: 200 });
    };

    const result = await handleVerifyProfileAlbum(
      {
        profile_id: "user_84729",
        image_urls: [
          "https://cdn.example.com/1.jpg",
          "https://cdn.example.com/2.jpg",
        ],
      },
      { env: { EKTACORE_API_KEY: "ekta_live_abc" }, fetchFn: mockFetch },
    );

    assert.equal(result.isError, undefined);
    assert.equal(capturedUrl, "https://ektacore.com/api/v1/analyze/profile");
    assert.equal(capturedBody.profile_id, "user_84729");
    assert.equal((capturedBody.image_urls as string[]).length, 2);

    const parsed = JSON.parse(result.content[0].text);
    assert.equal(parsed.profile_verdict, "VERIFIED_AUTHENTIC");
    assert.equal(parsed.action, "PASS");
    assert.equal(parsed.confidence_tier, "high");
    assert.equal(parsed.photos.length, 2);
    assert.equal(parsed.photos[1].safe_harbor, true);
    assert.equal(parsed.photos[1].recommended_action, "STEP_UP_LIVENESS");
    assertNoForbiddenKeys(parsed);
  });

  it("enforces 2-10 URL bounds on verify_profile_album", async () => {
    const tooFew = await handleVerifyProfileAlbum(
      { profile_id: "u1", image_urls: ["https://example.com/1.jpg"] },
      { env: { EKTACORE_API_KEY: "ekta_sandbox_1" }, fetchFn: async () => new Response("{}") },
    );
    assert.equal(tooFew.isError, true);
    assert.equal(JSON.parse(tooFew.content[0].text).error, "VALIDATION_ERROR");

    const tooManyUrls = Array.from({ length: 11 }, (_, i) => `https://example.com/${i}.jpg`);
    const tooMany = await handleVerifyProfileAlbum(
      { profile_id: "u1", image_urls: tooManyUrls },
      { env: { EKTACORE_API_KEY: "ekta_sandbox_1" }, fetchFn: async () => new Response("{}") },
    );
    assert.equal(tooMany.isError, true);
    assert.equal(JSON.parse(tooMany.content[0].text).error, "VALIDATION_ERROR");
  });
});

describe("issue_art50_attestation tool", () => {
  it("calls /api/v1/analyze/url with include_attestation=true and returns signed HMAC-SHA256 token + sanitized verdict", async () => {
    let capturedBody: Record<string, unknown> = {};
    const signedToken = makeSignedV7Token();

    const mockFetch: typeof fetch = async (_input, init) => {
      capturedBody = JSON.parse(String(init?.body));
      return new Response(
        JSON.stringify(
          makeRawDetectionResponse({
            attestation_token: signedToken,
          }),
        ),
        { status: 200 },
      );
    };

    const result = await handleIssueArt50Attestation(
      { image_url: "https://cdn.example.com/kyc.jpg" },
      { env: { EKTACORE_API_KEY: "ekta_live_kyc" }, fetchFn: mockFetch },
    );

    assert.equal(result.isError, undefined);
    assert.equal(capturedBody.include_attestation, true);
    assert.equal(capturedBody.include_heatmap, false);

    const parsed = JSON.parse(result.content[0].text);
    assert.equal(parsed.verdict, "Authentic");
    assert.equal(parsed.eu_ai_act_art50.classification, "AUTHENTIC_HUMAN_CAPTURE");
    assert.equal(parsed.eu_ai_act_art50.transparency_disclosure_required, false);
    assert.equal(parsed.eu_ai_act_art50.token_issued, true);
    assert.deepEqual(parsed.attestation_token, signedToken);
    assertNoForbiddenKeys(parsed);
  });

  it("calls /api/v1/analyze?include_attestation=true for image_base64 and flags Suspicious for Art. 50 disclosure", async () => {
    let capturedUrl = "";
    const signedToken = makeSignedV7Token();
    signedToken.payload.verdict = "SUSPICIOUS";
    signedToken.payload.attestation_status = "SYNTHETIC_DISCONTINUITY";

    const mockFetch: typeof fetch = async (input) => {
      capturedUrl = String(input);
      return new Response(
        JSON.stringify(
          makeRawDetectionResponse({
            verdict: "Suspicious",
            confidence: 0.05,
            verdict_confidence: 0.95,
            attestation_token: signedToken,
          }),
        ),
        { status: 200 },
      );
    };

    const result = await handleIssueArt50Attestation(
      { image_base64: PNG_1X1_BASE64 },
      { env: { EKTACORE_API_KEY: "ekta_sandbox_1" }, fetchFn: mockFetch },
    );

    assert.equal(result.isError, undefined);
    assert.match(capturedUrl, /\/api\/v1\/analyze\?.*include_attestation=true/);
    const parsed = JSON.parse(result.content[0].text);
    assert.equal(parsed.eu_ai_act_art50.classification, "SYNTHETIC_MEDIA_DETECTED");
    assert.equal(parsed.eu_ai_act_art50.transparency_disclosure_required, true);
    assert.equal(parsed.attestation_token.algorithm, "HMAC-SHA256");
    assertNoForbiddenKeys(parsed);
  });

  it("also sanitizes direct /api/v1/attest AttestationToken payloads cleanly", () => {
    const signedToken = makeSignedV7Token();
    const sanitized = sanitizeAttestationResponse({
      token_id: "tok_123",
      timestamp: "2026-12-13T10:00:00Z",
      verified_human: true,
      confidence: 0.97,
      verdict: "Authentic",
      debug_cluster: { name: "CLUSTER_A" },
      muted_signals: ["SIGNAL_X"],
      raw_proofs: { metric_a: 0.95 },
      execution_metrics: { total_latency_ms: 312.5 },
      v7_token: signedToken,
      signature: "legacy_sig",
    });
    assert.equal(sanitized.verdict, "Authentic");
    assert.equal(sanitized.confidence_tier, "high");
    assert.equal(sanitized.processing_time_ms, 312.5);
    assert.deepEqual(sanitized.attestation_token, signedToken);
    assertNoForbiddenKeys(sanitized);
  });

  it("strips __proto__, constructor, and prototype from attestation_token.payload and rejects non-plain payloads", () => {
    const maliciousJson = JSON.parse(
      '{"attestation_token":{"token":"ekta7.t1","signature":"sig123","algorithm":"HMAC-SHA256","payload":{"token_id":"tok_1","__proto__":{"polluted":true},"constructor":{"bad":1},"prototype":{"bad":2},"nested":{"__proto__":{"innerPolluted":true},"ok":"clean"}}}}',
    );
    const sanitized = sanitizeAttestationResponse(makeRawDetectionResponse(maliciousJson));
    assert.ok(sanitized.attestation_token !== null);
    const payload = sanitized.attestation_token.payload;
    assert.equal(payload.token_id, "tok_1");
    assert.equal(Object.hasOwn(payload, "__proto__"), false);
    assert.equal(Object.hasOwn(payload, "constructor"), false);
    assert.equal(Object.hasOwn(payload, "prototype"), false);
    const nested = payload.nested as Record<string, unknown>;
    assert.equal(nested.ok, "clean");
    assert.equal(Object.hasOwn(nested, "__proto__"), false);
    assert.equal((({} as Record<string, unknown>).polluted), undefined);

    const arrayPayload = sanitizeAttestationResponse(
      makeRawDetectionResponse({
        attestation_token: {
          token: "ekta7.t2",
          signature: "sig123",
          payload: ["not-a-plain-object"],
        },
      }),
    );
    assert.equal(arrayPayload.attestation_token, null);
    assert.equal(arrayPayload.eu_ai_act_art50.token_issued, false);
  });
});

describe("HTTP error mapping & validation helpers", () => {
  it("maps 401/403, 413, 422 ingress contract, 429 rate limit, and 503 overload", async () => {
    const cases: Array<{
      status: number;
      body: unknown;
      headers?: Record<string, string>;
      expectedCode: string;
      expectedMsgPattern: RegExp;
    }> = [
      {
        status: 403,
        body: { detail: "B2B Enterprise API key required for server-to-server URL ingestion endpoints." },
        expectedCode: "AUTH_ERROR",
        expectedMsgPattern: /B2B Enterprise API key/,
      },
      {
        status: 413,
        body: { detail: "File size exceeds maximum allowed limit (15MB)." },
        expectedCode: "PAYLOAD_TOO_LARGE",
        expectedMsgPattern: /15MB|15 MB/,
      },
      {
        status: 422,
        body: {
          detail: {
            error: "INSUFFICIENT_OPTICAL_RESOLUTION",
            message: "Input portrait did not meet framing or resolution requirements.",
          },
        },
        expectedCode: "INGRESS_CONTRACT_VIOLATION",
        expectedMsgPattern: /INSUFFICIENT_OPTICAL_RESOLUTION.*shadow_soft_ingress=true/,
      },
      {
        status: 429,
        body: { detail: "API key scan quota exceeded (50 max scans)." },
        headers: { "Retry-After": "60" },
        expectedCode: "RATE_LIMIT_OR_QUOTA_EXCEEDED",
        expectedMsgPattern: /50 max scans/,
      },
      {
        status: 503,
        body: { detail: "Service temporarily unavailable.", retry_after_seconds: 30 },
        expectedCode: "SERVICE_UNAVAILABLE",
        expectedMsgPattern: /unavailable/,
      },
    ];

    for (const testCase of cases) {
      const mockFetch: typeof fetch = async () =>
        new Response(JSON.stringify(testCase.body), {
          status: testCase.status,
          headers: { "Content-Type": "application/json", ...(testCase.headers ?? {}) },
        });

      const res = await handleVerifyFaceAuthenticity(
        { image_url: "https://example.com/face.jpg" },
        { env: { EKTACORE_API_KEY: "ekta_sandbox_1" }, fetchFn: mockFetch },
      );

      assert.equal(res.isError, true);
      const parsed = JSON.parse(res.content[0].text);
      assert.equal(parsed.error, testCase.expectedCode);
      assert.equal(parsed.status, testCase.status);
      assert.match(parsed.message, testCase.expectedMsgPattern);
      if (testCase.status === 422) {
        assert.equal(/\d+px/i.test(parsed.message), false);
      }
      if (testCase.status === 429) {
        assert.equal(parsed.retry_after_seconds, 60);
      }
      if (testCase.status === 503) {
        assert.equal(parsed.retry_after_seconds, 30);
      }
    }
  });

  it("enforces pre-decode base64 length cap before allocating buffers", async () => {
    const oversized = "A".repeat(MAX_IMAGE_BASE64_LENGTH + 1);
    assert.throws(
      () => decodeBase64Image(oversized),
      (err: unknown) =>
        err instanceof EktaCoreValidationError &&
        err.message.includes("exceeds maximum allowed limit"),
    );

    const client = new EktaCoreClient({
      apiKey: "ek_test_1",
      fetchFn: async () => new Response("{}", { status: 422 }),
    });
    await assert.rejects(
      () => client.verifyFaceAuthenticity({ image_url: "https://example.com/face.jpg" }),
      (err: unknown) =>
        err instanceof EktaCoreApiError &&
        err.code === "INGRESS_CONTRACT_VIOLATION" &&
        !(/\d+px/i.test(err.message)) &&
        err.message.includes("shadow_soft_ingress=true"),
    );
  });

  it("caps upstream error body to 2048 chars and strips ASCII control chars from errors and sanitized fields", async () => {
    const noisyBody = `err\x00\x1b[31m\n${"X".repeat(5000)}`;
    const mockFetch: typeof fetch = async () =>
      new Response(noisyBody, { status: 500, statusText: "Internal Error" });

    const res = await handleVerifyFaceAuthenticity(
      { image_url: "https://example.com/face.jpg" },
      { env: { EKTACORE_API_KEY: "ek_test_1" }, fetchFn: mockFetch },
    );
    assert.equal(res.isError, true);
    const parsedErr = JSON.parse(res.content[0].text);
    assert.ok(parsedErr.message.length <= 2048);
    assert.equal(/[\u0000-\u001F\u007F]/.test(parsedErr.message), false);

    const det = sanitizeDetectionResponse(
      makeRawDetectionResponse({
        summary: `Hello\x00\x1b[31m\nWorld ${"S".repeat(1000)}`,
        findings: [
          {
            description: `Desc\x07\r\nLine ${"D".repeat(1000)}`,
            severity: "low\x00",
            group: "noise\x1b",
          },
        ],
      }),
    );
    assert.ok(det.summary.length <= 512);
    assert.equal(/[\u0000-\u001F\u007F]/.test(det.summary), false);
    assert.ok(det.findings[0].description.length <= 512);
    assert.equal(/[\u0000-\u001F\u007F]/.test(det.findings[0].description), false);
    assert.equal(/[\u0000-\u001F\u007F]/.test(det.findings[0].severity), false);
    assert.equal(/[\u0000-\u001F\u007F]/.test(det.findings[0].group), false);

    const prof = sanitizeProfileResponse({
      profile_id: `usr\x00\n_${"P".repeat(300)}`,
      profile_verdict: "VERIFIED_AUTHENTIC",
      summary: `Sum\x1b[2J ${"M".repeat(1000)}`,
      primary_reason: `Reason\x00\r\n ${"R".repeat(1000)}`,
      photos: [
        {
          photo_index: 1,
          image_url: `https://example.com/\x00\n${"u".repeat(3000)}`,
          verdict: "Authentic",
          summary: `Photo\x07 ${"Q".repeat(1000)}`,
        },
      ],
    });
    assert.ok(prof.profile_id !== null && prof.profile_id.length <= 128);
    assert.equal(/[\u0000-\u001F\u007F]/.test(prof.profile_id!), false);
    assert.ok(prof.summary.length <= 512);
    assert.equal(/[\u0000-\u001F\u007F]/.test(prof.summary), false);
    assert.ok(prof.primary_reason.length <= 512);
    assert.equal(/[\u0000-\u001F\u007F]/.test(prof.primary_reason), false);
    assert.ok(prof.photos[0].image_url.length <= 2048);
    assert.equal(/[\u0000-\u001F\u007F]/.test(prof.photos[0].image_url), false);
    assert.ok(prof.photos[0].summary.length <= 512);
    assert.equal(/[\u0000-\u001F\u007F]/.test(prof.photos[0].summary), false);
  });

  it("maps network failures and rejects non-HTTP URLs or malformed base64", async () => {
    const client = new EktaCoreClient({
      apiKey: "ekta_sandbox_1",
      fetchFn: async () => {
        throw new Error("ECONNREFUSED");
      },
    });

    await assert.rejects(
      () => client.verifyFaceAuthenticity({ image_url: "https://example.com/face.jpg" }),
      (err: unknown) => err instanceof EktaCoreApiError && err.code === "NETWORK_ERROR",
    );

    assert.throws(() => decodeBase64Image("not-valid-base64!!!"), /not valid base64/);
    const badProto = await handleVerifyFaceAuthenticity(
      { image_url: "file:///etc/passwd" },
      { env: { EKTACORE_API_KEY: "ekta_sandbox_1" }, fetchFn: async () => new Response("{}") },
    );
    assert.equal(badProto.isError, true);
    assert.equal(JSON.parse(badProto.content[0].text).error, "VALIDATION_ERROR");
  });
});
