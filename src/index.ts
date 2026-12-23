#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { MAX_IMAGE_BASE64_LENGTH } from "./client.js";
import {
  handleIssueArt50Attestation,
  handleVerifyFaceAuthenticity,
  handleVerifyProfileAlbum,
} from "./handlers.js";
import type { McpToolResult, ToolHandlerDeps } from "./handlers.js";

function toSdkToolResult(result: McpToolResult) {
  return {
    content: result.content.map((item) => ({
      type: "text" as const,
      text: item.text,
    })),
    ...(result.isError ? { isError: true } : {}),
  };
}

export function createEktaCoreMcpServer(deps?: ToolHandlerDeps): McpServer {
  const server = new McpServer({
    name: "ektacore",
    version: "1.0.3",
  });

  server.tool(
    "verify_face_authenticity",
    "Screen a single portrait image (via public URL or base64) for AI synthesis, deepfakes, or face-swaps using EktaCore's CPU-only optical authenticity engine. Returns a Safe-Harbor sanitized verdict.",
    {
      image_url: z
        .string()
        .url()
        .optional()
        .describe("Publicly accessible HTTP/HTTPS URL of the portrait image (provide either image_url or image_base64)."),
      image_base64: z
        .string()
        .min(1)
        .max(MAX_IMAGE_BASE64_LENGTH)
        .optional()
        .describe("Base64-encoded portrait image bytes or data:image/...;base64,... URI (provide either image_url or image_base64)."),
      strict_mode: z
        .boolean()
        .optional()
        .describe("Enable B2B strict verification thresholds (inconclusive faces remain Uncertain)."),
      enforce_ingress_contract: z
        .boolean()
        .optional()
        .describe("Enforce high-resolution optical framing gate (returns HTTP 422 on miss unless shadow_soft_ingress is true)."),
      shadow_soft_ingress: z
        .boolean()
        .optional()
        .describe("Map low-resolution ingress contract misses to Uncertain Safe Harbor instead of HTTP 422."),
    },
    async (args) => {
      const result = await handleVerifyFaceAuthenticity(args, deps);
      return toSdkToolResult(result);
    },
  );

  server.tool(
    "verify_profile_album",
    "Verify a multi-photo user profile album (2 to 10 public image URLs) using multi-photo profile consensus to collapse single-frame CDN compression false positives. Returns sanitized album consensus and per-photo verdicts.",
    {
      profile_id: z
        .string()
        .min(1)
        .optional()
        .describe("Client profile or user identifier (e.g. user_84729)."),
      image_urls: z
        .array(z.string().url())
        .min(2)
        .max(10)
        .describe("List of 2 to 10 public HTTP/HTTPS portrait URLs representing the profile album."),
      strict_mode: z
        .boolean()
        .optional()
        .describe("Enable B2B strict verification mode requiring a minimum Authentic photo quorum to PASS."),
      enforce_ingress_contract: z
        .boolean()
        .optional()
        .describe("Enforce high-resolution optical framing gate."),
      shadow_soft_ingress: z
        .boolean()
        .optional()
        .describe("Map low-resolution ingress contract misses to Uncertain Safe Harbor instead of HTTP 422."),
    },
    async (args) => {
      const result = await handleVerifyProfileAlbum(args, deps);
      return toSdkToolResult(result);
    },
  );

  server.tool(
    "issue_art50_attestation",
    "Analyze a portrait image (via URL or base64) and issue a cryptographically signed HMAC-SHA256 EktaCore authenticity attestation token alongside a sanitized probabilistic verdict to support EU AI Act Article 50 audit workflows.",
    {
      image_url: z
        .string()
        .url()
        .optional()
        .describe("Publicly accessible HTTP/HTTPS URL of the portrait image (provide either image_url or image_base64)."),
      image_base64: z
        .string()
        .min(1)
        .max(MAX_IMAGE_BASE64_LENGTH)
        .optional()
        .describe("Base64-encoded portrait image bytes or data:image/...;base64,... URI (provide either image_url or image_base64)."),
      strict_mode: z
        .boolean()
        .optional()
        .describe("Enable B2B strict verification thresholds."),
      enforce_ingress_contract: z
        .boolean()
        .optional()
        .describe("Enforce high-resolution optical framing gate."),
      shadow_soft_ingress: z
        .boolean()
        .optional()
        .describe("Map low-resolution ingress contract misses to Uncertain Safe Harbor instead of HTTP 422."),
    },
    async (args) => {
      const result = await handleIssueArt50Attestation(args, deps);
      return toSdkToolResult(result);
    },
  );

  return server;
}

function isMainModule(): boolean {
  if (process.env.EKTACORE_MCP_DISABLE_AUTOSTART === "1") {
    return false;
  }
  const entry = process.argv[1];
  if (!entry) {
    return false;
  }
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

export async function main(): Promise<void> {
  const server = createEktaCoreMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("EktaCore MCP server running on stdio");
}

if (isMainModule()) {
  main().catch((error) => {
    console.error("Fatal error in EktaCore MCP server:", error);
    process.exit(1);
  });
}
