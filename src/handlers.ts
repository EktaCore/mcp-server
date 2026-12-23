import {
  EktaCoreApiError,
  EktaCoreConfigError,
  EktaCoreValidationError,
  createEktaCoreClientFromEnv,
} from "./client.js";
import type {
  EktaCoreClient,
  IssueArt50AttestationInput,
  VerifyFaceAuthenticityInput,
  VerifyProfileAlbumInput,
} from "./client.js";

export interface McpTextContent {
  type: "text";
  text: string;
}

export interface McpToolResult {
  content: McpTextContent[];
  isError?: boolean;
}

export interface ToolHandlerDeps {
  client?: EktaCoreClient;
  env?: Record<string, string | undefined>;
  fetchFn?: typeof fetch;
}

function resolveClient(deps?: ToolHandlerDeps): EktaCoreClient {
  if (deps?.client) {
    return deps.client;
  }
  return createEktaCoreClientFromEnv(deps?.env, { fetchFn: deps?.fetchFn });
}

function successResult(payload: unknown): McpToolResult {
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify(payload, null, 2),
      },
    ],
  };
}

function errorResult(error: unknown): McpToolResult {
  if (error instanceof EktaCoreConfigError) {
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              error: error.code,
              message: error.message,
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  if (error instanceof EktaCoreValidationError) {
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              error: error.code,
              message: error.message,
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  if (error instanceof EktaCoreApiError) {
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              error: error.code,
              status: error.status,
              message: error.message,
              ...(error.retryAfterSeconds !== undefined
                ? { retry_after_seconds: error.retryAfterSeconds }
                : {}),
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  const message = error instanceof Error ? error.message : String(error);
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify(
          {
            error: "INTERNAL_ERROR",
            message,
          },
          null,
          2,
        ),
      },
    ],
  };
}

export async function handleVerifyFaceAuthenticity(
  args: VerifyFaceAuthenticityInput,
  deps?: ToolHandlerDeps,
): Promise<McpToolResult> {
  try {
    const client = resolveClient(deps);
    const result = await client.verifyFaceAuthenticity(args ?? {});
    return successResult(result);
  } catch (error) {
    return errorResult(error);
  }
}

export async function handleVerifyProfileAlbum(
  args: VerifyProfileAlbumInput,
  deps?: ToolHandlerDeps,
): Promise<McpToolResult> {
  try {
    const client = resolveClient(deps);
    const result = await client.verifyProfileAlbum(args ?? { image_urls: [] });
    return successResult(result);
  } catch (error) {
    return errorResult(error);
  }
}

export async function handleIssueArt50Attestation(
  args: IssueArt50AttestationInput,
  deps?: ToolHandlerDeps,
): Promise<McpToolResult> {
  try {
    const client = resolveClient(deps);
    const result = await client.issueArt50Attestation(args ?? {});
    return successResult(result);
  } catch (error) {
    return errorResult(error);
  }
}
