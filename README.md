# @ektacore/mcp-server

[![Glama MCP Score](https://glama.ai/mcp/servers/EktaCore/mcp-server/badges/score.svg)](https://glama.ai/mcp/servers/EktaCore/mcp-server)
[![CI](https://github.com/EktaCore/mcp-server/actions/workflows/ci.yml/badge.svg)](https://github.com/EktaCore/mcp-server/actions/workflows/ci.yml)

Official Model Context Protocol (MCP) server for **EktaCore**: portrait authenticity and AI detection for static face photos, multi-photo profile screening, and signed HMAC-SHA256 audit receipts supporting EU AI Act Article 50 workflows.

- **~0.4s CPU latency** (zero GPU required, zero photos stored on disk in EEA/Frankfurt)
- **Scope:** Static face portraits only (no video/audio or active human liveness; probabilistic screening, not a standalone legal certificate)
- **Safe Harbor liveness routing** (`Uncertain` → `STEP_UP_LIVENESS`, avoiding false bans on compressed or retouched real portraits)
- **Strict Public/MCP JSON sanitization** (strips internal scoring and telemetry, exposing only clean decision fields and plain-English findings)

---

## Requirements

- **Node.js 18+** (uses built-in `fetch` and `stdio` MCP transport)
- **EktaCore API Key** (`ek_test_*` or `ek_live_*`). Get an instant free 50-scan sandbox key at [https://ektacore.com/#sandbox-signup](https://ektacore.com/#sandbox-signup). Self-serve `ek_test_*` sandbox keys work across all 3 tools (`image_base64`, `image_url`, and 2 to 3 URLs on `verify_profile_album`); paid B2B keys support 2 to 10 URLs per album.

### Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `EKTACORE_API_KEY` | Yes | (none) | EktaCore API key (`ek_test_*` or `ek_live_*`) sent via `X-API-Key` |
| `EKTACORE_API_BASE` | No | `https://ektacore.com` | EktaCore API base URL (`https://` required; `http://` allowed only for `localhost` or `127.0.0.1`) |
| `EKTACORE_TIMEOUT_MS` | No | `30000` | HTTP request timeout in milliseconds |

---

## Installation & Client Configuration

### Claude Desktop

Add to your `claude_desktop_config.json` (macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`, Windows: `%APPDATA%\Claude\claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "ektacore": {
      "command": "npx",
      "args": ["-y", "@ektacore/mcp-server"],
      "env": {
        "EKTACORE_API_KEY": "ek_test_your_key_here"
      }
    }
  }
}
```

### Cursor

Add to `.cursor/mcp.json` in your project or `~/.cursor/mcp.json` globally:

```json
{
  "mcpServers": {
    "ektacore": {
      "command": "npx",
      "args": ["-y", "@ektacore/mcp-server"],
      "env": {
        "EKTACORE_API_KEY": "ek_test_your_key_here",
        "EKTACORE_API_BASE": "https://ektacore.com"
      }
    }
  }
}
```

### Custom Agent Frameworks

#### TypeScript / Node.js (`@modelcontextprotocol/sdk`)

```ts
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const transport = new StdioClientTransport({
  command: "npx",
  args: ["-y", "@ektacore/mcp-server"],
  env: {
    ...process.env,
    EKTACORE_API_KEY: process.env.EKTACORE_API_KEY ?? "",
  },
});

const client = new Client({ name: "my-agent", version: "1.0.0" });
await client.connect(transport);

const result = await client.callTool({
  name: "verify_face_authenticity",
  arguments: { image_url: "https://example.com/portrait.jpg" },
});
```

#### Python (`mcp`)

```python
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

server_params = StdioServerParameters(
    command="npx",
    args=["-y", "@ektacore/mcp-server"],
    env={"EKTACORE_API_KEY": "ek_test_your_key_here"},
)

async with stdio_client(server_params) as (read, write):
    async with ClientSession(read, write) as session:
        await session.initialize()
        res = await session.call_tool(
            "verify_face_authenticity",
            {"image_url": "https://example.com/portrait.jpg"},
        )
```

---

## Available MCP Tools

### 1. `verify_face_authenticity`

Screens a single portrait image (`image_url` **or** `image_base64`) using `POST /api/v1/analyze/url` or multipart `POST /api/v1/analyze?include_heatmap=false`.

**Inputs:**
- `image_url` (string, optional): Public HTTP/HTTPS image URL
- `image_base64` (string, optional): Base64-encoded image bytes or `data:image/...;base64,...` URI
- `strict_mode` (boolean, optional): Enforce strict verification thresholds
- `enforce_ingress_contract` (boolean, optional): Enforce high-resolution optical framing gate
- `shadow_soft_ingress` (boolean, optional): Map low-resolution misses to `Uncertain` Safe Harbor

**Sanitized Output:**
Returns `verdict`, `confidence_tier`, `safe_harbor`, `recommended_action`, `ingress_verdict`, `faces_detected`, `summary`, `findings`, `processing_time_ms`, and `model_version`.

### 2. `verify_profile_album`

Evaluates a multi-photo profile album via `POST /api/v1/analyze/profile` using EktaCore multi-photo consensus (2 to 3 URLs on free `ek_test_*` sandbox keys; 2 to 10 URLs on paid B2B keys).

**Inputs:**
- `profile_id` (string, optional): Client profile identifier
- `image_urls` (string[], required, 2-3 URLs on sandbox / 2-10 on paid B2B): Public HTTP/HTTPS portrait URLs
- `strict_mode`, `enforce_ingress_contract`, `shadow_soft_ingress` (boolean, optional)

**Sanitized Output:**
Returns `profile_id`, `profile_verdict` (`VERIFIED_AUTHENTIC` | `FLAGGED_SYNTHETIC` | `INCONCLUSIVE`), `action` (`PASS` | `BLOCK` | `STEP_UP`), `confidence_tier`, `safe_harbor`, `summary`, `primary_reason`, `photos_submitted`, `photos_analyzed`, `processing_time_ms`, `photos` (sanitized per-photo verdicts), and `model_version`.

### 3. `issue_art50_attestation`

Analyzes a portrait (`image_url` **or** `image_base64`) with `include_attestation=true` and returns a signed HMAC-SHA256 `attestation_token` audit receipt alongside the sanitized probabilistic verdict to support EU AI Act Article 50 governance workflows (not a standalone legal compliance certificate).

---

## Development & Testing

```bash
npm install
npm run build
npm test
```
