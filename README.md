# phish-xray

**Passive phishing triage as an MCP connector.**

`phish-xray` helps an AI assistant inspect suspicious emails, SMS messages, DMs, and URLs without clicking or fetching the destination. It extracts deterministic evidence — social-engineering pressure, credential requests, brand impersonation (global brands plus Turkish banks, e-Devlet, marketplaces and carriers), typosquat/homoglyph domains (including `rn`→`m` style tricks), bare-domain extraction, nested redirect parameters, executable download links, raw IP hosts, URL shorteners, insecure transport, and multilingual social-engineering phrases — and returns a risk verdict plus safe next actions.

## Principles

- **Defensive only:** helps users avoid phishing; it does not scan, attack, or interact with targets.
- **Passive by default:** no link fetching, redirect execution, DNS lookup, or page rendering.
- **Privacy-aware:** no message content is logged by the server.
- **Human judgment stays in control:** the output is evidence and recommended actions, not a guarantee.

## Tools

### `analyze_phishing_message`

Analyzes a suspicious message with optional sender, subject, URLs, and user context. Link-free scams are covered too, such as a contact claiming a new phone number and asking for an IBAN transfer.

Returns:

- `score` and `verdict` (`low`, `suspicious`, `high`)
- concrete evidence items
- passive URL inspections
- recommended actions
- limitations of the analysis

### `inspect_urls`

Passively inspects up to 20 URLs for structural phishing evidence. Inputs may be full `http(s)` URLs or bare domains such as `example.com/login`; bare domains are analyzed without assuming that HTTPS was actually used.

## Install

```bash
npm install -g @posewalker/phish-xray
```

Or run from source:

```bash
npm install
npm run build
```

## Quick CLI check

```bash
phish-xray analyze \
  --text "Your PayPal account will be suspended within 24 hours. Verify your password: https://paypal-security-example.top/login" \
  --sender "PayPal Security <security@paypal-alerts.example>"
```

## Local MCP over stdio

```bash
phish-xray stdio
```

Claude Desktop-style MCP configuration:

```json
{
  "mcpServers": {
    "phish-xray": {
      "command": "phish-xray",
      "args": ["stdio"]
    }
  }
}
```

## Remote MCP over HTTP

Live public connector endpoint and browser demo:

```text
https://devpose.net/phish-xray/mcp
https://devpose.net/#phish-xray
```

Run your own instance:

```bash
phish-xray serve --port 8787
```

Endpoints:

- `POST /mcp` — MCP Streamable HTTP-style JSON-RPC endpoint
- `GET /health` — health check

The server supports `initialize`, `ping`, `tools/list`, and `tools/call`. It includes a small in-memory per-client rate limit, a 64 KiB request limit, `no-store` responses, and Origin validation. Browser origins are limited to Claude origins and localhost by default; non-browser MCP clients normally do not send an `Origin` header. Set `PHISH_XRAY_ALLOWED_ORIGINS` to a comma-separated origin allowlist when deploying behind another trusted web origin.

## Example verdict

```json
{
  "score": 84,
  "verdict": "high",
  "summary": "High phishing risk: do not click links, reply, or enter credentials. Verify independently through an official app or typed domain."
}
```

## Important limitations

This is passive heuristic analysis. A low score does **not** prove a message is safe, and a high score does **not** prove malicious intent. The connector intentionally does not consult live threat intelligence or open the destination. For high-impact decisions, verify through an independently trusted channel.

## Development

```bash
npm test
npm run build
```

Runtime dependencies: none.
