import { analyzePhishingMessage, inspectUrl } from "./analyzer.js"

export const SERVER_NAME = "phish-xray"
export const SERVER_VERSION = "0.2.1"
export const DEFAULT_PROTOCOL_VERSION = "2025-06-18"
const SUPPORTED_PROTOCOLS = new Set(["2025-06-18", "2025-03-26", "2024-11-05"])

interface JsonRpcRequest {
  jsonrpc?: string
  id?: string | number | null
  method?: string
  params?: Record<string, unknown>
}

function textResult(data: unknown, isError = false): Record<string, unknown> {
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
    structuredContent: data,
    isError,
  }
}

function errorResult(message: string): Record<string, unknown> {
  return textResult({ error: message }, true)
}

const TOOLS = [
  {
    name: "analyze_phishing_message",
    title: "Analyze phishing message",
    description: "Passive defensive triage for a suspicious email, SMS, DM, or chat message. Extracts URLs, scores social-engineering and domain evidence, and returns recommended safe actions. Does not click or fetch links.",
    inputSchema: {
      type: "object",
      properties: {
        message: { type: "string", description: "The suspicious message body. Do not include unrelated private messages." },
        sender: { type: "string", description: "Optional visible sender address or identifier." },
        subject: { type: "string", description: "Optional email subject." },
        urls: { type: "array", items: { type: "string" }, description: "Optional URLs already extracted from the message." },
        context: { type: "string", description: "Optional user context, such as whether the message was expected." },
      },
      required: ["message"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  },
  {
    name: "inspect_urls",
    title: "Inspect URLs passively",
    description: "Passive URL risk inspection without network access, link clicking, DNS lookups, or destination fetching. Useful before deciding whether a link deserves independent verification.",
    inputSchema: {
      type: "object",
      properties: {
        urls: { type: "array", items: { type: "string" }, minItems: 1, maxItems: 20, description: "URLs to inspect." },
      },
      required: ["urls"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  },
]

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined
}

function asStringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined
  const strings = value.filter((item): item is string => typeof item === "string").slice(0, 20)
  return strings.length === value.length ? strings : undefined
}

export function callTool(name: string, args: Record<string, unknown> | undefined): Record<string, unknown> {
  if (name === "analyze_phishing_message") {
    const message = asString(args?.message)
    if (!message?.trim()) return errorResult("message is required")
    const urls = args?.urls === undefined ? undefined : asStringArray(args.urls)
    if (args?.urls !== undefined && !urls) return errorResult("urls must be an array of strings")
    return textResult(analyzePhishingMessage({
      message,
      sender: asString(args?.sender),
      subject: asString(args?.subject),
      urls,
      context: asString(args?.context),
    }))
  }

  if (name === "inspect_urls") {
    const urls = asStringArray(args?.urls)
    if (!urls?.length) return errorResult("urls must be a non-empty array of strings")
    return textResult({
      inspections: urls.map(inspectUrl),
      limitations: ["Passive inspection does not fetch destinations, execute redirects, or consult live threat intelligence."],
    })
  }

  return errorResult(`unknown tool: ${name}`)
}

export function handleJsonRpc(input: unknown): unknown | undefined {
  const request = input as JsonRpcRequest
  if (!request || typeof request !== "object" || request.jsonrpc !== "2.0" || typeof request.method !== "string") {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC request" } }
  }

  const id = request.id
  const isNotification = id === undefined || id === null
  const respond = (result: unknown): unknown | undefined => isNotification ? undefined : { jsonrpc: "2.0", id, result }
  const fail = (code: number, message: string): unknown | undefined => isNotification ? undefined : { jsonrpc: "2.0", id, error: { code, message } }

  if (request.method === "notifications/initialized") return undefined
  if (request.method === "ping") return respond({})
  if (request.method === "initialize") {
    const requested = typeof request.params?.protocolVersion === "string" ? request.params.protocolVersion : DEFAULT_PROTOCOL_VERSION
    const protocolVersion = SUPPORTED_PROTOCOLS.has(requested) ? requested : DEFAULT_PROTOCOL_VERSION
    return respond({
      protocolVersion,
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: SERVER_NAME, title: "Phish X-Ray", version: SERVER_VERSION },
      instructions: "Use these tools for defensive phishing triage. They perform passive analysis only and never click, fetch, or execute suspicious links.",
    })
  }
  if (request.method === "tools/list") return respond({ tools: TOOLS })
  if (request.method === "tools/call") {
    const name = typeof request.params?.name === "string" ? request.params.name : ""
    const args = request.params?.arguments
    return respond(callTool(name, args && typeof args === "object" ? args as Record<string, unknown> : undefined))
  }
  return fail(-32601, `Method not found: ${request.method}`)
}
