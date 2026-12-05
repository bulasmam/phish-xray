#!/usr/bin/env node
import fs from "node:fs"
import http from "node:http"
import readline from "node:readline"
import { fileURLToPath } from "node:url"
import { analyzePhishingMessage, inspectUrl } from "./analyzer.js"
import { handleJsonRpc, SERVER_VERSION } from "./mcp.js"

const HELP = `phish-xray — passive phishing triage MCP connector

Usage:
  phish-xray stdio
  phish-xray serve [--port 8787] [--host 0.0.0.0]
  phish-xray analyze --text <message> [--url <url>] [--sender <sender>]
  phish-xray version

The analyzer is defensive and passive: it never clicks, fetches, or executes suspicious links.
`

function parseArgs(argv: string[]): { command: string; values: Map<string, string>; list: Map<string, string[]> } {
  const [command = "help", ...rest] = argv
  const values = new Map<string, string>()
  const list = new Map<string, string[]>()
  for (let index = 0; index < rest.length; index++) {
    const arg = rest[index]
    if (!arg.startsWith("--")) continue
    const key = arg.slice(2)
    const value = rest[index + 1] && !rest[index + 1].startsWith("--") ? rest[++index] : "true"
    values.set(key, value)
    list.set(key, [...(list.get(key) ?? []), value])
  }
  return { command, values, list }
}

function runStdio(): void {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity })
  rl.on("line", (line) => {
    if (!line.trim()) return
    try {
      const response = handleJsonRpc(JSON.parse(line))
      if (response !== undefined) process.stdout.write(`${JSON.stringify(response)}\n`)
    } catch {
      process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })}\n`)
    }
  })
}

function allowedOrigin(origin: string | undefined): boolean {
  if (!origin) return true
  const configured = process.env.PHISH_XRAY_ALLOWED_ORIGINS?.split(",").map((item) => item.trim()).filter(Boolean)
  const allowed = configured?.length ? configured : ["https://claude.ai", "https://claude.com"]
  try {
    const url = new URL(origin)
    if (["localhost", "127.0.0.1", "::1"].includes(url.hostname)) return true
    return allowed.includes(url.origin)
  } catch {
    return false
  }
}

function clientKey(req: http.IncomingMessage): string {
  return String(req.headers["x-forwarded-for"] ?? req.socket.remoteAddress ?? "unknown").split(",")[0].trim()
}

export function createHttpServer(): http.Server {
  const buckets = new Map<string, { count: number; resetAt: number }>()
  return http.createServer((req, res) => {
    const send = (status: number, body?: unknown): void => {
      const payload = body === undefined ? "" : JSON.stringify(body)
      res.writeHead(status, {
        "content-type": body === undefined ? "text/plain" : "application/json",
        "access-control-allow-origin": req.headers.origin ?? "*",
        "access-control-allow-headers": "content-type, mcp-protocol-version",
        "access-control-allow-methods": "POST, OPTIONS",
        "cache-control": "no-store",
      })
      res.end(payload)
    }

    if (!allowedOrigin(typeof req.headers.origin === "string" ? req.headers.origin : undefined)) {
      send(403, { error: "Forbidden origin" })
      return
    }
    if (req.method === "OPTIONS") {
      send(204)
      return
    }
    if (req.method === "GET" && req.url === "/health") {
      send(200, { ok: true, service: "phish-xray", version: SERVER_VERSION })
      return
    }
    if (req.method !== "POST" || req.url !== "/mcp") {
      send(404, { error: "Use POST /mcp for MCP JSON-RPC or GET /health" })
      return
    }

    const key = clientKey(req)
    const now = Date.now()
    const bucket = buckets.get(key) ?? { count: 0, resetAt: now + 60_000 }
    if (now > bucket.resetAt) {
      bucket.count = 0
      bucket.resetAt = now + 60_000
    }
    bucket.count++
    buckets.set(key, bucket)
    if (buckets.size > 5000) {
      for (const [bucketKey, value] of buckets) {
        if (now > value.resetAt) buckets.delete(bucketKey)
      }
    }
    if (bucket.count > 120) {
      send(429, { error: "Rate limit exceeded" })
      return
    }

    let body = ""
    req.on("data", (chunk) => {
      body += chunk
      if (body.length > 64 * 1024) req.destroy()
    })
    req.on("end", () => {
      try {
        const parsed = JSON.parse(body)
        const response = handleJsonRpc(parsed)
        if (response === undefined) send(202)
        else send(200, response)
      } catch {
        send(400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })
      }
    })
    req.on("error", () => send(400, { error: "Invalid request body" }))
  })
}

function runAnalyze(values: Map<string, string>, list: Map<string, string[]>): number {
  const text = values.get("text")
  if (!text) {
    console.error("analyze requires --text <message>")
    return 1
  }
  const result = analyzePhishingMessage({ message: text, sender: values.get("sender"), urls: list.get("url") })
  console.log(JSON.stringify(result, null, 2))
  return 0
}

export function main(argv = process.argv.slice(2)): number {
  const args = parseArgs(argv)
  if (["help", "--help", "-h"].includes(args.command)) {
    console.log(HELP)
    return 0
  }
  if (["version", "--version", "-v"].includes(args.command)) {
    console.log(`phish-xray ${SERVER_VERSION}`)
    return 0
  }
  if (args.command === "stdio") {
    runStdio()
    return 0
  }
  if (args.command === "analyze") return runAnalyze(args.values, args.list)
  if (args.command === "serve") {
    const port = Number(args.values.get("port") ?? 8787)
    const host = args.values.get("host") ?? "0.0.0.0"
    createHttpServer().listen(port, host, () => {
      console.log(`phish-xray MCP endpoint listening on http://${host}:${port}/mcp`)
    })
    return 0
  }
  console.error(`unknown command: ${args.command}`)
  return 1
}

const invokedPath = process.argv[1] ? fs.realpathSync(process.argv[1]) : ""
if (invokedPath && invokedPath === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
