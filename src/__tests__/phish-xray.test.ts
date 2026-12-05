import http from "node:http"
import { describe, expect, it } from "vitest"
import { analyzePhishingMessage, inspectUrl } from "../analyzer.js"
import { createHttpServer } from "../cli.js"
import { handleJsonRpc } from "../mcp.js"

describe("passive URL inspection", () => {
  it("flags brand impersonation on lookalike domains", () => {
    const result = inspectUrl("https://paypal-account-security-verify.top/login")
    expect(result.valid).toBe(true)
    expect(result.verdict).not.toBe("low")
    expect(result.evidence.map((item) => item.code)).toContain("brand-impersonation")
  })

  it("does not flag official brand domains", () => {
    const result = inspectUrl("https://www.paypal.com/signin")
    expect(result.score).toBe(0)
    expect(result.verdict).toBe("low")
  })

  it("flags raw IP links and insecure transport", () => {
    const result = inspectUrl("http://192.0.2.10/login")
    expect(result.verdict).toBe("suspicious")
    expect(result.evidence.map((item) => item.code)).toEqual(expect.arrayContaining(["ip-host", "not-https"]))
  })

  it("handles malformed URLs without throwing", () => {
    const result = inspectUrl("not a url")
    expect(result.valid).toBe(false)
    expect(result.evidence[0].code).toBe("invalid-url")
  })
})

describe("message analysis", () => {
  it("scores credential theft plus urgency plus impersonation as high risk", () => {
    const result = analyzePhishingMessage({
      sender: "PayPal Security <security@paypal-alerts.example>",
      subject: "Action required",
      message: "Dear customer, your PayPal account will be suspended within 24 hours. Verify your account immediately and confirm your password: https://paypal-account-security-verify.top/login",
    })
    expect(result.verdict).toBe("high")
    expect(result.score).toBeGreaterThanOrEqual(55)
    expect(result.evidence.map((item) => item.code)).toEqual(expect.arrayContaining(["urgency-pressure", "credential-request"]))
    expect(result.recommendedActions[0]).toMatch(/Do not click/i)
  })

  it("keeps ordinary expected messages low risk", () => {
    const result = analyzePhishingMessage({ message: "Your receipt from Example Shop is attached. Thanks for your order." })
    expect(result.verdict).toBe("low")
    expect(result.urls).toHaveLength(0)
  })
})

describe("MCP protocol", () => {
  it("initializes and lists defensive tools", () => {
    const init = handleJsonRpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } }) as never
    expect(init.result.serverInfo.name).toBe("phish-xray")
    const list = handleJsonRpc({ jsonrpc: "2.0", id: 2, method: "tools/list" }) as never
    expect(list.result.tools.map((tool: { name: string }) => tool.name)).toEqual(["analyze_phishing_message", "inspect_urls"])
  })

  it("calls analyze_phishing_message and returns structured content", () => {
    const response = handleJsonRpc({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "analyze_phishing_message", arguments: { message: "Verify your account immediately https://paypal-security-example.top" } },
    }) as never
    expect(response.result.isError).toBe(false)
    expect(response.result.structuredContent.verdict).toBeDefined()
  })

  it("returns a tool error for missing arguments", () => {
    const response = handleJsonRpc({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "inspect_urls", arguments: {} } }) as never
    expect(response.result.isError).toBe(true)
  })
})

describe("HTTP MCP endpoint", () => {
  async function withServer(run: (base: string) => Promise<void>): Promise<void> {
    const server = createHttpServer()
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
    const address = server.address()
    const port = typeof address === "object" && address ? address.port : 0
    try {
      await run(`http://127.0.0.1:${port}`)
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()))
    }
  }

  it("serves health and MCP JSON-RPC", async () => {
    await withServer(async (base) => {
      const health = await fetch(`${base}/health`)
      expect(health.status).toBe(200)
      const response = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      })
      expect(response.status).toBe(200)
      const body = await response.json() as never
      expect(body.result.tools).toHaveLength(2)
    })
  })

  it("rejects disallowed browser origins", async () => {
    await withServer(async (base) => {
      const response = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: "https://evil.example" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      })
      expect(response.status).toBe(403)
    })
  })
})
