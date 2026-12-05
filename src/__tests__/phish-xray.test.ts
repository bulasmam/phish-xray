import http from "node:http"
import { describe, expect, it } from "vitest"
import { analyzePhishingMessage, extractUrls, inspectUrl } from "../analyzer.js"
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

  it("flags homoglyph and one-edit brand lookalikes", () => {
    const result = inspectUrl("https://paypa1-security.top/login")
    expect(result.valid).toBe(true)
    expect(result.evidence.map((item) => item.code)).toContain("brand-lookalike-domain")
  })

  it("flags nested redirect destinations and executable downloads", () => {
    const redirect = inspectUrl("https://redirect.example/click?url=https%3A%2F%2Fevil.example%2Flogin")
    expect(redirect.evidence.map((item) => item.code)).toContain("nested-redirect-url")
    const executable = inspectUrl("https://files.example/update.apk")
    expect(executable.evidence.map((item) => item.code)).toContain("executable-download")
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

  it("extracts bare domains without treating them as full URLs", () => {
    const text = "Verify here: secure-example.top/login"
    expect(extractUrls(text)).toEqual(["secure-example.top/login"])
    const result = analyzePhishingMessage({ message: text })
    expect(result.urls[0]?.valid).toBe(true)
    expect(result.urls[0]?.evidence.map((item) => item.code)).toContain("scheme-unspecified")
  })

  it("detects Turkish credential and urgency phishing language", () => {
    const result = analyzePhishingMessage({
      message: "Hesabınız 24 saat içinde askıya alınacak. Acil doğrulama için şifre ve doğrulama kodu girin: guvenli-dogrulama.top",
    })
    expect(result.evidence.map((item) => item.code)).toEqual(expect.arrayContaining(["urgency-pressure", "credential-request"]))
    expect(result.urls).toHaveLength(1)
  })

  it("detects Japanese account-pressure and credential phishing language", () => {
    const result = analyzePhishingMessage({ message: "アカウントが停止されます。至急確認してください。パスワードと認証コードを入力してください。" })
    expect(result.evidence.map((item) => item.code)).toEqual(expect.arrayContaining(["urgency-pressure", "credential-request"]))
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

describe("v0.2.1 lookalike and regional coverage", () => {
  it("flags rn-for-m typosquats on their own", () => {
    const result = analyzePhishingMessage({ message: "Your order is on hold, log in at https://arnazon.com/account" })
    expect(result.evidence.map((item) => item.code)).toContain("lookalike-brand-link")
    expect(result.verdict).not.toBe("low")
  })

  it("treats a Cyrillic homoglyph brand link as high risk even without other lures", () => {
    const result = analyzePhishingMessage({ message: "Sign in to confirm: https://p\u0430ypal.com/secure" })
    expect(result.verdict).toBe("high")
  })

  it("flags one-edit typosquats of longer brands", () => {
    const url = inspectUrl("https://gooogle.com/login")
    expect(url.evidence.map((item) => item.code)).toContain("brand-typosquat-domain")
    const result = analyzePhishingMessage({ message: "Check https://gooogle.com/login" })
    expect(result.evidence.map((item) => item.code)).toContain("typosquat-brand-link")
  })

  it("detects Turkish bank impersonation as high risk", () => {
    const result = analyzePhishingMessage({ message: "Sayın müşterimiz, hesabınız askıya alınacaktır. Hemen doğrulayın: garanti-bbva-guvenlik.xyz" })
    expect(result.evidence.map((item) => item.code)).toEqual(expect.arrayContaining(["urgency-pressure", "generic-greeting", "brand-named-link"]))
    expect(result.verdict).toBe("high")
  })

  it("extracts bare shortener links from Turkish cargo scams", () => {
    const result = analyzePhishingMessage({ message: "PTT Kargo: gönderiniz gümrükte bekliyor, gümrük ücreti ödemesi için tıklayın bit.ly/3xYz" })
    expect(result.urls[0]?.evidence.map((item) => item.code)).toContain("url-shortener")
    expect(result.evidence.map((item) => item.code)).toContain("payment-lure")
  })

  it("scores parcel and customs-fee SMS scams with hidden links as risky", () => {
    const tr = analyzePhishingMessage({ message: "PTT Kargo: gönderiniz gümrükte bekliyor, gümrük ücreti ödemesi için tıklayın bit.ly/3xYz" })
    expect(tr.evidence.map((item) => item.code)).toEqual(expect.arrayContaining(["delivery-lure", "hidden-link-with-lure", "brand-claim-link-mismatch"]))
    expect(tr.verdict).not.toBe("low")
    const yurtici = analyzePhishingMessage({ message: "Yurtiçi Kargo: adres bilginiz eksik olduğu için paketiniz teslim edilemedi. Güncellemek için: yurtici-teslimat.top" })
    expect(yurtici.verdict).not.toBe("low")
    const usps = analyzePhishingMessage({ message: "USPS: Your package is on hold due to an incomplete address. Pay the $1.99 redelivery fee: https://bit.ly/usps-redeliver" })
    expect(usps.verdict).toBe("high")
  })

  it("keeps genuine carrier notices and plain short links low risk", () => {
    for (const message of [
      "PTT: 123456 numaralı gönderiniz dağıtıma çıkmıştır. Takip: https://gonderitakip.ptt.gov.tr",
      "Yurtiçi Kargo: kargonuz yola çıktı. Takip: https://www.yurticikargo.com/tr/online-servisler/gonderi-sorgula",
      "Slides from today: https://bit.ly/team-slides",
      "Your delivery is scheduled for tomorrow between 9 and 12.",
    ]) {
      expect(analyzePhishingMessage({ message }).verdict, message).toBe("low")
    }
  })

  it("matches uppercase Turkish text", () => {
    const result = analyzePhishingMessage({ message: "SAYIN MÜŞTERİMİZ, HESABINIZ ASKIYA ALINACAK. ŞİFRE GİRİN." })
    expect(result.evidence.map((item) => item.code)).toEqual(expect.arrayContaining(["urgency-pressure", "credential-request", "generic-greeting"]))
  })

  it("keeps official regional domains clean, including bare .com.tr", () => {
    expect(extractUrls("Giriş: garantibbva.com.tr/giris")).toEqual(["garantibbva.com.tr/giris"])
    for (const url of ["https://www.garantibbva.com.tr/", "https://www.amazon.com.tr/", "garantibbva.com.tr/giris", "https://www.turkiye.gov.tr/"]) {
      const result = inspectUrl(url)
      expect(result.evidence.filter((item) => item.severity === "high"), url).toHaveLength(0)
    }
  })

  it("flags new-number family impersonation money requests without links", () => {
    const tr = analyzePhishingMessage({ message: "Anne selam, telefonum bozuldu bu yeni numaram. Acil bir ödeme yapmam lazım, 4.500 TL'yi şu IBAN'a atar mısın? Kimseye söyleme." })
    expect(tr.evidence.map((item) => item.code)).toEqual(expect.arrayContaining(["new-number-claim", "money-transfer-request", "secrecy-request", "contact-impersonation-money"]))
    expect(tr.verdict).toBe("high")
    expect(tr.recommendedActions[0]).toMatch(/old number/i)
    const en = analyzePhishingMessage({ message: "Hi mum, this is my new number, I dropped my phone. Can you send me $400 by bank transfer? Don't tell dad." })
    expect(en.verdict).toBe("high")
    const iban = analyzePhishingMessage({ message: "Selam, yeni numaram bu. Şu hesaba atar mısın: TR33 0006 1005 1978 6457 8413 26" })
    expect(iban.evidence.map((item) => item.code)).toContain("contact-impersonation-money")
  })

  it("keeps ordinary new-number and invoice messages low risk", () => {
    for (const message of [
      "Merhaba, bu yeni numaram, kaydedebilirsin.",
      "Here is my new number for work, save it when you can.",
      "Fatura ödemesini havale ile yapabilirsiniz, iyi çalışmalar.",
      "Kira için IBAN: TR33 0006 1005 1978 6457 8413 26",
    ]) {
      expect(analyzePhishingMessage({ message }).verdict, message).toBe("low")
    }
  })

  it("does not flag short brands inside unrelated words or one-edit neighbours", () => {
    for (const url of ["https://pineapple.com/", "https://otherwise.com/", "https://wine.com/", "https://chose.com/", "https://modern.com/"]) {
      const result = inspectUrl(url)
      expect(result.score, url).toBe(0)
    }
    const result = analyzePhishingMessage({ message: "Recipes at https://pineapple.com and wine pairing at https://wine.com" })
    expect(result.verdict).toBe("low")
  })
})
