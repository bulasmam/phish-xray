export type RiskVerdict = "low" | "suspicious" | "high"

export interface Evidence {
  code: string
  severity: "low" | "medium" | "high"
  detail: string
  weight: number
}

export interface UrlInspection {
  input: string
  normalizedUrl?: string
  host?: string
  registrableDomain?: string
  valid: boolean
  score: number
  verdict: RiskVerdict
  evidence: Evidence[]
}

export interface PhishingAssessment {
  score: number
  verdict: RiskVerdict
  summary: string
  evidence: Evidence[]
  urls: UrlInspection[]
  recommendedActions: string[]
  limitations: string[]
}

const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at"])
const RISKY_TLDS = new Set(["zip", "mov", "click", "link", "top", "xyz", "quest", "support", "live", "shop"])
const OFFICIAL_BRAND_DOMAINS: Record<string, string[]> = {
  paypal: ["paypal.com"],
  apple: ["apple.com", "icloud.com"],
  microsoft: ["microsoft.com", "live.com", "office.com", "outlook.com"],
  google: ["google.com", "accounts.google.com"],
  amazon: ["amazon.com"],
  netflix: ["netflix.com"],
  instagram: ["instagram.com"],
  facebook: ["facebook.com", "meta.com"],
  coinbase: ["coinbase.com"],
  binance: ["binance.com"],
  chase: ["chase.com"],
  wellsfargo: ["wellsfargo.com"],
  bankofamerica: ["bankofamerica.com"],
}
const MULTIPART_SUFFIXES = new Set(["co.uk", "org.uk", "ac.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp", "com.br", "com.tr", "com.cn", "co.in"])

const URGENCY_RE = /\b(urgent|immediately|within\s+\d+\s+(?:hours?|days?)|24\s*hours?|account\s+(?:will\s+be\s+)?(?:suspend|clos|terminat)|unusual\s+(?:sign[- ]?in|activity)|verify\s+(?:your\s+)?(?:account|identity)|action\s+required)\b/i
const CREDENTIAL_RE = /\b(password|passcode|one[- ]time\s+(?:code|password)|otp|2fa|verification\s+code|credit\s+card|debit\s+card|cvv|ssn|social\s+security|seed\s+phrase|private\s+key|wallet\s+recovery)\b/i
const PAYMENT_RE = /\b(wire\s+transfer|gift\s+cards?|bitcoin|crypto|refund|invoice|payment\s+failed|billing\s+problem|tax\s+refund)\b/i
const THREAT_RE = /\b(legal\s+action|arrest|lawsuit|permanently\s+(?:locked|closed)|lose\s+access|final\s+notice)\b/i
const URL_RE = /\bhttps?:\/\/[^\s<>"')\]]+/gi

function add(evidence: Evidence[], code: string, severity: Evidence["severity"], detail: string, weight: number): void {
  evidence.push({ code, severity, detail, weight })
}

export function verdictForScore(score: number): RiskVerdict {
  if (score >= 55) return "high"
  if (score >= 25) return "suspicious"
  return "low"
}

function registrableDomain(host: string): string {
  const labels = host.toLowerCase().split(".").filter(Boolean)
  if (labels.length <= 2) return host.toLowerCase()
  const suffix2 = labels.slice(-2).join(".")
  const suffix3 = labels.slice(-3).join(".")
  if (MULTIPART_SUFFIXES.has(suffix2)) return labels.slice(-3).join(".")
  if (MULTIPART_SUFFIXES.has(labels.slice(-2).join("."))) return suffix3
  return suffix2
}

function isIpAddress(host: string): boolean {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(":")
}

function cleanUrl(input: string): string {
  return input.trim().replace(/[.,;!]+$/g, "")
}

export function extractUrls(text: string): string[] {
  return [...new Set([...text.matchAll(URL_RE)].map((match) => cleanUrl(match[0])).filter(Boolean))].slice(0, 20)
}

export function inspectUrl(input: string): UrlInspection {
  const evidence: Evidence[] = []
  const cleaned = cleanUrl(input)
  let url: URL
  try {
    url = new URL(cleaned)
  } catch {
    add(evidence, "invalid-url", "medium", "URL could not be parsed safely.", 10)
    return { input, valid: false, score: 10, verdict: "low", evidence }
  }

  const host = url.hostname.toLowerCase()
  const domain = registrableDomain(host)
  const labels = host.split(".").filter(Boolean)
  const tld = labels.at(-1) ?? ""

  if (url.protocol !== "https:") add(evidence, "not-https", "medium", "The link does not use HTTPS.", 8)
  if (isIpAddress(host)) add(evidence, "ip-host", "high", "The link uses a raw IP address instead of a normal domain.", 18)
  if (url.username || url.password) add(evidence, "url-userinfo", "high", "The URL contains embedded user information, a classic phishing obfuscation pattern.", 14)
  if (host.startsWith("xn--") || host.includes(".xn--")) add(evidence, "punycode-host", "medium", "The domain uses punycode, which can hide lookalike characters.", 10)
  if (/[^\x00-\x7F]/.test(url.host)) add(evidence, "unicode-host", "medium", "The domain contains non-ASCII characters that may be homoglyph spoofing.", 10)
  if (SHORTENERS.has(domain)) add(evidence, "url-shortener", "medium", "A URL shortener hides the final destination.", 8)
  if (RISKY_TLDS.has(tld)) add(evidence, "risky-tld", "low", `The .${tld} TLD is frequently abused in low-cost phishing campaigns.`, 5)
  if (labels.length >= 4) add(evidence, "deep-subdomain", "medium", "The URL uses many subdomains, often used to hide the real domain.", 7)
  if (![80, 443, 0].includes(Number(url.port || 0))) add(evidence, "unusual-port", "low", "The URL uses an unusual network port.", 5)
  if (/%[0-9a-f]{2}/i.test(url.pathname + url.search)) add(evidence, "encoded-path", "low", "The URL path or query contains encoded characters that can obscure the destination.", 4)
  if (/(?:login|verify|secure|account|update|billing|support)[^/]*\./i.test(host) && labels.length > 2) {
    add(evidence, "trust-keyword-subdomain", "medium", "Trust words appear in the subdomain, which can make an unrelated domain look official.", 8)
  }
  if ((url.searchParams.get("token") || url.searchParams.get("session") || url.searchParams.get("auth")) && url.search.length > 80) {
    add(evidence, "long-tokenized-url", "low", "The URL carries a long tokenized query string; verify it came through an expected channel.", 3)
  }

  for (const [brand, officialDomains] of Object.entries(OFFICIAL_BRAND_DOMAINS)) {
    const mentionsBrand = host.includes(brand) || url.pathname.toLowerCase().includes(brand)
    const official = officialDomains.some((officialDomain) => domain === officialDomain || host === officialDomain || host.endsWith(`.${officialDomain}`))
    if (mentionsBrand && !official) {
      add(evidence, "brand-impersonation", "high", `The link references ${brand} but the real registrable domain is ${domain}, not an official ${brand} domain.`, 24)
    }
  }

  const score = Math.min(100, evidence.reduce((sum, item) => sum + item.weight, 0))
  return {
    input,
    normalizedUrl: url.toString(),
    host,
    registrableDomain: domain,
    valid: true,
    score,
    verdict: verdictForScore(score),
    evidence,
  }
}

function senderDomain(sender: string | undefined): string | undefined {
  if (!sender) return undefined
  const match = /@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\s*>?$/.exec(sender.trim())
  return match?.[1]?.toLowerCase()
}

export function analyzePhishingMessage(args: { message: string; sender?: string; subject?: string; urls?: string[]; context?: string }): PhishingAssessment {
  const text = [args.subject, args.message, args.context].filter(Boolean).join("\n")
  const evidence: Evidence[] = []
  const urls = [...new Set([...(args.urls ?? []), ...extractUrls(args.message)])].slice(0, 20).map(inspectUrl)

  if (URGENCY_RE.test(text)) add(evidence, "urgency-pressure", "medium", "The message uses urgency, account suspension, or unusual-activity pressure.", 12)
  if (CREDENTIAL_RE.test(text)) add(evidence, "credential-request", "high", "The message asks for or references credentials, MFA codes, payment cards, or recovery secrets.", 22)
  if (PAYMENT_RE.test(text)) add(evidence, "payment-lure", "medium", "The message uses payment, refund, invoice, crypto, or gift-card bait.", 10)
  if (THREAT_RE.test(text)) add(evidence, "threat-pressure", "medium", "The message uses threats or final-notice pressure.", 10)
  if (/\b(dear\s+(?:customer|user|sir|madam)|valued\s+customer)\b/i.test(text)) add(evidence, "generic-greeting", "low", "The message uses a generic greeting instead of a verified customer identity.", 4)
  if (/\b(kindly|revert back|do the needful)\b/i.test(text)) add(evidence, "scam-phraseology", "low", "The wording resembles common scam-template phrasing.", 4)

  const fromDomain = senderDomain(args.sender)
  if (fromDomain) {
    const fromRegistrable = registrableDomain(fromDomain)
    const firstLinkDomain = urls.find((item) => item.valid)?.registrableDomain
    if (firstLinkDomain && firstLinkDomain !== fromRegistrable) {
      add(evidence, "sender-link-mismatch", "medium", `The sender domain ${fromRegistrable} does not match the first link domain ${firstLinkDomain}.`, 10)
    }
    for (const [brand, officialDomains] of Object.entries(OFFICIAL_BRAND_DOMAINS)) {
      const claimsBrand = text.toLowerCase().includes(brand)
      const official = officialDomains.some((domain) => fromRegistrable === domain)
      if (claimsBrand && !official && urls.some((item) => item.evidence.some((entry) => entry.code === "brand-impersonation"))) {
        add(evidence, "brand-context-mismatch", "high", `The message presents itself as ${brand}, but neither sender nor link evidence supports an official domain.`, 12)
      }
    }
  }

  const urlScore = urls.reduce((sum, item) => sum + item.score, 0)
  const heuristicScore = evidence.reduce((sum, item) => sum + item.weight, 0)
  const score = Math.min(100, heuristicScore + Math.min(55, Math.round(urlScore * 0.7)))
  const verdict = verdictForScore(score)
  const worstUrl = [...urls].sort((a, b) => b.score - a.score)[0]

  return {
    score,
    verdict,
    summary: verdict === "high"
      ? "High phishing risk: do not click links, reply, or enter credentials. Verify independently through an official app or typed domain."
      : verdict === "suspicious"
        ? "Suspicious message: treat links and requests cautiously and verify through an independent trusted channel."
        : "No strong phishing pattern detected by passive checks, but absence of evidence is not proof of safety.",
    evidence: [...evidence, ...(worstUrl?.score ? worstUrl.evidence.map((item) => ({ ...item, detail: `Link evidence: ${item.detail}` })) : [])].sort((a, b) => b.weight - a.weight),
    urls,
    recommendedActions: verdict === "low"
      ? ["If the message is unexpected, still verify through the official app or a typed bookmarked domain.", "Do not share MFA codes, recovery phrases, card numbers, or passwords in response to unsolicited messages."]
      : ["Do not click embedded links or open attachments.", "Open the service only through its official app or a typed/bookmarked domain and check there.", "Report the message to the impersonated organization and your email/SMS provider.", "If you already interacted, change the affected password, revoke sessions, enable MFA, and contact the bank/provider when payment data was involved."],
    limitations: ["Passive analysis does not fetch or execute the destination page, so clean-looking links can still be malicious.", "No live threat-intelligence or DNS blocklist is consulted in this offline mode.", "Final judgment should consider whether the message was expected and whether the sender channel is independently verified."],
  }
}
