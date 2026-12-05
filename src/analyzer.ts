import { domainToUnicode } from "node:url"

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
  google: ["google.com", "accounts.google.com", "google.com.tr", "google.co.uk"],
  amazon: ["amazon.com", "amazon.com.tr", "amazon.co.uk", "amazon.de"],
  netflix: ["netflix.com"],
  instagram: ["instagram.com"],
  facebook: ["facebook.com", "meta.com"],
  coinbase: ["coinbase.com"],
  binance: ["binance.com"],
  chase: ["chase.com"],
  wellsfargo: ["wellsfargo.com"],
  bankofamerica: ["bankofamerica.com"],
  stripe: ["stripe.com"],
  wise: ["wise.com"],
  dhl: ["dhl.com"],
  fedex: ["fedex.com"],
  usps: ["usps.com"],
  linkedin: ["linkedin.com"],
  whatsapp: ["whatsapp.com"],
  telegram: ["telegram.org"],
  tiktok: ["tiktok.com"],
  garanti: ["garantibbva.com.tr"],
  akbank: ["akbank.com"],
  isbank: ["isbank.com.tr"],
  yapikredi: ["yapikredi.com.tr"],
  ziraat: ["ziraatbank.com.tr"],
  halkbank: ["halkbank.com.tr"],
  vakifbank: ["vakifbank.com.tr"],
  denizbank: ["denizbank.com"],
  enpara: ["enpara.com"],
  papara: ["papara.com"],
  edevlet: ["turkiye.gov.tr"],
  trendyol: ["trendyol.com"],
  hepsiburada: ["hepsiburada.com"],
  ptt: ["ptt.gov.tr", "pttavm.com"],
  yurtici: ["yurticikargo.com"],
  royalmail: ["royalmail.com"],
}
const MULTIPART_SUFFIXES = new Set(["co.uk", "org.uk", "ac.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp", "com.br", "com.tr", "com.cn", "co.in"])

const URGENCY_RE = /\b(urgent|immediately|within\s+\d+\s+(?:hours?|days?)|24\s*hours?|account\s+(?:will\s+be\s+)?(?:suspend|clos|terminat)|unusual\s+(?:sign[- ]?in|activity)|verify\s+(?:your\s+)?(?:account|identity)|action\s+required)\b/i
const CREDENTIAL_RE = /\b(password|passcode|one[- ]time\s+(?:code|password)|otp|2fa|verification\s+code|credit\s+card|debit\s+card|cvv|ssn|social\s+security|seed\s+phrase|private\s+key|wallet\s+recovery)\b/i
const PAYMENT_RE = /\b(wire\s+transfer|gift\s+cards?|bitcoin|crypto|refund|invoice|payment\s+failed|billing\s+problem|tax\s+refund)\b/i
const THREAT_RE = /\b(legal\s+action|arrest|lawsuit|permanently\s+(?:locked|closed)|lose\s+access|final\s+notice)\b/i
const URL_RE = /\bhttps?:\/\/[^\s<>"')\]]+/gi
const BARE_DOMAIN_RE = /(?<![\w@])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ai|app|dev|xyz|top|click|link|zip|mov|shop|support|live|co|me|info|biz|tr|uk|de|eu|ly|gd)(?![\w-])(?:\/[^\s<>"')\]]*)?)/gi

const URGENCY_PATTERNS = [
  URGENCY_RE,
  /(?:hesab(?:ınız|ınızı|iniz).{0,40}(?:askıya alınacak|kapatılacak|bloke|dondurul)|acil\s+(?:işlem|doğrulama)|acil\s+(?:bir\s+)?(?:ödeme|para|havale)|hemen\s+doğrula|son\s+gün|\d+\s+saat\s+içinde)/i,
  /(?:アカウント.{0,20}(?:停止|凍結)|至急.{0,20}(?:確認|対応)|緊急の(?:お知らせ|確認))/i,
  /(?:cuenta.{0,30}suspendida|verifique.{0,20}inmediatamente|acción\s+requerida)/i,
  /(?:compte.{0,30}suspendu|vérification\s+urgente|action\s+requise)/i,
  /(?:konto.{0,30}gesperrt|dringende\s+(?:überprüfung|handlung))/i,
]
const CREDENTIAL_PATTERNS = [
  CREDENTIAL_RE,
  /(?:şifre|parola|doğrulama\s+kodu|tek\s+kullanımlık\s+kod|kart\s+bilg)/i,
  /(?:パスワード|認証コード|確認コード|クレジットカード)/i,
  /(?:contraseña|código\s+de\s+verificación|tarjeta\s+de\s+crédito)/i,
  /(?:mot\s+de\s+passe|code\s+de\s+vérification|carte\s+bancaire)/i,
  /(?:passwort|bestätigungscode|verifizierungscode|kreditkarte)/i,
]

const PAYMENT_PATTERNS = [
  PAYMENT_RE,
  /(?:iade\s+(?:tutar|ödeme|işlem)|gümrük\s+(?:ücret|vergi)|kargo.{0,30}(?:ödeme|ücret)|ödül\s+kazandınız|hediye\s+çeki|borcunuz)/i,
]
const DELIVERY_PATTERNS = [
  /\b(?:package|parcel|shipment|delivery)\b.{0,60}\b(?:on\s+hold|held|pending|failed|unable\s+to\s+deliver|customs|redelivery|re-delivery|incomplete\s+address|address\s+(?:update|confirm))/i,
  /\b(?:redelivery|re-delivery|customs|shipping)\s+fee\b/i,
  /(?:kargo|gönderi|paket|teslimat).{0,60}(?:bekliyor|teslim\s+edilemedi|gümrük|adres\s+(?:bilgi|güncelle|doğrula)|ücret|ödeme)|gümrükte\s+bekl/i,
]
const NEW_NUMBER_PATTERNS = [
  /\b(?:this\s+is\s+my\s+new\s+number|it'?s\s+me.{0,30}new\s+number|i\s+(?:lost|broke|dropped)\s+my\s+phone|my\s+phone\s+(?:is\s+)?(?:broken|lost|stolen))\b/i,
  /(?:(?:bu\s+)?(?:benim\s+)?yeni\s+numaram|telefonum\s+(?:bozuldu|kayboldu|çalındı|suya\s+düştü)|eski\s+numaram[ıi]?\s+sil)/i,
]
const MONEY_TRANSFER_PATTERNS = [
  /\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}(?:\s?[A-Z0-9]{1,4})?\b/,
  /\b(?:send|transfer|wire)\s+(?:me\s+)?(?:some\s+)?(?:money|funds|\$\s?\d[\d,.]*)|\bbank\s+transfer\b/i,
  /(?:\biban\b|\bhavale\b|\beft\b|para\s+(?:at|gönder|yolla)|(?:tl|lira)\S{0,4}\s.{0,40}(?:atar\s*m[ıi]s[ıi]n|gönderir\s*m[ıi]s[ıi]n|yollar\s*m[ıi]s[ıi]n))/i,
]
const SECRECY_PATTERNS = [
  /\b(?:don'?t|do\s+not)\s+tell\s+(?:anyone|dad|mom|mum)\b|\bkeep\s+(?:this|it)\s+between\s+us\b/i,
  /(?:kimseye\s+(?:söyleme|bahsetme)|aramızda\s+kalsın|(?:babama|anneme)\s+söyleme)/i,
]
const GENERIC_GREETING_PATTERNS = [
  /\b(dear\s+(?:customer|user|sir|madam)|valued\s+customer)\b/i,
  /(?:sayın|değerli)\s+müşteri/i,
]

// Plain /i folding maps "I" to "i", but Turkish uppercase text needs "I" -> "ı" and "İ" -> "i".
function matchesAny(text: string, patterns: RegExp[]): boolean {
  const turkishLower = text.toLocaleLowerCase("tr-TR")
  return patterns.some((pattern) => pattern.test(text) || pattern.test(turkishLower))
}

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

const HOMOGLYPHS: Record<string, string> = {
  "0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s", "!": "i",
  "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0456": "i", "\u0458": "j",
  "ο": "o", "ρ": "p", "χ": "x", "ν": "v",
}

const MULTI_CHAR_LOOKALIKES: Array<[RegExp, string]> = [[/rn/g, "m"], [/vv/g, "w"], [/cl/g, "d"]]

function normalizeLookalikes(value: string): string[] {
  const single = [...value.toLowerCase()].map((char) => HOMOGLYPHS[char] ?? char).join("")
  const multi = MULTI_CHAR_LOOKALIKES.reduce((current, [pattern, replacement]) => current.replace(pattern, replacement), single)
  return multi === single ? [single] : [single, multi]
}

function hostMentionsBrand(host: string, brand: string): boolean {
  const labels = host.split(".")
  const tokens = labels.flatMap((label) => label.split("-"))
  if (tokens.includes(brand)) return true
  // Short brands (apple, wise, dhl) occur inside unrelated words, so substring matching is limited to longer ones.
  return brand.length >= 6 && labels.some((label) => label.replace(/-/g, "").includes(brand))
}

function editDistanceWithin(left: string, right: string, maxDistance: number): number {
  if (Math.abs(left.length - right.length) > maxDistance) return maxDistance + 1
  let previous = Array.from({ length: right.length + 1 }, (_, index) => index)
  for (let i = 1; i <= left.length; i++) {
    const current = [i]
    let rowMin = i
    for (let j = 1; j <= right.length; j++) {
      const cost = left[i - 1] === right[j - 1] ? 0 : 1
      current[j] = Math.min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
      rowMin = Math.min(rowMin, current[j])
    }
    if (rowMin > maxDistance) return maxDistance + 1
    previous = current
  }
  return previous[right.length]
}

type Lookalike = { token: string; kind: "homoglyph" | "typo" }

function brandLookalike(domain: string, brand: string): Lookalike | undefined {
  let unicodeDomain = domain
  try {
    unicodeDomain = domainToUnicode(domain)
  } catch {
    return undefined
  }
  const rawFirst = (unicodeDomain.split(".")[0] ?? "").toLowerCase()
  const rawCandidates = [...new Set([rawFirst, ...rawFirst.split(/[^\p{L}\p{N}]+/u).filter(Boolean)])]

  for (const raw of rawCandidates) {
    if (raw === brand) continue
    const variants = normalizeLookalikes(raw)
    if (variants.includes(brand)) return { token: raw, kind: "homoglyph" }
    // One-edit matching on short brands (wise -> wine, chase -> chose) is too noisy to report.
    if (brand.length >= 6 && variants.some((variant) => editDistanceWithin(variant, brand, 1) <= 1)) return { token: raw, kind: "typo" }
  }
  return undefined
}

export function extractUrls(text: string): string[] {
  const withScheme = [...text.matchAll(URL_RE)].map((match) => cleanUrl(match[0])).filter(Boolean)
  const bare = [...text.matchAll(BARE_DOMAIN_RE)]
    .map((match) => cleanUrl(match[1]))
    .filter((candidate) => candidate && !withScheme.some((url) => url.includes(candidate)))
  return [...new Set([...withScheme, ...bare])].slice(0, 20)
}

export function inspectUrl(input: string): UrlInspection {
  const evidence: Evidence[] = []
  const cleaned = cleanUrl(input)
  const parseInput = /^[a-z][a-z0-9+.-]*:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`
  let url: URL
  try {
    url = new URL(parseInput)
  } catch {
    add(evidence, "invalid-url", "medium", "URL could not be parsed safely.", 10)
    return { input, valid: false, score: 10, verdict: "low", evidence }
  }
  if (parseInput !== cleaned) add(evidence, "scheme-unspecified", "low", "The destination was written as a bare domain without an explicit HTTPS scheme.", 2)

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
  for (const key of ["url", "u", "redirect", "redirect_uri", "target", "dest", "destination", "link"]) {
    const nested = url.searchParams.get(key)
    if (nested && /^https?:\/\//i.test(nested)) {
      add(evidence, "nested-redirect-url", "medium", "The URL embeds another destination in a redirect parameter, hiding where the victim will finally land.", 9)
      break
    }
  }
  if (/\.(?:apk|exe|scr|bat|cmd|msi|jar|js)(?:$|\?)/i.test(url.pathname)) {
    add(evidence, "executable-download", "high", "The link points directly at an executable or installer-like file type.", 14)
  } else if (/\.(?:zip|rar|7z|iso|img)(?:$|\?)/i.test(url.pathname)) {
    add(evidence, "archive-download", "medium", "The link points directly at an archive or disk image, a common malware delivery shape.", 7)
  }

  for (const [brand, officialDomains] of Object.entries(OFFICIAL_BRAND_DOMAINS)) {
    const mentionsBrand = hostMentionsBrand(host, brand) || url.pathname.toLowerCase().includes(brand)
    const official = officialDomains.some((officialDomain) => domain === officialDomain || host === officialDomain || host.endsWith(`.${officialDomain}`))
    const lookalike = brandLookalike(domain, brand)
    if (lookalike && !official) {
      const code = lookalike.kind === "homoglyph" ? "brand-lookalike-domain" : "brand-typosquat-domain"
      add(evidence, code, "high", `The domain uses ${lookalike.token}, which visually resembles ${brand} but belongs to ${domain}.`, 23)
    } else if (mentionsBrand && !official) {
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

const TURKISH_ASCII: Record<string, string> = { "ı": "i", "ç": "c", "ş": "s", "ğ": "g", "ö": "o", "ü": "u" }

function claimedBrands(text: string): string[] {
  const lower = text.toLocaleLowerCase("tr-TR").replace(/[ıçşğöü]/g, (char) => TURKISH_ASCII[char] ?? char)
  const collapsed = lower.replace(/[\s-]+/g, "")
  return Object.keys(OFFICIAL_BRAND_DOMAINS).filter((brand) =>
    new RegExp(`(?<![\\p{L}\\p{N}])${brand}(?![\\p{L}\\p{N}])`, "u").test(lower) || (brand.length >= 7 && collapsed.includes(brand)))
}

function senderDomain(sender: string | undefined): string | undefined {
  if (!sender) return undefined
  const match = /@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\s*>?$/.exec(sender.trim())
  return match?.[1]?.toLowerCase()
}

export function analyzePhishingMessage(args: { message: string; sender?: string; subject?: string; urls?: string[]; context?: string }): PhishingAssessment {
  const text = [args.subject, args.message, args.context].filter(Boolean).join("\n")
  const evidence: Evidence[] = []
  const urls = [...new Set([...(args.urls ?? []), ...extractUrls(text)])].slice(0, 20).map(inspectUrl)

  if (matchesAny(text, URGENCY_PATTERNS)) add(evidence, "urgency-pressure", "medium", "The message uses urgency, account suspension, or unusual-activity pressure.", 12)
  if (matchesAny(text, CREDENTIAL_PATTERNS)) add(evidence, "credential-request", "high", "The message asks for or references credentials, MFA codes, payment cards, or recovery secrets.", 22)
  const linkCodes = new Set(urls.flatMap((item) => item.evidence.map((entry) => entry.code)))
  const hostImpersonation = urls.some((item) => item.host && Object.entries(OFFICIAL_BRAND_DOMAINS).some(([brand, officialDomains]) =>
    hostMentionsBrand(item.host!, brand) && !officialDomains.some((officialDomain) => item.registrableDomain === officialDomain || item.host === officialDomain || item.host!.endsWith(`.${officialDomain}`))))
  if (linkCodes.has("brand-lookalike-domain")) {
    add(evidence, "lookalike-brand-link", "high", "A link disguises an unrelated domain as a known brand using lookalike characters.", 35)
  } else if (linkCodes.has("brand-typosquat-domain")) {
    add(evidence, "typosquat-brand-link", "high", "A link points to a misspelled copy of a known brand domain.", 25)
  } else if (hostImpersonation) {
    add(evidence, "brand-named-link", "medium", "A link puts a known brand name on a domain that brand does not own.", 20)
  }
  if (matchesAny(text, PAYMENT_PATTERNS)) add(evidence, "payment-lure", "medium", "The message uses payment, refund, invoice, crypto, or gift-card bait.", 10)
  if (matchesAny(text, DELIVERY_PATTERNS)) add(evidence, "delivery-lure", "medium", "The message uses a held-parcel, customs, or redelivery-fee story, a very common SMS scam shape.", 14)
  const newNumber = matchesAny(text, NEW_NUMBER_PATTERNS)
  const moneyTransfer = matchesAny(text, MONEY_TRANSFER_PATTERNS)
  if (newNumber) add(evidence, "new-number-claim", "medium", "The sender claims to be a known contact writing from a new or replacement phone number.", 14)
  if (moneyTransfer) add(evidence, "money-transfer-request", "medium", "The message asks for a bank transfer, IBAN payment, or money to be sent.", 12)
  if (matchesAny(text, SECRECY_PATTERNS)) add(evidence, "secrecy-request", "medium", "The message asks the recipient to keep the request secret, which blocks independent verification.", 8)
  if (newNumber && moneyTransfer) {
    add(evidence, "contact-impersonation-money", "high", "A contact writing from a new number asks for money, the classic family or friend impersonation scam.", 22)
  }
  const lureCodes = ["urgency-pressure", "credential-request", "payment-lure", "delivery-lure", "threat-pressure"]
  if ((linkCodes.has("url-shortener") || linkCodes.has("ip-host")) && evidence.some((item) => lureCodes.includes(item.code))) {
    add(evidence, "hidden-link-with-lure", "medium", "A pressure or payment story is paired with a link whose real destination is hidden.", 12)
  }
  if (THREAT_RE.test(text)) add(evidence, "threat-pressure", "medium", "The message uses threats or final-notice pressure.", 10)
  if (matchesAny(text, GENERIC_GREETING_PATTERNS)) add(evidence, "generic-greeting", "low", "The message uses a generic greeting instead of a verified customer identity.", 4)
  if (/\b(kindly|revert back|do the needful)\b/i.test(text)) add(evidence, "scam-phraseology", "low", "The wording resembles common scam-template phrasing.", 4)
  if (/\b(?:qr\s*code|scan\s+(?:this\s+)?(?:qr\s*)?code|karekod)\b/i.test(text)) add(evidence, "qr-code-lure", "medium", "The message pushes the recipient toward a QR code, which can hide the destination from normal link inspection.", 8)
  if (/[\w.-]+\.(?:apk|exe|scr|bat|cmd|msi|jar|js|zip|rar|7z|iso|img)\b/i.test(text)) add(evidence, "suspicious-attachment-reference", "medium", "The message references an executable, installer, archive, or disk-image attachment shape.", 8)

  const fromDomain = senderDomain(args.sender)
  if (fromDomain) {
    const fromRegistrable = registrableDomain(fromDomain)
    const firstLinkDomain = urls.find((item) => item.valid)?.registrableDomain
    if (firstLinkDomain && firstLinkDomain !== fromRegistrable) {
      add(evidence, "sender-link-mismatch", "medium", `The sender domain ${fromRegistrable} does not match the first link domain ${firstLinkDomain}.`, 10)
    }
    const senderText = args.sender?.toLowerCase() ?? ""
    for (const [brand, officialDomains] of Object.entries(OFFICIAL_BRAND_DOMAINS)) {
      const claimsBrand = text.toLowerCase().includes(brand)
      const official = officialDomains.some((domain) => fromRegistrable === domain)
      if (senderText.includes(brand) && !official) {
        add(evidence, "sender-brand-mismatch", "medium", `The visible sender references ${brand}, but the sender domain is ${fromRegistrable}, not an official ${brand} domain.`, 9)
      }
      if (claimsBrand && !official && urls.some((item) => item.evidence.some((entry) => ["brand-impersonation", "brand-lookalike-domain", "brand-typosquat-domain"].includes(entry.code)))) {
        add(evidence, "brand-context-mismatch", "high", `The message presents itself as ${brand}, but neither sender nor link evidence supports an official domain.`, 12)
      }
    }
  }

  if (!evidence.some((item) => item.code === "brand-context-mismatch")) {
    const claimed = claimedBrands(text).filter((brand) => {
      const officialDomains = OFFICIAL_BRAND_DOMAINS[brand]
      const validUrls = urls.filter((item) => item.valid && item.host)
      return validUrls.length > 0 && !validUrls.some((item) => officialDomains.some((officialDomain) => item.registrableDomain === officialDomain || item.host === officialDomain || item.host!.endsWith(`.${officialDomain}`)))
    })
    if (claimed.length > 0) {
      add(evidence, "brand-claim-link-mismatch", "medium", `The message names ${claimed[0]}, but none of its links go to an official ${claimed[0]} domain.`, 10)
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
      : [...(evidence.some((item) => item.code === "contact-impersonation-money") ? ["Before sending any money, call the person on the old number you already know or verify face to face."] : []), "Do not click embedded links or open attachments.", "Open the service only through its official app or a typed/bookmarked domain and check there.", "Report the message to the impersonated organization and your email/SMS provider.", "If you already interacted, change the affected password, revoke sessions, enable MFA, and contact the bank/provider when payment data was involved."],
    limitations: ["Passive analysis does not fetch or execute the destination page, so clean-looking links can still be malicious.", "No live threat-intelligence or DNS blocklist is consulted in this offline mode.", "Final judgment should consider whether the message was expected and whether the sender channel is independently verified."],
  }
}
