/**
 * web/lib/threat-intel-data.ts
 * Consolidated local threat intelligence feeds, anonymization ASNs, cloud hosting ASNs,
 * open-relay heuristics, and Indian RBI IFSC / UPI PSP databases.
 * Shared cleanly between the Forensic Engine and Threat Intel API without filesystem dependencies.
 */

export interface ThreatIocEntry {
  type: "IP" | "Domain";
  value: string;
  feed: string;
  category: string;
  first_seen: string;
  last_seen: string;
  confidence: number;
  evidence: string;
}

export const THREAT_IOCS: ThreatIocEntry[] = [
  {
    type: "IP",
    value: "194.165.16.11",
    feed: "Abuse.ch Feodo Tracker / Botnet C2",
    category: "Botnet C2",
    first_seen: "2026-08-01",
    last_seen: "2026-09-15",
    confidence: 95,
    evidence: "Known Emotet / Qakbot C2 controller node active in malicious spam distribution",
  },
  {
    type: "IP",
    value: "45.154.255.88",
    feed: "Spamhaus DROP / Bulletproof Transit",
    category: "Bulletproof Hosting",
    first_seen: "2026-07-20",
    last_seen: "2026-09-10",
    confidence: 90,
    evidence: "Associated with bulletproof hosting provider known for unauthenticated spam relaying",
  },
  {
    type: "IP",
    value: "91.240.118.242",
    feed: "Emerging Threats / Mirai Spambot Pool",
    category: "Botnet Spambot",
    first_seen: "2026-08-15",
    last_seen: "2026-09-16",
    confidence: 90,
    evidence: "Involved in high-volume credential phishing campaigns and automated spam bursts",
  },
  {
    type: "Domain",
    value: "secure-sbi-update.xyz",
    feed: "Anti-Phishing Working Group (APWG) / Local Phishfeed",
    category: "Credential Phishing",
    first_seen: "2026-09-01",
    last_seen: "2026-09-17",
    confidence: 99,
    evidence: "Known deceptive domain mimicking State Bank of India login portal",
  },
  {
    type: "Domain",
    value: "paypal-account-verification-alert.top",
    feed: "OpenPhish Global Threat Feed",
    category: "Brand Impersonation",
    first_seen: "2026-09-05",
    last_seen: "2026-09-18",
    confidence: 99,
    evidence: "Active phishing landing page capturing PayPal account credentials and payment card numbers",
  },
  {
    type: "Domain",
    value: "incometaxindia-refund-gov.site",
    feed: "CERT-In Cyber Threat Advisory / Tax Scam Indicators",
    category: "Government Lure Phishing",
    first_seen: "2026-08-25",
    last_seen: "2026-09-16",
    confidence: 98,
    evidence: "Fake Income Tax Department refund claim portal delivering malicious APK / credential stealers",
  },
];

export const BOTNET_ASNS = [
  { asn: "4837", name: "China Unicom Residential Dynamic Pool", category: "Residential Spambot Pool" },
  { asn: "4134", name: "Chinanet Residential Pool", category: "Residential Spambot Pool" },
];

export const TOR_EXIT_NODES = new Set<string>([
  "51.15.43.205", "51.68.175.197",
  "185.220.101.5", "185.220.101.6", "185.220.101.7", "185.220.101.8", "185.220.101.9", "185.220.101.10",
  "185.220.101.11", "185.220.101.12", "185.220.101.13", "185.220.101.14", "185.220.101.15", "185.220.101.16",
  "185.220.101.17", "185.220.101.18", "185.220.101.19", "185.220.101.20", "185.220.101.30", "185.220.101.31",
  "185.220.101.32", "185.220.101.33", "185.220.101.34", "185.220.101.35", "185.220.101.40", "185.220.101.41",
  "185.220.101.42", "185.220.101.43", "185.220.101.44", "185.220.101.45", "185.220.101.46", "185.220.101.47",
  "185.220.101.48", "185.220.101.49", "185.220.101.50", "185.220.101.51", "185.220.101.52", "185.220.101.53",
  "185.220.101.54", "185.220.101.55", "185.220.101.56", "185.220.101.57", "185.220.101.58", "185.220.101.59",
  "185.220.101.60", "185.220.101.61", "185.220.101.62", "185.220.101.63",
  "185.220.102.4", "185.220.102.5", "185.220.102.6", "185.220.102.7", "185.220.102.8",
  "185.220.102.240", "185.220.102.241", "185.220.102.242", "185.220.102.243", "185.220.102.244",
  "185.220.102.245", "185.220.102.246", "185.220.102.247", "185.220.102.248", "185.220.102.249", "185.220.102.250",
  "185.220.103.4", "185.220.103.5", "185.220.103.6", "185.220.103.7", "185.220.103.8", "185.220.103.9",
  "185.220.103.116", "185.220.103.117", "185.220.103.118", "185.220.103.119", "185.220.103.120",
  "185.220.103.121", "185.220.103.122", "185.220.103.123", "185.220.103.124", "185.220.103.125",
  "185.246.188.66", "185.246.188.67", "185.246.188.68", "185.246.188.69", "185.246.188.70",
  "198.98.56.143", "198.98.57.207",
  "199.249.230.64", "199.249.230.65", "199.249.230.66", "199.249.230.67", "199.249.230.68",
  "199.249.230.69", "199.249.230.70", "199.249.230.71", "199.249.230.72", "199.249.230.73",
  "199.249.230.74", "199.249.230.75", "199.249.230.76", "199.249.230.77", "199.249.230.78",
  "199.249.230.79", "199.249.230.80", "199.249.230.81", "199.249.230.82", "199.249.230.83",
  "199.249.230.84", "199.249.230.85", "199.249.230.86", "199.249.230.87", "199.249.230.88", "199.249.230.89",
  "204.8.156.142", "209.141.44.205", "209.141.46.208",
]);

export const VPN_PROVIDERS = [
  { name: "Mullvad VPN", asns: ["210644", "208323"], org_keywords: ["mullvad", "amagicom"] },
  { name: "NordVPN / Tefincom", asns: ["206418", "60060", "202422"], org_keywords: ["nordvpn", "tefincom", "cloudvider", "nord security"] },
  { name: "ExpressVPN", asns: ["209087", "400490"], org_keywords: ["expressvpn", "kape technologies"] },
  { name: "Surfshark", asns: ["212238"], org_keywords: ["surfshark"] },
  { name: "Private Internet Access (PIA)", asns: ["35908", "400262"], org_keywords: ["private internet access", "london trust media"] },
  { name: "ProtonVPN", asns: ["62371", "51684"], org_keywords: ["proton ag", "protonvpn"] },
  { name: "CyberGhost", asns: ["204957"], org_keywords: ["cyberghost"] },
  { name: "IPVanish", asns: ["36352", "26347"], org_keywords: ["ipvanish", "mudhook marketing", "stackpath vpn"] },
  { name: "Windscribe", asns: ["207137"], org_keywords: ["windscribe"] },
  { name: "TunnelBear", asns: ["54687"], org_keywords: ["tunnelbear"] },
  { name: "Commercial VPN / Proxy Hosting", asns: ["9009", "16276", "20473", "51852", "62240"], org_keywords: ["m247", "datapacket", "clouvider", "tzulo", "leaseweb", "quadranet", "zenlayer", "f2k hosting"] },
];

export const CLOUD_PROVIDERS = [
  { name: "Amazon Web Services (AWS)", asns: ["16509", "14618", "8987", "10124"], org_keywords: ["amazon.com", "aws", "amazon data services", "amazon technologies", "amazon datacenter"] },
  { name: "Microsoft Azure", asns: ["8075", "8068", "8069", "12076"], org_keywords: ["microsoft corporation", "microsoft azure", "azure", "msft"] },
  { name: "Google Cloud Platform (GCP)", asns: ["15169", "396982", "36040", "19527"], org_keywords: ["google llc", "google cloud", "google datacenter"] },
  { name: "Cloudflare", asns: ["13335", "132892", "395747"], org_keywords: ["cloudflare"] },
  { name: "DigitalOcean", asns: ["14061"], org_keywords: ["digitalocean"] },
  { name: "Hetzner Online", asns: ["24940", "213230"], org_keywords: ["hetzner"] },
  { name: "Linode / Akamai Cloud", asns: ["63949", "20940"], org_keywords: ["linode", "akamai connected cloud"] },
  { name: "OVHcloud", asns: ["16276", "35540"], org_keywords: ["ovh", "ovhcloud"] },
  { name: "Oracle Cloud Infrastructure (OCI)", asns: ["31898"], org_keywords: ["oracle corporation", "oracle cloud"] },
  { name: "Alibaba Cloud", asns: ["37963", "45102"], org_keywords: ["alibaba", "alicloud", "aliyun"] },
  { name: "Vultr / Choopa", asns: ["20473"], org_keywords: ["vultr", "choopa", "constant company"] },
];

export const OPEN_RELAY_ASNS = new Set(["45102", "206418"]);
export const OPEN_RELAY_KEYWORDS = [
  "open relay", "unauthenticated relay", "relayed without authentication",
  "anonymous relay", "open-relay", "third-party relay",
];

export const BANK_CODE_MAP: Record<string, string> = {
  SBIN: "State Bank of India (SBI)",
  HDFC: "HDFC Bank",
  ICIC: "ICICI Bank",
  PUNB: "Punjab National Bank (PNB)",
  BARB: "Bank of Baroda",
  UTIB: "Axis Bank",
  KKBK: "Kotak Mahindra Bank",
  CNRB: "Canara Bank",
  UBIN: "Union Bank of India",
  IDIB: "Indian Bank",
  BKID: "Bank of India",
  IOBA: "Indian Overseas Bank",
  YESB: "Yes Bank",
  IDFB: "IDFC FIRST Bank",
  INDB: "IndusInd Bank",
  FDRL: "Federal Bank",
  MAHB: "Bank of Maharashtra",
  PSIB: "Punjab & Sind Bank",
  UCOB: "UCO Bank",
  CORP: "Union Bank of India (Corp)",
  ALLA: "Indian Bank (Allahabad)",
  ANDB: "Union Bank of India (Andhra)",
  SYNB: "Canara Bank (Syndicate)",
  PYTM: "Paytm Payments Bank",
  AIRP: "Airtel Payments Bank",
  IPOS: "India Post Payments Bank (IPPB)",
};

export const UPI_PSP_SUFFIXES = [
  "okaxis", "okhdfcbank", "oksbi", "okicici", "paytm", "ybl", "ibl", "axl",
  "upi", "apl", "fbl", "sbi", "postbank", "icici", "hdfcbank", "kotak",
  "barodampay", "federal", "indus", "idfcbank", "aubank", "unionbank", "pnb",
  "airtel", "gpay", "phonepe", "amazonpay", "freecharge", "mobikwik", "slice", "jupiteraxis",
];

const INDIAN_FINANCIAL_LURES: Array<{ regex: RegExp; label: string }> = [
  { regex: /\belectricity\b.*?\b(?:disconnected|power\s*cut|suspended|pending\s*bill|tonight)/i, label: "Electricity Disconnection Scam" },
  { regex: /\b(?:traffic|police|court|e-?challan)\b.*?\b(?:pending|unpaid|penalty|fine|notice)/i, label: "Traffic / Court E-Challan Scam" },
  { regex: /\bincome\s*tax\b.*?\b(?:refund|demand|notice|audit|penalty|scrutiny)/i, label: "Income Tax Refund / Demand Notice" },
  { regex: /\bkyc\b.*?\b(?:update|expired|suspended|verify|block|mandatory)/i, label: "Banking KYC Expiry / Suspension Scam" },
  { regex: /\bpan\b.*?\b(?:link|aadhaar|deactivate|blocked)/i, label: "PAN-Aadhaar Deactivation Warning" },
  { regex: /\blottery\b.*?\b(?:winner|kbc|prize|claim|reward)/i, label: "Lottery / KBC Reward Scam" },
  { regex: /\b(?:cbi|police|customs|narcotics|ed|ncb)\b.*?\b(?:arrest|summons|warrant|seizure|parcel)/i, label: "Law Enforcement / Customs Parcel Impersonation" },
  { regex: /\bdigital\s*arrest\b/i, label: "Digital Arrest Threat Extortion" },
  { regex: /\bfastag\b.*?\b(?:blocked|recharge|deactivated|blacklist)/i, label: "FASTag Deactivation Alert" },
  { regex: /\b(?:urgent|immediate)\b.*?\b(?:wire\s*transfer|rtgs|neft|beneficiary\s*update)/i, label: "Urgent Payment / Beneficiary Diversion" },
];

export function extractAsnNumber(asnStr: string): string {
  const match = (asnStr || "").match(/(?:AS)?(\d+)/i);
  return match ? match[1] : "";
}

export function matchThreatFeed(indicator: string): ThreatIocEntry | null {
  const lower = (indicator || "").trim().toLowerCase();
  if (!lower) return null;
  return THREAT_IOCS.find((entry) => entry.value.toLowerCase() === lower) || null;
}

export function evaluateInfrastructureSignals(params: {
  ip: string;
  asn: string;
  org: string;
  isp: string;
  headersText?: string;
}) {
  const asnNum = extractAsnNumber(params.asn);
  const orgCombined = `${params.org || ""} ${params.isp || ""}`.toLowerCase();
  const headersLower = (params.headersText || "").toLowerCase();

  const isTor = TOR_EXIT_NODES.has(params.ip);
  const vpnMatch = VPN_PROVIDERS.find(
    (v) => (asnNum && v.asns.includes(asnNum)) || v.org_keywords.some((kw) => orgCombined.includes(kw))
  );
  const cloudMatch = CLOUD_PROVIDERS.find(
    (c) => (asnNum && c.asns.includes(asnNum)) || c.org_keywords.some((kw) => orgCombined.includes(kw))
  );
  const botnetMatch = BOTNET_ASNS.find((b) => asnNum && b.asn === asnNum);
  const openRelayHit =
    (asnNum && OPEN_RELAY_ASNS.has(asnNum)) ||
    OPEN_RELAY_KEYWORDS.some((kw) => headersLower.includes(kw));
  const threatHit = matchThreatFeed(params.ip);

  return {
    isTor,
    isVpn: Boolean(vpnMatch),
    vpnProvider: vpnMatch?.name || null,
    cloudProvider: cloudMatch?.name || null,
    isBotnet: Boolean(botnetMatch) || threatHit?.category.toLowerCase().includes("botnet") || false,
    isOpenRelay: Boolean(openRelayHit),
    threatHit,
  };
}

export function extractIndianBankingIntelligence(text: string) {
  const content = text || "";
  const upiRegex = new RegExp(
    "\\b([a-zA-Z0-9.\\-_]{2,64}@(?:" + UPI_PSP_SUFFIXES.join("|") + "))\\b",
    "gi"
  );
  const upiHandles = Array.from(new Set((content.match(upiRegex) || []).map((m) => m.toLowerCase())));

  const ifscMatches = Array.from(new Set(content.toUpperCase().match(/\b[A-Z]{4}0[A-Z0-9]{6}\b/g) || []));
  const identifiedBanks = ifscMatches.map((ifsc) => ({
    ifsc,
    bank_name: BANK_CODE_MAP[ifsc.slice(0, 4)] || "Indian Scheduled Bank",
  }));

  const accountRegex = /(?:account\s*(?:no|number|#)?|a\/c\s*(?:no|number|#)?|acc\s*(?:no|number)?|beneficiary\s*(?:a\/c|account)?|bank\s*a\/c)[\s:]*([0-9]{9,18})\b/gi;
  const bankAccounts = Array.from(
    new Set(Array.from(content.matchAll(accountRegex), (m) => m[1]))
  );

  const urgencyMatches = Array.from(
    new Set((content.match(/\b(within 24 hours|account suspended|deactivated|kyc update|pan link|immediate action|aadhaar block|tonight|9:30 pm)\b/gi) || []).map((m) => m.toLowerCase()))
  );
  const fraudKeywords = Array.from(
    new Set((content.match(/\b(reward points|cashback|lottery|crypto|customs clearance|part-time job|telegram task|digital arrest|e-challan)\b/gi) || []).map((m) => m.toLowerCase()))
  );

  const lureLabels = INDIAN_FINANCIAL_LURES.filter((l) => l.regex.test(content)).map((l) => l.label);

  const detected =
    upiHandles.length > 0 ||
    ifscMatches.length > 0 ||
    bankAccounts.length > 0 ||
    lureLabels.length > 0 ||
    (urgencyMatches.length > 0 && /upi|bank|account|kyc|aadhaar|pan|electricity|tax|challan/i.test(content));

  return {
    detected,
    upi_handles: upiHandles,
    ifsc_codes: ifscMatches,
    bank_accounts: bankAccounts,
    identified_banks: identifiedBanks,
    financial_lures: lureLabels,
    urgency_lures: Array.from(new Set([...lureLabels, ...urgencyMatches])),
    fraud_keywords: fraudKeywords,
  };
}
