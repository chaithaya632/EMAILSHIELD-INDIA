/**
 * web/lib/pdf-generator.ts
 * Pure-JS serverless PDF & Indian Cybercrime (BSA Section 63 / NCRP) report generators.
 * Replaces XSS-prone HTML responses with genuine PDF binary documents (`application/pdf`).
 */

import { PDFDocument, StandardFonts, rgb, PDFFont, PDFPage } from "pdf-lib";

function sanitizePdfText(input: unknown): string {
  // Strip non-WinAnsi characters safely so StandardFonts Helvetica never throws
  return String(input ?? "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/[^\x20-\x7E]/g, " ")
    .trim();
}

export function sanitizeDownloadFilename(rawId: string, suffix: string): string {
  const safeBase = String(rawId || "case")
    .replace(/\.\.+/g, "_")
    .replace(/[^a-zA-Z0-9._-]/g, "_")
    .slice(0, 64);
  return `${safeBase}${suffix}`;
}

function drawWrappedLines(
  doc: PDFDocument,
  state: { page: PDFPage; y: number },
  text: string,
  opts: { font: PDFFont; size: number; color?: ReturnType<typeof rgb>; maxWidth?: number; lineHeight?: number }
) {
  const maxWidth = opts.maxWidth ?? 510;
  const lineHeight = opts.lineHeight ?? opts.size + 4;
  const words = sanitizePdfText(text).split(/\s+/).filter(Boolean);
  if (words.length === 0) return;

  let line = "";
  const lines: string[] = [];

  for (const w of words) {
    const candidate = line ? `${line} ${w}` : w;
    if (opts.font.widthOfTextAtSize(candidate, opts.size) <= maxWidth) {
      line = candidate;
    } else {
      if (line) lines.push(line);
      line = w;
    }
  }
  if (line) lines.push(line);

  for (const l of lines) {
    if (state.y < 55) {
      state.page = doc.addPage([595.28, 841.89]);
      state.y = 790;
    }
    state.page.drawText(l, {
      x: 42,
      y: state.y,
      size: opts.size,
      font: opts.font,
      color: opts.color ?? rgb(0.12, 0.16, 0.23),
    });
    state.y -= lineHeight;
  }
}

function drawSectionHeading(doc: PDFDocument, state: { page: PDFPage; y: number }, title: string, bold: PDFFont) {
  if (state.y < 85) {
    state.page = doc.addPage([595.28, 841.89]);
    state.y = 790;
  }
  state.y -= 8;
  state.page.drawText(sanitizePdfText(title), {
    x: 42,
    y: state.y,
    size: 11,
    font: bold,
    color: rgb(0.06, 0.22, 0.48),
  });
  state.y -= 6;
  state.page.drawLine({
    start: { x: 42, y: state.y },
    end: { x: 553, y: state.y },
    thickness: 0.8,
    color: rgb(0.8, 0.85, 0.92),
  });
  state.y -= 14;
}

export async function buildForensicCasePdf(caseRec: any): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  const regular = await doc.embedFont(StandardFonts.Helvetica);
  const bold = await doc.embedFont(StandardFonts.HelveticaBold);
  const mono = await doc.embedFont(StandardFonts.Courier);

  const page = doc.addPage([595.28, 841.89]); // A4
  const state = { page, y: 790 };
  const raw = caseRec.raw_json || {};
  const cId = caseRec.case_number || caseRec.id;
  const verdict = String(caseRec.threat_verdict || raw.threat_verdict || "CLEAN").toUpperCase();
  const severity = String(caseRec.case_severity || raw.case_severity || "LOW").toUpperCase();
  const riskScore = caseRec.risk_score ?? raw.risk_score ?? 0;

  // Header Banner
  state.page.drawRectangle({ x: 42, y: 760, width: 511, height: 48, color: rgb(0.05, 0.11, 0.2) });
  state.page.drawText("EMAILSHIELD INDIA - FORENSIC INVESTIGATION REPORT", {
    x: 54,
    y: 787,
    size: 13,
    font: bold,
    color: rgb(1, 1, 1),
  });
  state.page.drawText(`Case Reference: ${sanitizePdfText(cId)} | Verdict: ${verdict} (${severity}) | Risk: ${riskScore}/100`, {
    x: 54,
    y: 770,
    size: 9,
    font: regular,
    color: rgb(0.68, 0.85, 0.95),
  });
  state.y = 740;

  drawSectionHeading(doc, state, "1. CASE & EVIDENCE METADATA", bold);
  drawWrappedLines(doc, state, `Case Number: ${cId}`, { font: bold, size: 9 });
  drawWrappedLines(doc, state, `Timestamp (UTC): ${caseRec.created_at || "N/A"}`, { font: regular, size: 9 });
  drawWrappedLines(doc, state, `SHA-256 Digest: ${caseRec.sha256 || raw.sha256 || "N/A"}`, { font: mono, size: 8 });
  drawWrappedLines(doc, state, `Subject: ${caseRec.subject || "No Subject"}`, { font: regular, size: 9 });
  drawWrappedLines(doc, state, `Sender: ${caseRec.sender || "Unknown"}`, { font: regular, size: 9 });

  drawSectionHeading(doc, state, "2. FORENSIC ASSESSMENT & AUTHENTICATION", bold);
  const auth = raw.auth_alignment || {};
  drawWrappedLines(
    doc,
    state,
    `SPF: ${auth.spf_result || "N/A"} (${auth.spf_alignment_status || "N/A"}) | DKIM: ${auth.dkim_result || "N/A"} (${auth.dkim_alignment_status || "N/A"}) | Effective DMARC: ${auth.effective_dmarc || "N/A"}`,
    { font: regular, size: 9 }
  );
  if (raw.plain_language_summary) {
    drawWrappedLines(doc, state, `Summary: ${raw.plain_language_summary}`, { font: regular, size: 9 });
  }

  drawSectionHeading(doc, state, "3. ORIGINATING INFRASTRUCTURE & GEOLOCATION", bold);
  const infra = raw.infrastructure_intel || {};
  drawWrappedLines(
    doc,
    state,
    `Origin IP: ${infra.origin_ip || "Unavailable"} | Location: ${infra.city || "Unknown"}, ${infra.country || "Unknown"} | ISP/ASN: ${infra.isp || "Unknown"} (${infra.asn || "N/A"})`,
    { font: regular, size: 9 }
  );
  drawWrappedLines(
    doc,
    state,
    `Anonymization: Tor=${infra.tor_indicator || "UNKNOWN"}, VPN=${infra.vpn_indicator || "UNKNOWN"}, Threat Feed=${infra.threat_feed_match || "NO_MATCH"}`,
    { font: regular, size: 9 }
  );

  const findings = Array.isArray(raw.findings) ? raw.findings : Array.isArray(raw.rule_findings) ? raw.rule_findings : [];
  drawSectionHeading(doc, state, `4. TRIGGERED DETECTION RULES (${findings.length})`, bold);
  if (findings.length === 0) {
    drawWrappedLines(doc, state, "No active threat rule violations detected.", { font: regular, size: 9 });
  } else {
    for (const f of findings.slice(0, 12)) {
      drawWrappedLines(
        doc,
        state,
        `[${f.rule_id || "RULE"}] (${f.severity || "INFO"}) ${f.title || ""} - ${f.finding || ""}`,
        { font: regular, size: 8.5 }
      );
    }
  }

  const indFin = raw.indian_financial || {};
  drawSectionHeading(doc, state, "5. INDIAN FINANCIAL & CYBER INDICATORS", bold);
  drawWrappedLines(
    doc,
    state,
    `UPI Handles: ${(indFin.upi_handles || []).join(", ") || "None"} | IFSC Codes: ${(indFin.ifsc_codes || []).join(", ") || "None"} | Accounts: ${(indFin.bank_accounts || []).join(", ") || "None"}`,
    { font: regular, size: 8.5 }
  );

  drawSectionHeading(doc, state, "6. STATUTORY INTEGRITY NOTICE", bold);
  drawWrappedLines(
    doc,
    state,
    "Generated by EMAILSHIELD INDIA. Electronic integrity verified using cryptographic SHA-256 digest. For Indian judicial submission, pair this forensic report with the signed BSA Section 63(4)(c) Part A & Part B Certificate.",
    { font: regular, size: 8, color: rgb(0.35, 0.4, 0.48) }
  );

  return doc.save();
}

export async function buildBsaSection63CertificatePdf(caseRec: any, investigatorEmail: string): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  const regular = await doc.embedFont(StandardFonts.Helvetica);
  const bold = await doc.embedFont(StandardFonts.HelveticaBold);
  const mono = await doc.embedFont(StandardFonts.Courier);

  const page = doc.addPage([595.28, 841.89]);
  const state = { page, y: 790 };
  const raw = caseRec.raw_json || {};
  const cId = caseRec.case_number || caseRec.id;
  const sha = caseRec.sha256 || raw.sha256 || "N/A";
  const nowUtc = new Date().toISOString();

  state.page.drawRectangle({ x: 42, y: 758, width: 511, height: 50, color: rgb(0.11, 0.16, 0.28) });
  state.page.drawText("CERTIFICATE UNDER SECTION 63(4)(c) OF BHARATIYA SAKSHYA ADHINIYAM, 2023", {
    x: 50,
    y: 787,
    size: 10.5,
    font: bold,
    color: rgb(1, 1, 1),
  });
  state.page.drawText("(Formerly Section 65B of the Indian Evidence Act, 1872) - Electronic Evidence Annexure", {
    x: 50,
    y: 770,
    size: 8.5,
    font: regular,
    color: rgb(0.8, 0.88, 0.96),
  });
  state.y = 740;

  drawSectionHeading(doc, state, "PART A - PARTICULARS OF ELECTRONIC RECORD & HASH VALUE", bold);
  drawWrappedLines(doc, state, `1. Case Reference ID: ${cId}`, { font: regular, size: 9 });
  drawWrappedLines(doc, state, `2. Record Ingestion Timestamp (UTC): ${caseRec.created_at || nowUtc}`, { font: regular, size: 9 });
  drawWrappedLines(doc, state, `3. Certificate Generation Timestamp (UTC): ${nowUtc}`, { font: regular, size: 9 });
  drawWrappedLines(doc, state, `4. Email Subject: ${caseRec.subject || "No Subject"}`, { font: regular, size: 9 });
  drawWrappedLines(doc, state, `5. Purported Sender: ${caseRec.sender || "Unknown"}`, { font: regular, size: 9 });
  drawWrappedLines(doc, state, `6. Cryptographic SHA-256 Digest (ISO/IEC 10118-3):`, { font: bold, size: 9 });
  drawWrappedLines(doc, state, `${sha}`, { font: mono, size: 9, color: rgb(0.05, 0.25, 0.55) });

  drawSectionHeading(doc, state, "PART A (CONTD.) - DEVICE & PROCESSING SYSTEM DECLARATION", bold);
  drawWrappedLines(
    doc,
    state,
    "The electronic record described above was ingested, parsed, and hashed by the EMAILSHIELD INDIA Forensic Platform operating under authenticated PostgreSQL Row-Level Security (RLS) tenant isolation. During the material period of acquisition and storage, the computer resource operated regularly with automated integrity hashing and audit trail persistence.",
    { font: regular, size: 9 }
  );

  drawSectionHeading(doc, state, "PART B - INVESTIGATOR / AUTHORIZED OFFICER CERTIFICATE", bold);
  drawWrappedLines(
    doc,
    state,
    `I, _____________________________ (Authorized Officer / SOC Analyst, Account: ${investigatorEmail || "Analyst"}), do hereby verify that the electronic output produced from Case ${cId} accurately reproduces the original digital communication processed under SHA-256 hash ${sha.slice(0, 32)}... to the best of my knowledge and belief.`,
    { font: regular, size: 9 }
  );
  state.y -= 18;
  drawWrappedLines(doc, state, "Signature of Authorized Person: ___________________________     Date: _______________", {
    font: bold,
    size: 9,
  });
  state.y -= 6;
  drawWrappedLines(doc, state, "Designation / Cyber Cell Unit: ___________________________     Place: ______________", {
    font: regular,
    size: 9,
  });
  state.y -= 10;
  drawWrappedLines(
    doc,
    state,
    "Part B Countersignature (Forensic Expert under Section 63(4) BSA Schedule): ___________________________",
    { font: regular, size: 8.5 }
  );

  return doc.save();
}

export function buildNcrpComplaintDraft(caseRec: any): string {
  const raw = caseRec.raw_json || {};
  const infra = raw.infrastructure_intel || {};
  const indFin = raw.indian_financial || {};
  const cId = caseRec.case_number || caseRec.id;
  const sha = caseRec.sha256 || raw.sha256 || "N/A";
  const upis = (indFin.upi_handles || []).join(", ") || "None detected in email body";
  const accts = (indFin.bank_accounts || []).join(", ") || "None detected in email body";
  const ifscs = (indFin.ifsc_codes || []).join(", ") || "None detected";
  const lures = (indFin.financial_lures || indFin.urgency_lures || []).join(", ") || "Deceptive Phishing / Impersonation";

  return [
    "================================================================================",
    "NATIONAL CYBER CRIME REPORTING PORTAL (NCRP / I4C) - FORMAL COMPLAINT DRAFT",
    "Technical Law Enforcement Submission Format | Generated by EMAILSHIELD INDIA",
    "================================================================================",
    "",
    "[SECTION 1: INCIDENT CLASSIFICATION]",
    "• Portal Category: Online Financial Fraud / Cyber Crime / Email Phishing",
    `• Internal Case Ref: ${cId}`,
    `• Timestamp (UTC): ${caseRec.created_at || new Date().toISOString()}`,
    `• Forensic Verdict: ${caseRec.threat_verdict || "N/A"} (Risk Score: ${caseRec.risk_score || 0}/100)`,
    "",
    "[SECTION 2: SUSPECT DIGITAL FOOTPRINT]",
    `• Suspect Sender: ${caseRec.sender || "Unknown"}`,
    `• Phishing Subject: ${caseRec.subject || "No Subject"}`,
    `• Suspect Originating IP: ${infra.origin_ip || "Unavailable"}`,
    `• Telecom / ISP / ASN: ${infra.isp || "Unknown"} (${infra.asn || "N/A"})`,
    `• Approximate Network Location: ${infra.city || "Unknown"}, ${infra.region || "Unknown"}, ${infra.country || "Unknown"}`,
    `• GeoIP Coordinates (Infrastructure Only): Lat ${infra.latitude ?? "N/A"}, Lon ${infra.longitude ?? "N/A"}`,
    "",
    "[SECTION 3: EXTRACTED INDIAN FINANCIAL BENEFICIARY INDICATORS]",
    `• Suspect UPI IDs (VPAs): ${upis}`,
    `• Suspect Bank Account Numbers: ${accts}`,
    `• Suspect Bank IFSC Codes: ${ifscs}`,
    `• Detected Fraud Lures: ${lures}`,
    "",
    "[SECTION 4: DIGITAL EVIDENCE DIGEST & STATUTORY ACTION]",
    `• Cryptographic SHA-256 Digest: ${sha}`,
    "• Statutory Filing: Submit at https://cybercrime.gov.in or dial 1930 Cyber Fraud Helpline.",
    `• Recommended ISP Notice: Section 94 BNSS notice to ${infra.isp || "Intermediary ISP"} for subscriber/relay logs.`,
    "================================================================================",
  ].join("\n");
}
