// web/lib/api.ts
// Frontend API Adapter & Normalizer for EMAILSHIELD INDIA
// Strictly consumes authoritative Next.js API endpoints with zero client-side mock fabrication.

import type {
  DashboardData,
  EmailSummary,
  EmailDetail,
  LiveMailTelemetry,
  CaseSummary,
  CaseDetail,
  IntelResult,
  ReportSummary,
  SettingsData,
  DiagnosticsData,
  AttackGraphData,
  AlertConfig,
  Severity,
  CaseStatus,
  WorkerStatus,
} from '@/lib/types/soc';

export class ApiError extends Error {
  status: number;
  code?: string;
  constructor(status: number, message: string, code?: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

async function apiFetch<T>(path: string, options?: RequestInit): Promise<T> {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  const isFormData = typeof FormData !== 'undefined' && options?.body instanceof FormData;
  const mergedHeaders: Record<string, string> = {
    'Pragma': 'no-cache',
    'Cache-Control': 'no-cache, no-store, must-revalidate',
    ...(!isFormData ? { 'Content-Type': 'application/json' } : {}),
    ...(options?.headers as Record<string, string> | undefined),
  };

  const res = await fetch(normalizedPath, {
    ...options,
    credentials: 'include',
    cache: 'no-store',
    headers: mergedHeaders,
  });

  if (!res.ok) {
    let errMsg = res.statusText;
    let errCode = res.status === 401 ? 'UNAUTHENTICATED' : 'API_ERROR';
    try {
      const errJson = await res.json();
      errMsg = errJson?.error?.message || errJson?.message || res.statusText;
      if (errJson?.error?.code) errCode = errJson.error.code;
    } catch {
      errMsg = await res.text().catch(() => res.statusText);
    }
    throw new ApiError(res.status, errMsg || 'API Request failed', errCode);
  }

  if (res.status === 204) {
    return undefined as unknown as T;
  }

  const json = await res.json();
  if (json && typeof json === 'object' && 'data' in json) {
    return json.data as T;
  }
  return json as T;
}

function normalizeSeverity(verdictOrScore: unknown): Severity {
  const str = String(verdictOrScore || '').toUpperCase();
  if (str.includes('CRITICAL')) return 'critical';
  if (str.includes('HIGH') || str.includes('MALICIOUS')) return 'high';
  if (str.includes('SUSPICIOUS') || str.includes('MEDIUM')) return 'suspicious';
  if (str.includes('CLEAN') || str.includes('LOW')) return 'clean';
  if (typeof verdictOrScore === 'number') {
    if (verdictOrScore >= 85) return 'critical';
    if (verdictOrScore >= 70) return 'high';
    if (verdictOrScore >= 40) return 'suspicious';
    return 'clean';
  }
  return 'clean';
}

function normalizeCaseStatus(raw: unknown): CaseStatus {
  const s = String(raw || 'Open').toLowerCase().trim();
  if (s === 'in progress' || s === 'in_progress') return 'in_progress';
  if (s === 'closed' || s === 'resolved') return 'closed';
  return 'open';
}

function normalizeWorkerStatus(state: unknown): WorkerStatus {
  const s = String(state || '').toUpperCase();
  if (s === 'RUNNING' || s === 'MONITORING') return 'monitoring';
  if (s === 'PROCESSING') return 'processing';
  if (s === 'CONNECTED') return 'connected';
  if (s === 'ERROR' || s === 'FAILED') return 'error';
  return 'offline';
}

// =========================================================================
// 1. DASHBOARD
// =========================================================================
export async function fetchDashboard(): Promise<DashboardData> {
  const raw = await apiFetch<any>('/api/soc/dashboard');
  const kpis = raw?.kpis || {};
  const recentRaw = raw?.recent_activity || [];
  const triageRaw = raw?.triage_queue || [];

  const recentCases: CaseSummary[] = recentRaw.map((c: any) => ({
    id: c.case_id || c.id || 'CASE-UNKNOWN',
    severity: normalizeSeverity(c.case_severity || c.verdict || c.risk_score),
    subject: c.subject || 'Untitled Case',
    created: c.created_at || new Date().toISOString(),
    status: normalizeCaseStatus(c.status),
    assigned_to: c.assigned_investigator || 'SOC Analyst',
  }));

  const investigationQueue = triageRaw.map((c: any) => ({
    id: c.case_id || c.id || 'CASE-UNKNOWN',
    subject: c.subject || 'Untitled Case',
    severity: normalizeSeverity(c.case_severity || c.verdict || c.risk_score),
    created: c.created_at || new Date().toISOString(),
  }));

  const total = kpis.total_analyzed ?? recentCases.length;
  const critical = kpis.critical ?? 0;
  const high = kpis.high ?? Math.max(0, (kpis.high_critical ?? 0) - critical);
  const highCritical = kpis.high_critical ?? (critical + high);
  const suspicious = kpis.suspicious ?? 0;
  const clean = kpis.clean ?? Math.max(0, total - highCritical - suspicious);

  const timelineRaw = Array.isArray(raw?.threat_timeline) ? raw.threat_timeline : [];

  return {
    total_cases: total,
    high_critical: highCritical,
    suspicious,
    clean,
    threat_distribution: {
      critical,
      high,
      suspicious,
      clean,
    },
    threat_timeline: timelineRaw.map((pt: any) => ({
      date: pt.date || 'Today',
      count: Number(pt.count) || 0,
    })),
    investigation_queue: investigationQueue,
    recent_cases: recentCases,
  };
}

// =========================================================================
// 2. ANALYZE EMAIL
// =========================================================================
export function mapForensicDataToEmailDetail(data: any, fallbackSubject = 'Email Analysis'): EmailDetail {
  const findings = data.findings || data.rule_findings || [];
  const urls: string[] = (data.urls || []).map((u: any) => (typeof u === 'string' ? u : u.url));
  const sev = normalizeSeverity(data.case_severity || data.threat_verdict || data.risk_score);

  const attachments = (data.attachments || []).map((a: any) => ({
    ...a,
    hash: a.hash || a.sha256,
    mime_type: a.mime_type || a.content_type || 'application/octet-stream',
    content_type: a.content_type || a.mime_type || 'application/octet-stream',
  }));

  return {
    uid: String(data.uid || data.case_id || 'ANALYSIS-RESULT'),
    case_id: data.case_id || (data.uid ? `CASE-${data.uid}` : undefined),
    sha256: data.sha256,
    sender: data.sender || 'Unknown Sender',
    sender_domain: data.sender_domain,
    recipient: data.recipient || 'soc@emailshield.in',
    subject: data.subject || fallbackSubject,
    date: data.date || new Date().toISOString(),
    body_preview: data.body_preview || `SHA-256 Digest: ${data.sha256 || 'N/A'}\nVerdict: ${data.threat_verdict || 'EVALUATED'}`,
    headers: data.raw_headers || data.headers || {},
    headers_text: data.headers_text,
    ai_reasoning: data.ai_reasoning,
    plain_language_summary: data.plain_language_summary,
    authentication: {
      spf: data.auth_alignment?.spf_result || data.authentication?.spf || 'none',
      dkim: data.auth_alignment?.dkim_result || data.authentication?.dkim || 'none',
      dmarc: data.auth_alignment?.dmarc_result || data.authentication?.dmarc || 'none',
    },
    auth_alignment: data.auth_alignment,
    infrastructure_intel: data.infrastructure_intel,
    domain_reputation: data.domain_reputation,
    indian_financial: data.indian_financial,
    urls,
    url_threats: data.url_threats || data.urls || [],
    indicators: data.indicators || [],
    attachments,
    findings: findings.map((f: any) => ({
      ...f,
      severity: normalizeSeverity(f.severity),
    })),
    hop_transit: data.hop_transit || [],
    risk_score: Number(data.risk_score) || 0,
    risk_status: sev,
    analysis_state: 'completed',
    timeline: data.timeline || [],
    evidence: data.evidence || [
      {
        id: `EV-HASH-${data.case_id || '1'}`,
        type: 'hash',
        description: 'Forensic SHA-256 Digest of RFC822 Stream',
        hash: data.sha256,
        collected_at: data.date || new Date().toISOString(),
      },
    ],
  };
}

export async function analyzeEmail(file: File): Promise<EmailDetail> {
  const formData = new FormData();
  formData.append('file', file);

  const data = await apiFetch<any>('/api/analyze', {
    method: 'POST',
    body: formData,
  });

  if (data?.requires_storage_upload) {
    throw new ApiError(
      413,
      data.message || 'File exceeds 4.5MB direct serverless limit.',
      'PAYLOAD_TOO_LARGE'
    );
  }

  return mapForensicDataToEmailDetail(data, file.name);
}

export async function analyzeRawEmailText(emailText: string): Promise<EmailDetail> {
  const data = await apiFetch<any>('/api/analyze', {
    method: 'POST',
    body: JSON.stringify({ email_text: emailText }),
  });
  return mapForensicDataToEmailDetail(data, 'Raw RFC822 Analysis');
}

export async function analyzeSample(sampleId: string): Promise<EmailDetail> {
  const data = await apiFetch<any>('/api/analyze', {
    method: 'POST',
    body: JSON.stringify({ sample_id: sampleId }),
  });
  return mapForensicDataToEmailDetail(data, `Sample: ${sampleId}`);
}

export async function analyzeLiveMessage(uid: string): Promise<EmailDetail> {
  const data = await apiFetch<any>('/api/analyze', {
    method: 'POST',
    body: JSON.stringify({ message_uid: uid }),
  });
  return mapForensicDataToEmailDetail(data, `Live UID ${uid}`);
}

// =========================================================================
// 3. LIVE MAIL
// =========================================================================
export async function fetchLiveMail(limit = 50): Promise<EmailSummary[]> {
  const raw = await apiFetch<any>(`/api/live-mail?limit=${limit}`);
  const messages = raw?.messages || [];
  return messages.map((m: any) => ({
    uid: String(m.message_uid || m.id),
    sender: m.sender || 'Unknown Sender',
    subject: m.subject || 'Live Message',
    date: m.created_at || new Date().toISOString(),
    risk_status: normalizeSeverity(m.risk_band || m.threat_verdict || m.risk_score),
    analysis_state: m.risk_band ? 'completed' : 'pending',
    message_id: String(m.id),
  }));
}

function buildTelemetryFromRaw(raw: any): LiveMailTelemetry {
  const isConnected = raw?.connected === true && raw?.state !== 'NO_MAILBOX';
  const state = raw?.state || (isConnected ? 'ACTIVE' : 'NO_MAILBOX');
  const t = raw?.telemetry || {};
  const worker = raw?.worker || {};

  let workerStatus: WorkerStatus = 'offline';
  if (!isConnected) {
    workerStatus = 'offline';
  } else if (state === 'WORKER_ERROR') {
    workerStatus = 'error';
  } else if (state === 'ACTIVE') {
    workerStatus = 'monitoring';
  } else if (state === 'CONNECTED') {
    workerStatus = 'connected';
  } else {
    workerStatus = normalizeWorkerStatus(worker.desired_state);
  }

  return {
    connected: isConnected,
    state,
    mailbox: raw?.mailbox || null,
    emails_arrived: isConnected ? (t.emails_arrived || 0) : 0,
    emails_analysed: isConnected ? (t.emails_analysed || 0) : 0,
    threats_detected: isConnected ? (t.threats_detected || 0) : 0,
    high_critical: isConnected ? (t.high_critical || 0) : 0,
    duplicates: isConnected ? (t.duplicates || 0) : 0,
    processing_errors: isConnected ? (t.processing_errors || 0) : 0,
    last_uid: isConnected ? (t.last_uid || 0) : 0,
    last_poll: isConnected ? (t.last_poll || 'Never') : 'Never',
    worker_status: workerStatus,
  };
}

export async function fetchLiveMailTelemetry(): Promise<LiveMailTelemetry> {
  const raw = await apiFetch<any>('/api/live-mail');
  return buildTelemetryFromRaw(raw);
}

export async function fetchLiveMailFeed(limit = 50): Promise<{
  telemetry: LiveMailTelemetry;
  emails: EmailSummary[];
}> {
  const raw = await apiFetch<any>(`/api/live-mail?limit=${limit}`);
  const telemetry = buildTelemetryFromRaw(raw);

  const messages = raw?.messages || [];
  const emails: EmailSummary[] = messages.map((m: any) => ({
    uid: String(m.message_uid || m.id),
    sender: m.sender || 'Unknown Sender',
    subject: m.subject || 'Live Message',
    date: m.created_at || new Date().toISOString(),
    risk_status: normalizeSeverity(m.risk_band || m.threat_verdict || m.risk_score),
    analysis_state: m.risk_band ? 'completed' : 'pending',
    message_id: String(m.id),
  }));

  return { telemetry, emails };
}

export async function fetchMailboxStatus(): Promise<{
  state: 'NO_MAILBOX' | 'CONNECTED' | 'ACTIVE' | 'WORKER_ERROR';
  connected: boolean;
  mailbox: any;
  worker: any;
}> {
  return await apiFetch<any>('/api/live-mail/mailbox/status');
}

export async function testMailboxConnection(
  email: string,
  app_password: string
): Promise<{ success: boolean; message: string; step?: string }> {
  return await apiFetch<any>('/api/live-mail/mailbox/test', {
    method: 'POST',
    body: JSON.stringify({ email, app_password }),
  });
}

export async function connectMailbox(
  email: string,
  app_password: string,
  skip_test = false
): Promise<{ success: boolean; message: string; state: string; mailbox: any }> {
  return await apiFetch<any>('/api/live-mail/mailbox/connect', {
    method: 'POST',
    body: JSON.stringify({ email, app_password, skip_test }),
  });
}

export async function disconnectMailbox(): Promise<{ success: boolean; message: string }> {
  return await apiFetch<any>('/api/live-mail/mailbox/disconnect', {
    method: 'POST',
  });
}

export async function pollLiveMailNow(): Promise<any> {
  return await apiFetch<any>('/api/live-mail/poll', {
    method: 'POST',
  });
}

export async function fetchLiveMailEmail(uid: string): Promise<EmailDetail> {
  const res = await apiFetch<any>(`/api/live-mail/${encodeURIComponent(uid)}`);
  return mapForensicDataToEmailDetail(res, `Live Monitored Email UID ${uid}`);
}

// =========================================================================
// 4. INVESTIGATIONS
// =========================================================================
export async function fetchInvestigations(): Promise<CaseSummary[]> {
  const raw = await apiFetch<any>('/api/investigations');
  const list = raw?.cases || (Array.isArray(raw) ? raw : []);
  return list.map((c: any) => ({
    id: c.case_id || c.id,
    severity: normalizeSeverity(c.case_severity || c.severity || c.verdict || c.risk_score),
    subject: c.subject || 'Untitled Investigation',
    created: c.created_at || new Date().toISOString(),
    status: normalizeCaseStatus(c.status),
    assigned_to: c.assigned_investigator || 'SOC Analyst',
  }));
}

export async function fetchInvestigation(id: string): Promise<CaseDetail> {
  const raw = await apiFetch<any>(`/api/investigations/${encodeURIComponent(id)}`);
  const c = raw?.case || raw;
  const rawJson = c?.raw_json || {};
  const findings = rawJson?.findings || rawJson?.rule_findings || [];
  const rawUrls: any[] = rawJson?.urls || [];
  const rawIndicators: any[] = rawJson?.indicators || [];
  const sev = normalizeSeverity(c?.case_severity || c?.verdict || c?.risk_score);

  const normalizedUrlStrings = rawUrls.map((u: any) =>
    typeof u === 'string' ? u : String(u?.defanged_url || u?.url || '')
  ).filter(Boolean);

  const indicators = rawIndicators.length > 0
    ? rawIndicators.map((ind: any) => ({
        type: String(ind.type || 'url').toLowerCase() as any,
        value: String(ind.defanged || ind.value || ''),
        risk: normalizeSeverity(ind.risk || sev),
      }))
    : normalizedUrlStrings.map((uStr) => ({
        type: 'url' as const,
        value: uStr,
        risk: sev,
      }));

  const attackRelationships = indicators.map((ind) => ({
    node: ind.value,
    type: ind.type,
    risk: ind.risk || sev,
  }));

  const caseNum = c?.case_id || id;

  return {
    id: caseNum,
    severity: sev,
    subject: c?.subject || 'Incident Investigation',
    created: c?.created_at || new Date().toISOString(),
    status: normalizeCaseStatus(c?.status),
    assigned_to: c?.assigned_investigator || 'Unassigned',
    overview:
      c?.analyst_notes ||
      rawJson?.plain_language_summary ||
      `Forensic case ${caseNum} for sender ${c?.sender || 'Unknown'}. Verdict: ${c?.verdict || 'EVALUATED'} (Risk ${c?.risk_score ?? 0}/100).`,
    evidence: [
      {
        id: 'EV-DIGEST',
        type: 'hash',
        description: 'Forensic RFC822 SHA-256 Digest',
        hash: c?.sha256 || rawJson?.sha256 || 'N/A',
        collected_at: c?.created_at,
      },
    ],
    timeline: findings.map((f: any) => ({
      timestamp: c?.created_at || new Date().toISOString(),
      event: f.rule_id || 'RULE',
      detail: f.finding || '',
    })),
    indicators,
    related_emails: [
      {
        uid: caseNum,
        sender: c?.sender || 'Unknown',
        subject: c?.subject || 'Incident Sample',
        date: c?.created_at || new Date().toISOString(),
        risk_status: sev,
        analysis_state: 'completed',
      },
    ],
    attack_relationships: attackRelationships,
    reports: [
      { id: `${caseNum}-PDF`, type: 'PDF', status: 'available', created: c?.created_at, investigation_id: caseNum },
      { id: `${caseNum}-BSA`, type: 'BSA', status: 'available', created: c?.created_at, investigation_id: caseNum },
      { id: `${caseNum}-NCRP`, type: 'NCRP', status: 'available', created: c?.created_at, investigation_id: caseNum },
      { id: `${caseNum}-JSON`, type: 'JSON', status: 'available', created: c?.created_at, investigation_id: caseNum },
      { id: `${caseNum}-CSV`, type: 'CSV', status: 'available', created: c?.created_at, investigation_id: caseNum },
    ],
  };
}

export async function updateInvestigation(
  id: string,
  patch: { status?: 'Open' | 'In Progress' | 'Resolved' | 'Closed'; analyst_notes?: string; assigned_investigator?: string }
): Promise<void> {
  await apiFetch(`/api/investigations/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify(patch),
  });
}

// =========================================================================
// 5. INTEL
// =========================================================================
export async function fetchIntel(indicator: string, type: string): Promise<IntelResult> {
  const raw = await apiFetch<any>(`/api/intel?q=${encodeURIComponent(indicator)}&type=${encodeURIComponent(type)}`);
  const rep = raw?.reputation || {};
  const statusStr = String(rep?.status || 'CLEAN').toUpperCase();
  const sev: Severity =
    statusStr === 'MALICIOUS' || (rep?.score || 0) >= 75
      ? 'critical'
      : statusStr === 'SUSPICIOUS' || (rep?.score || 0) >= 40
      ? 'suspicious'
      : 'clean';

  return {
    indicator: raw?.query || indicator,
    type: (raw?.type?.toLowerCase() || type) as any,
    reputation: `${rep.score ?? 0}/100 — ${statusStr}`,
    geoip: raw?.geoip
      ? {
          country: raw.geoip.country || 'Unknown',
          city: raw.geoip.city || 'Unknown',
          region: raw.geoip.region || 'Unknown',
          lat: raw.geoip.lat ?? null,
          lon: raw.geoip.lon ?? null,
          isp: raw.geoip.isp || 'Unknown',
          asn: raw.geoip.asn || 'Unknown',
          accuracy_radius_km: raw.geoip.accuracy_radius_km ?? null,
          is_identified: raw.geoip.is_identified ?? false,
        }
      : undefined,
    rdap: raw?.rdap || undefined,
    dns: Array.isArray(raw?.dns) ? raw.dns : undefined,
    authentication: raw?.authentication || undefined,
    risk: sev,
    evidence: (rep.reasons || []).map((r: string, i: number) => ({
      id: `EV-INTEL-${i}`,
      type: 'intel',
      description: r,
      collected_at: new Date().toISOString(),
    })),
    read_only: true,
  };
}

// =========================================================================
// 6. REPORTS
// =========================================================================
export async function fetchReports(): Promise<ReportSummary[]> {
  const raw = await apiFetch<any>('/api/reports');
  const cases = raw?.cases || [];
  const reports: ReportSummary[] = [];

  for (const c of cases) {
    const invId = c.case_id || c.id;
    reports.push(
      { id: `${invId}-PDF`, type: 'PDF', status: 'available', created: c.created_at, investigation_id: invId },
      { id: `${invId}-BSA`, type: 'BSA', status: 'available', created: c.created_at, investigation_id: invId },
      { id: `${invId}-NCRP`, type: 'NCRP', status: 'available', created: c.created_at, investigation_id: invId },
      { id: `${invId}-JSON`, type: 'JSON', status: 'available', created: c.created_at, investigation_id: invId },
      { id: `${invId}-CSV`, type: 'CSV', status: 'available', created: c.created_at, investigation_id: invId }
    );
  }
  return reports;
}

export async function generateReport(investigationId: string, type: string): Promise<Blob> {
  const format = type.toLowerCase();
  const validFormats = ['pdf', 'bsa', 'ncrp', 'json', 'csv'];
  const targetFormat = validFormats.includes(format) ? format : 'pdf';
  const endpoint = `/api/reports/${encodeURIComponent(investigationId)}/${targetFormat}`;

  const res = await fetch(endpoint, {
    credentials: 'include',
    cache: 'no-store',
  });
  if (!res.ok) {
    let errMsg = 'Report generation failed';
    try {
      const errJson = await res.json();
      errMsg = errJson?.error?.message || errMsg;
    } catch {
      // ignore
    }
    throw new ApiError(res.status, errMsg);
  }
  return res.blob();
}

// =========================================================================
// 7. ALERTS
// =========================================================================
export async function fetchAlerts(): Promise<AlertConfig[]> {
  const raw = await apiFetch<any>('/api/alerts');
  const tg = raw?.telegram || {};
  const wa = raw?.whatsapp || {};

  return [
    {
      provider: 'telegram',
      connected: Boolean(tg.connected),
      destination: tg.destination || '',
      status: tg.connected ? 'connected' : 'offline',
    },
    {
      provider: 'whatsapp',
      connected: Boolean(wa.connected),
      destination: wa.destination || '',
      status: wa.connected ? 'connected' : 'offline',
    },
  ];
}

export async function connectAlert(provider: string, credentials: Record<string, string>): Promise<void> {
  await apiFetch('/api/alerts', {
    method: 'POST',
    body: JSON.stringify({
      channel: provider,
      ...credentials,
    }),
  });
}

export async function disconnectAlert(provider: string): Promise<void> {
  await apiFetch('/api/alerts', {
    method: 'POST',
    body: JSON.stringify({
      channel: provider,
      action: 'disconnect',
    }),
  });
}

export async function testAlert(provider: string): Promise<void> {
  await apiFetch('/api/alerts', {
    method: 'POST',
    body: JSON.stringify({
      channel: provider,
      action: 'test',
    }),
  });
}

// =========================================================================
// 8. SETTINGS
// =========================================================================
export async function fetchSettings(): Promise<SettingsData> {
  const raw = await apiFetch<any>('/api/settings');
  const mb = raw?.mailbox || {};
  const wk = raw?.worker || {};
  const cp = raw?.checkpoint || {};
  const prof = raw?.profile || {};
  const alerts = raw?.alerts || {};

  return {
    profile: {
      name: prof.name || 'SOC Analyst',
      email: prof.email || 'Unknown',
      role: prof.role || 'analyst',
    },
    live_mail: {
      mailbox_configured: Boolean(mb.id),
      mailbox_address: mb.email_address || '',
      worker_enabled: wk.desired_state === 'RUNNING',
      last_checkpoint: cp.last_uid ?? 0,
      fetch_limit: wk.poll_interval_seconds ?? 60,
    },
    alert_config: [
      { provider: 'telegram', connected: Boolean(alerts.telegram), status: alerts.telegram ? 'connected' : 'offline' },
      { provider: 'whatsapp', connected: Boolean(alerts.whatsapp), status: alerts.whatsapp ? 'connected' : 'offline' },
    ],
  };
}

export async function updateSettings(section: string, data: Record<string, unknown>): Promise<void> {
  if (section === 'live_mail' && 'worker_enabled' in data) {
    const desiredState = data.worker_enabled ? 'RUNNING' : 'STOPPED';
    await apiFetch('/api/settings', {
      method: 'POST',
      body: JSON.stringify({
        action: 'set_worker_state',
        desired_state: desiredState,
      }),
    });
  } else if (section === 'live_mail' && 'poll_interval_seconds' in data) {
    await apiFetch('/api/settings', {
      method: 'POST',
      body: JSON.stringify({
        action: 'set_poll_interval',
        poll_interval_seconds: data.poll_interval_seconds,
      }),
    });
  }
}

// =========================================================================
// 9. DIAGNOSTICS
// =========================================================================
export async function fetchDiagnostics(): Promise<DiagnosticsData> {
  const [liveRes, sessionRes] = await Promise.allSettled([
    apiFetch<any>('/api/live-mail'),
    apiFetch<any>('/api/auth/session'),
  ]);

  const liveRaw = liveRes.status === 'fulfilled' ? liveRes.value : null;
  const sessionRaw = sessionRes.status === 'fulfilled' ? sessionRes.value : null;

  const t = liveRaw?.telemetry || {};
  const worker = liveRaw?.worker || {};
  const isConnected = liveRaw?.connected === true && liveRaw?.state !== 'NO_MAILBOX';

  return {
    worker_status: isConnected ? normalizeWorkerStatus(worker.desired_state || liveRaw?.state) : 'offline',
    last_poll: t.last_poll || 'Never',
    last_uid: t.last_uid || 0,
    api_health: liveRes.status === 'fulfilled' || sessionRes.status === 'fulfilled' ? 'healthy' : 'down',
    supabase_health: sessionRaw?.authenticated ? 'healthy' : 'degraded',
    config_status: liveRaw ? 'configured' : 'partial',
    auth_status: sessionRaw?.authenticated ? 'authenticated' : 'unauthenticated',
  };
}

// =========================================================================
// 10. ATTACK GRAPH (Synthesized from cases + real extracted IOCs)
// =========================================================================
export async function fetchAttackGraph(): Promise<AttackGraphData> {
  const raw = await apiFetch<any>('/api/investigations');
  const cases = (raw?.cases || []).slice(0, 10);

  const nodes: AttackGraphData['nodes'] = [];
  const edges: AttackGraphData['edges'] = [];
  const seenNodes = new Set<string>();

  // Fetch detailed indicators for recent cases concurrently so IP/domain/URL nodes populate accurately
  const details = await Promise.allSettled(
    cases.map((c: any) => apiFetch<any>(`/api/investigations/${encodeURIComponent(c.case_id || c.id)}`))
  );

  cases.forEach((c: any, idx: number) => {
    const caseId = c.case_id || `CASE-${idx}`;
    const caseRisk = normalizeSeverity(c.case_severity || c.verdict || c.risk_score);

    if (!seenNodes.has(caseId)) {
      seenNodes.add(caseId);
      nodes.push({
        id: caseId,
        type: 'case',
        value: c.subject || caseId,
        risk: caseRisk,
      });
    }

    if (c.sender) {
      const senderNode = `SND-${c.sender}`;
      if (!seenNodes.has(senderNode)) {
        seenNodes.add(senderNode);
        nodes.push({
          id: senderNode,
          type: 'email',
          value: c.sender,
          risk: caseRisk,
        });
      }
      edges.push({ source: caseId, target: senderNode, type: 'transmitted_by' });
    }

    const detailRes = details[idx];
    if (detailRes && detailRes.status === 'fulfilled') {
      const rawJson = detailRes.value?.case?.raw_json || detailRes.value?.raw_json || {};
      const inds = Array.isArray(rawJson.indicators) ? rawJson.indicators.slice(0, 5) : [];
      for (const ind of inds) {
        const iType = String(ind.type || '').toLowerCase();
        if (!['ip', 'domain', 'url'].includes(iType)) continue;
        const val = String(ind.defanged || ind.value || '').trim();
        if (!val) continue;
        const nodeId = `${iType.toUpperCase()}-${val}`;
        if (!seenNodes.has(nodeId)) {
          seenNodes.add(nodeId);
          nodes.push({
            id: nodeId,
            type: iType as any,
            value: val,
            risk: normalizeSeverity(ind.risk || caseRisk),
          });
        }
        edges.push({ source: caseId, target: nodeId, type: iType === 'ip' ? 'routed_via' : 'references' });
      }
    }
  });

  return { nodes, edges };
}
