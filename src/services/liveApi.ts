import {
  RequestAnalysisInput,
  SecurityEvent,
  ApiSecurityAnalysisInput,
  ApiSecurityAnalysisResult,
  FingerprintCluster,
  IntelligenceMetrics,
  ExplainableAiData,
  AdaptiveResponseAction,
  AdaptivePolicies,
  BehavioralBaselineProfile,
  ForensicChainSummary,
  ForensicVerificationResult,
  ModelDriftStatus,
  AttackGraphTopology,
  NodeIncidentDetail,
  SecurityEvaluationReport,
  DistilledRule,
  DistillationStatusData
} from '../types/security';

type ApiEvent = Record<string, any>;

function toSecurityEvent(event: ApiEvent): SecurityEvent {
  return {
    id: Number(event.id),
    eventSource: event.event_source,
    timestamp: event.timestamp ?? '',
    sourceIp: event.source_ip ?? '',
    requestMethod: event.request_method ?? 'GET',
    requestUrl: event.request_url ?? '/',
    userAgent: event.user_agent ?? '',
    attackType: event.attack_type ?? 'Normal Request',
    detectionMethod: event.detection_method ?? 'RULE_BASED',
    riskScore: Number(event.risk_score ?? 0),
    severity: event.severity ?? 'LOW',
    actionTaken: event.action_taken ?? 'MONITORED',
    status: event.status ?? 'RESOLVED',
    detectionReason: event.detection_reason ?? '',
    encryptedPayload: event.encrypted_payload ?? '',
    rawPayload: {
      method: event.request_method ?? 'GET',
      url: event.request_url ?? '/',
      parameters: event.parameters ?? '',
      userAgent: event.user_agent ?? '',
      frequency: Number(event.frequency ?? 1),
      body: event.body ?? ''
    },
    matchedIndicators: event.matched_indicators ?? [],
    anomalyFlags: event.anomaly_flags ?? [],
    decryptedPlaintext: event.decrypted_payload,
    fingerprintId: event.fingerprint_id,
    fingerprintConfidence: event.fingerprint_confidence,
    fingerprintSimilarity: event.fingerprint_similarity,
    correlatedIpsCount: event.correlated_ips_count
  };
}

async function readJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, init);
  if (!response.ok) throw new Error(`Sentriq API returned ${response.status}`);
  return response.json() as Promise<T>;
}

export async function fetchLiveEvents(): Promise<{ events: SecurityEvent[]; total: number }> {
  const result = await readJson<{ events: ApiEvent[]; total: number }>('/api/events');
  return { events: result.events.map(toSecurityEvent), total: result.total };
}

export async function analyzeLiveRequest(input: RequestAnalysisInput): Promise<SecurityEvent> {
  const result = await readJson<{ success: boolean; event_id: number }>('/api/events/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      source_ip: input.sourceIp,
      method: input.method,
      url: input.url,
      parameters: input.parameters,
      user_agent: input.userAgent,
      headers: input.headers ?? {},
      frequency: input.frequency,
      body: input.body ?? '',
      event_source: 'SIMULATOR'
    })
  });
  const { events } = await fetchLiveEvents();
  const event = events.find(candidate => candidate.id === result.event_id);
  if (!event) throw new Error('Analysis completed, but the event was not returned by the event feed.');
  return event;
}

export async function decryptLiveEvent(eventId: number): Promise<string> {
  const result = await readJson<{ decrypted_plaintext: string }>(`/api/events/${eventId}/decrypt`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({})
  });
  return result.decrypted_plaintext;
}

export async function fetchMonitorStatus(): Promise<{ requests_inspected: number; attacks_detected: number }> {
  return readJson('/api/monitor/status');
}

export async function analyzeApiSecurityRequest(input: ApiSecurityAnalysisInput): Promise<ApiSecurityAnalysisResult> {
  const result = await readJson<{
    success: boolean;
    event_id: number;
    endpoint: string;
    method: string;
    auth_status: string;
    attack_type: string;
    detection_method: string;
    risk_score: number;
    severity: string;
    action_taken: string;
    ip_status: 'CLEAN' | 'BLOCKED' | 'QUARANTINED';
    source_ip: string;
    rule_detection: any[];
    ml_anomaly: { is_anomaly: boolean; score: number; detection_method?: string };
    anomaly_flags: any[];
    detection_reason: string;
    mitigation_applied: boolean;
    cipher_preview: string;
    sanitized_headers?: Record<string, string>;
    sanitized_payload?: string;
    event?: any;
  }>('/api/api-security/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      endpoint: input.endpoint,
      method: input.method,
      headers: input.headers ?? {},
      parameters: input.parameters ?? '',
      body: input.body ?? '',
      frequency: input.frequency ?? 1,
      source_ip: input.sourceIp
    })
  });

  return {
    eventId: result.event_id,
    endpoint: result.endpoint,
    method: result.method,
    authStatus: result.auth_status,
    attackType: result.attack_type as any,
    detectionMethod: result.detection_method as any,
    riskScore: Number(result.risk_score),
    severity: result.severity as any,
    actionTaken: result.action_taken as any,
    ipStatus: result.ip_status,
    sourceIp: result.source_ip,
    ruleDetection: (result.rule_detection || []).map(r => ({
      type: r.type,
      label: r.label,
      matchedText: r.matched_text || r.matchedText || '',
      weight: Number(r.weight || 0)
    })),
    mlAnomaly: {
      isAnomaly: Boolean(result.ml_anomaly?.is_anomaly),
      score: Number(result.ml_anomaly?.score || 0),
      detectionMethod: result.ml_anomaly?.detection_method || 'Isolation Forest'
    },
    anomalyFlags: (result.anomaly_flags || []).map(a => ({
      factor: a.factor,
      detail: a.detail,
      severityContrib: Number(a.severity_contrib || a.severityContrib || 0)
    })),
    detectionReason: result.detection_reason,
    mitigationApplied: result.mitigation_applied,
    cipherPreview: result.cipher_preview,
    sanitizedHeaders: result.sanitized_headers,
    sanitizedPayload: result.sanitized_payload,
    event: result.event ? toSecurityEvent(result.event) : undefined
  };
}

export async function fetchFingerprints(params?: {
  confidence?: string;
  attack_type?: string;
  search?: string;
  multi_ip_only?: boolean;
}): Promise<{ fingerprints: FingerprintCluster[]; total: number }> {
  const query = new URLSearchParams();
  if (params?.confidence) query.set('confidence', params.confidence);
  if (params?.attack_type) query.set('attack_type', params.attack_type);
  if (params?.search) query.set('search', params.search);
  if (params?.multi_ip_only) query.set('multi_ip_only', 'true');

  const path = `/api/intelligence/fingerprints${query.toString() ? `?${query.toString()}` : ''}`;
  const res = await readJson<{ success: boolean; fingerprints: FingerprintCluster[]; total: number }>(path);
  return { fingerprints: res.fingerprints || [], total: res.total || 0 };
}

export async function fetchFingerprintDetails(fpId: string): Promise<FingerprintCluster> {
  const res = await readJson<{ success: boolean; fingerprint: FingerprintCluster }>(`/api/intelligence/fingerprints/${fpId}`);
  return res.fingerprint;
}

export async function fetchIntelligenceStats(): Promise<IntelligenceMetrics> {
  const res = await readJson<{ success: boolean; metrics: IntelligenceMetrics }>('/api/intelligence/stats');
  return res.metrics;
}

export async function blockCorrelatedIp(fpId: string, ip: string, reason?: string): Promise<void> {
  await readJson(`/api/intelligence/fingerprints/${fpId}/block-ip`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ip_address: ip, reason: reason || `Quarantined from Fingerprint Cluster ${fpId}` })
  });
}

export async function blockAllCorrelatedIps(fpId: string, reason?: string): Promise<void> {
  await readJson(`/api/intelligence/fingerprints/${fpId}/block-all`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ reason: reason || `Full Campaign Quarantine: Cluster ${fpId}` })
  });
}

// ============================================================
// 1. EXPLAINABLE AI (XAI / SHAP) APIS
// ============================================================

export async function explainSecurityRequest(input: {
  url: string;
  method: string;
  parameters?: string;
  user_agent?: string;
  source_ip?: string;
  headers?: Record<string, string>;
  body?: string;
}): Promise<{ explanation: ExplainableAiData; risk_assessment: any }> {
  return readJson<{ explanation: ExplainableAiData; risk_assessment: any }>('/api/xai/explain', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input)
  });
}

// ============================================================
// 2. ADAPTIVE THREAT RESPONSE APIS
// ============================================================

export async function fetchAdaptiveActions(limit: number = 50): Promise<{ actions: AdaptiveResponseAction[]; total: number }> {
  return readJson<{ actions: AdaptiveResponseAction[]; total: number }>(`/api/response/actions?limit=${limit}`);
}

export async function fetchAdaptivePolicies(): Promise<{ policies: AdaptivePolicies }> {
  return readJson<{ policies: AdaptivePolicies }>('/api/response/policies');
}

export async function updateAdaptivePolicies(policies: Partial<AdaptivePolicies>): Promise<{ success: boolean; policies: AdaptivePolicies }> {
  return readJson<{ success: boolean; policies: AdaptivePolicies }>('/api/response/policies', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(policies)
  });
}

export async function reviewAdaptiveIncident(actionId: number, disposition: string, notes: string): Promise<{ success: boolean; record: AdaptiveResponseAction }> {
  return readJson<{ success: boolean; record: AdaptiveResponseAction }>('/api/response/review', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action_id: actionId, disposition, notes })
  });
}

export async function releaseAdaptiveQuarantine(ipAddress: string, reason: string): Promise<{ success: boolean; message: string }> {
  return readJson<{ success: boolean; message: string }>('/api/response/release', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ip_address: ipAddress, reason })
  });
}

// ============================================================
// 3. BEHAVIOURAL BASELINE LEARNING APIS
// ============================================================

export async function fetchBehavioralBaseline(): Promise<BehavioralBaselineProfile> {
  return readJson<BehavioralBaselineProfile>('/api/behavioral/baseline');
}

export async function recalibrateBehavioralBaseline(): Promise<{ success: boolean; message: string; recalibrated_at: string }> {
  return readJson<{ success: boolean; message: string; recalibrated_at: string }>('/api/behavioral/recalibrate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' }
  });
}

// ============================================================
// 4. TAMPER-EVIDENT FORENSIC LOGS APIS
// ============================================================

export async function fetchForensicChain(): Promise<ForensicChainSummary> {
  return readJson<ForensicChainSummary>('/api/forensics/chain');
}

export async function verifyForensicIntegrity(): Promise<{ success: boolean; verification: ForensicVerificationResult }> {
  return readJson<{ success: boolean; verification: ForensicVerificationResult }>('/api/forensics/verify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' }
  });
}

export async function simulateForensicTamper(): Promise<{
  simulation_status: string;
  tampered_index: number;
  tampered_field: string;
  detection_result: ForensicVerificationResult;
  message: string;
}> {
  return readJson('/api/forensics/tamper-test', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' }
  });
}

// ============================================================
// 5. ML MODEL DRIFT DETECTION APIS
// ============================================================

export async function fetchModelDriftStatus(): Promise<ModelDriftStatus> {
  return readJson<ModelDriftStatus>('/api/drift/status');
}

export async function triggerModelRetraining(): Promise<{ success: boolean; message: string; retrained_at: string; approved_by: string; new_drift_psi: number }> {
  return readJson('/api/drift/retrain', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' }
  });
}

// ============================================================
// 6. ATTACK RELATIONSHIP GRAPH APIS
// ============================================================

export async function fetchAttackGraphTopology(severity: string = 'ALL'): Promise<AttackGraphTopology> {
  return readJson<AttackGraphTopology>(`/api/graph/topology?severity=${encodeURIComponent(severity)}`);
}

export async function fetchGraphNodeDetails(nodeId: string): Promise<NodeIncidentDetail> {
  return readJson<NodeIncidentDetail>(`/api/graph/node/${encodeURIComponent(nodeId)}`);
}

// ============================================================
// 7. AUTOMATED SECURITY EVALUATION LAB APIS
// ============================================================

export async function fetchLatestEvaluation(): Promise<SecurityEvaluationReport> {
  return readJson<SecurityEvaluationReport>('/api/evaluation/latest');
}

export async function runSecurityEvaluation(datasetName?: string): Promise<SecurityEvaluationReport> {
  return readJson<SecurityEvaluationReport>('/api/evaluation/run', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ dataset_name: datasetName || 'Standard OWASP & Benign Baseline Suite' })
  });
}

// ============================================================
// 8. ML-TO-RULE DISTILLATION APIS
// ============================================================

export async function fetchDistillationStatus(): Promise<{ success: boolean; status: DistillationStatusData }> {
  return readJson<{ success: boolean; status: DistillationStatusData }>('/api/distillation/status');
}

export async function fetchDistilledCandidates(category?: string, status?: string): Promise<{ success: boolean; total: number; candidates: DistilledRule[] }> {
  const params = new URLSearchParams();
  if (category) params.append('category', category);
  if (status) params.append('status', status);
  const qs = params.toString() ? `?${params.toString()}` : '';
  return readJson<{ success: boolean; total: number; candidates: DistilledRule[] }>(`/api/distillation/candidates${qs}`);
}

export async function generateDistilledCandidates(): Promise<{ success: boolean; message: string; generated_count: number; new_candidates: DistilledRule[]; total_candidates: number }> {
  return readJson<{ success: boolean; message: string; generated_count: number; new_candidates: DistilledRule[]; total_candidates: number }>('/api/distillation/generate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' }
  });
}

export async function validateDistilledRules(candidateId?: string): Promise<{ success: boolean; message: string; results: any[] }> {
  return readJson<{ success: boolean; message: string; results: any[] }>('/api/distillation/validate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(candidateId ? { candidate_id: candidateId } : {})
  });
}

export async function approveDistilledRule(candidateId: string, activate: boolean = false): Promise<{ success: boolean; message: string; rule: DistilledRule }> {
  return readJson<{ success: boolean; message: string; rule: DistilledRule }>('/api/distillation/approve', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ candidate_id: candidateId, activate })
  });
}

export async function rejectDistilledRule(candidateId: string, reason?: string): Promise<{ success: boolean; message: string; rule: DistilledRule }> {
  return readJson<{ success: boolean; message: string; rule: DistilledRule }>('/api/distillation/reject', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ candidate_id: candidateId, reason: reason || 'Analyst rejected candidate rule' })
  });
}

export async function deactivateDistilledRule(ruleId: string): Promise<{ success: boolean; message: string; rule: DistilledRule }> {
  return readJson<{ success: boolean; message: string; rule: DistilledRule }>('/api/distillation/deactivate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ rule_id: ruleId })
  });
}

// ============================================================
// GRAPH-BASED MULTI-STAGE ATTACK RECONSTRUCTION API
// ============================================================

import type { ReconstructionData, ReconstructionCampaign, ReconstructionSummary } from '../types/security';

export async function fetchReconstructionData(
  severity: string = 'ALL',
  minConfidence: number = 0.35,
  campaign?: string
): Promise<ReconstructionData> {
  const params = new URLSearchParams();
  if (severity && severity !== 'ALL') params.append('severity', severity);
  if (minConfidence !== undefined) params.append('min_confidence', String(minConfidence));
  if (campaign && campaign !== 'ALL') params.append('campaign', campaign);
  const q = params.toString() ? `?${params.toString()}` : '';

  try {
    return await readJson<ReconstructionData>(`/api/attack-reconstruction/reconstruct${q}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ severity, min_confidence: minConfidence })
    });
  } catch (_err) {
    // Graceful fallback for read-only VIEWER roles or read endpoints
    const [graphRes, campRes, timeRes] = await Promise.all([
      readJson<{ success: boolean; graph: any; summary: any }>(`/api/attack-reconstruction/graph${q}`),
      readJson<{ success: boolean; campaigns: any[] }>(`/api/attack-reconstruction/campaigns${q}`),
      readJson<{ success: boolean; timeline: any[] }>(`/api/attack-reconstruction/timeline${q}`)
    ]);
    return {
      success: true,
      summary: graphRes.summary,
      campaigns: campRes.campaigns,
      graph: graphRes.graph,
      timeline: timeRes.timeline,
      events: []
    };
  }
}

export async function fetchReconstructionCampaigns(
  severity: string = 'ALL',
  minConfidence: number = 0.35
): Promise<{ success: boolean; total: number; campaigns: ReconstructionCampaign[] }> {
  const params = new URLSearchParams();
  if (severity && severity !== 'ALL') params.append('severity', severity);
  if (minConfidence !== undefined) params.append('min_confidence', String(minConfidence));
  const q = params.toString() ? `?${params.toString()}` : '';
  return readJson<{ success: boolean; total: number; campaigns: ReconstructionCampaign[] }>(`/api/attack-reconstruction/campaigns${q}`);
}

export async function fetchReconstructionSummary(): Promise<{ success: boolean; summary: ReconstructionSummary }> {
  return readJson<{ success: boolean; summary: ReconstructionSummary }>('/api/attack-reconstruction/summary');
}





