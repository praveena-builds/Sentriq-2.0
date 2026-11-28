import React, { useState, useEffect } from 'react';
import {
  Brain,
  ShieldAlert,
  Sliders,
  CheckCircle2,
  AlertTriangle,
  ArrowRight,
  Sparkles,
  Info,
  ChevronRight,
  Search,
  Activity,
  Layers,
  Terminal
} from 'lucide-react';
import { ExplainableAiData, FeatureContribution, UserRole } from '../../types/security';
import { explainSecurityRequest } from '../../services/liveApi';

interface ExplainableAiViewProps {
  userRole: UserRole;
}

export const ExplainableAiView: React.FC<ExplainableAiViewProps> = ({ userRole }) => {
  const [testPayload, setTestPayload] = useState({
    url: "/login?id=1' UNION SELECT username, password FROM users --",
    method: 'POST',
    sourceIp: '198.51.100.42',
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0',
    body: "user=admin' OR 1=1--"
  });

  const [isLoading, setIsLoading] = useState(false);
  const [xaiData, setXaiData] = useState<ExplainableAiData | null>(null);
  const [activeTab, setActiveTab] = useState<'SHAP' | 'RULES' | 'NARRATIVE'>('SHAP');

  const handleRunExplanation = async () => {
    setIsLoading(true);
    try {
      const res = await explainSecurityRequest({
        url: testPayload.url,
        method: testPayload.method,
        source_ip: testPayload.sourceIp,
        user_agent: testPayload.userAgent,
        body: testPayload.body
      });
      setXaiData(res.explanation);
    } catch (err) {
      console.error('Failed to run XAI explanation:', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    void handleRunExplanation();
  }, []);

  return (
    <div className="p-8 space-y-8 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-cyan-500/10 pb-6">
        <div>
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/20 text-cyan-400">
              <Brain className="w-6 h-6 animate-pulse" />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-3">
                Explainable AI (XAI / SHAP) Center
                <span className="text-xs px-2.5 py-0.5 rounded-full border border-cyan-500/30 bg-cyan-950/50 text-cyan-300 font-mono">
                  ISO-22989 XAI COMPLIANT
                </span>
              </h1>
              <p className="text-sm text-slate-400 mt-1">
                Model-agnostic SHAP attribution decomposition and plain-English narrative reasoning for Isolation Forest predictions.
              </p>
            </div>
          </div>
        </div>

        <button
          onClick={handleRunExplanation}
          disabled={isLoading}
          className="flex items-center gap-2 px-5 py-2.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white font-medium shadow-[0_0_20px_rgba(34,211,238,0.2)] transition-all disabled:opacity-50 cursor-pointer"
        >
          <Sparkles className="w-4 h-4" />
          {isLoading ? 'Computing SHAP Values...' : 'Re-compute Explanations'}
        </button>
      </div>

      {/* Preset Explainer Form */}
      <div className="p-5 rounded-2xl bg-slate-900/60 border border-cyan-500/20 backdrop-blur-xl">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-cyan-400 mb-4 flex items-center gap-2">
          <Terminal className="w-4 h-4" />
          Request Payload Inspection Target
        </h2>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="text-xs font-mono text-slate-400 block mb-1">Target Endpoint / URL</label>
            <input
              type="text"
              value={testPayload.url}
              onChange={e => setTestPayload({ ...testPayload, url: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
            />
          </div>
          <div>
            <label className="text-xs font-mono text-slate-400 block mb-1">HTTP Method</label>
            <select
              value={testPayload.method}
              onChange={e => setTestPayload({ ...testPayload, method: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
            >
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="PUT">PUT</option>
              <option value="DELETE">DELETE</option>
            </select>
          </div>
          <div>
            <label className="text-xs font-mono text-slate-400 block mb-1">Payload Body</label>
            <input
              type="text"
              value={testPayload.body}
              onChange={e => setTestPayload({ ...testPayload, body: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
            />
          </div>
        </div>
      </div>

      {xaiData && (
        <div className="space-y-6">
          {/* Executive Summary Card */}
          <div className="p-6 rounded-2xl bg-gradient-to-r from-slate-900/90 via-slate-900/70 to-slate-950 border border-cyan-500/30 shadow-[0_4px_30px_rgba(0,0,0,0.3)]">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-6 pb-6 border-b border-slate-800">
              <div className="space-y-1">
                <span className="text-xs font-mono tracking-wider text-cyan-400 uppercase">Automated Reasoning Narrative</span>
                <p className="text-lg text-slate-100 font-medium leading-relaxed">
                  "{xaiData.narrative_explanation}"
                </p>
              </div>

              <div className="flex items-center gap-4 shrink-0">
                <div className="text-center px-4 py-2 rounded-xl bg-slate-950 border border-slate-800">
                  <span className="text-xs text-slate-400 block">Risk Score</span>
                  <span className={`text-2xl font-black ${xaiData.risk_score >= 80 ? 'text-red-400' : xaiData.risk_score >= 60 ? 'text-orange-400' : 'text-emerald-400'}`}>
                    {xaiData.risk_score}
                  </span>
                </div>
                <div className="text-center px-4 py-2 rounded-xl bg-slate-950 border border-slate-800">
                  <span className="text-xs text-slate-400 block">Severity</span>
                  <span className={`text-sm font-bold uppercase tracking-wider ${xaiData.severity === 'CRITICAL' ? 'text-red-400' : xaiData.severity === 'HIGH' ? 'text-orange-400' : 'text-emerald-400'}`}>
                    {xaiData.severity}
                  </span>
                </div>
                <div className="text-center px-4 py-2 rounded-xl bg-slate-950 border border-slate-800">
                  <span className="text-xs text-slate-400 block">XAI Engine</span>
                  <span className="text-xs font-mono text-cyan-300">
                    {xaiData.explainer_engine}
                  </span>
                </div>
              </div>
            </div>

            {/* Top Risk Contributors Badges */}
            <div className="pt-4 flex flex-wrap items-center gap-2">
              <span className="text-xs text-slate-400 font-medium">Top Anomaly Influencers:</span>
              {xaiData.top_risk_contributors.map((contrib, idx) => (
                <div
                  key={idx}
                  className="px-3 py-1 rounded-lg bg-red-950/40 border border-red-500/30 text-xs text-red-300 flex items-center gap-1.5"
                >
                  <AlertTriangle className="w-3.5 h-3.5 text-red-400" />
                  <span className="font-semibold">{contrib.label}</span>
                  <span className="font-mono text-red-400">+{contrib.shap_value} ({contrib.importance_pct}%)</span>
                </div>
              ))}
            </div>
          </div>

          {/* Tab Navigation */}
          <div className="flex border-b border-slate-800">
            <button
              onClick={() => setActiveTab('SHAP')}
              className={`px-5 py-3 text-sm font-medium border-b-2 transition-all cursor-pointer ${
                activeTab === 'SHAP'
                  ? 'border-cyan-400 text-cyan-300 bg-cyan-500/5'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              SHAP Feature Attributions ({xaiData.feature_contributions.length})
            </button>
            <button
              onClick={() => setActiveTab('RULES')}
              className={`px-5 py-3 text-sm font-medium border-b-2 transition-all cursor-pointer ${
                activeTab === 'RULES'
                  ? 'border-cyan-400 text-cyan-300 bg-cyan-500/5'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              Deterministic Rule Signatures ({xaiData.rule_explanations.length})
            </button>
          </div>

          {/* Tab 1: SHAP Waterfall Bars */}
          {activeTab === 'SHAP' && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-2 space-y-4">
                <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800">
                  <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300 mb-6 flex items-center justify-between">
                    <span>Feature-by-Feature SHAP Contribution Breakdown</span>
                    <span className="text-xs font-mono text-slate-500">Base Value: {xaiData.base_value}</span>
                  </h3>

                  <div className="space-y-4">
                    {xaiData.feature_contributions.map((c, i) => {
                      const isRisk = c.direction === 'RISK_INCREASING';
                      const barWidth = Math.min(100, Math.max(8, c.importance_pct * 2));
                      return (
                        <div key={i} className="group p-3 rounded-xl bg-slate-950/60 border border-slate-800/80 hover:border-cyan-500/30 transition-all">
                          <div className="flex items-center justify-between text-xs mb-1.5">
                            <span className="font-medium text-slate-200 flex items-center gap-2">
                              {c.label}
                              <span className="text-[11px] font-mono text-slate-500">({c.value} {c.unit})</span>
                            </span>
                            <div className="flex items-center gap-3">
                              <span className={`font-mono font-semibold ${isRisk ? 'text-red-400' : 'text-emerald-400'}`}>
                                {isRisk ? '+' : ''}{c.shap_value} SHAP
                              </span>
                              <span className="text-slate-500 font-mono text-[11px]">{c.importance_pct}%</span>
                            </div>
                          </div>

                          {/* Dual direction bar */}
                          <div className="h-2 w-full rounded-full bg-slate-800/80 overflow-hidden flex">
                            {isRisk ? (
                              <div
                                style={{ width: `${barWidth}%` }}
                                className="h-full rounded-full bg-gradient-to-r from-red-500 to-amber-500 shadow-[0_0_10px_rgba(239,68,68,0.4)]"
                              />
                            ) : (
                              <div
                                style={{ width: `${barWidth}%` }}
                                className="h-full rounded-full bg-gradient-to-r from-emerald-500 to-teal-400"
                              />
                            )}
                          </div>
                          <p className="text-[11px] text-slate-400 mt-1.5">{c.description}</p>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>

              {/* Explainer Reference Guide */}
              <div className="space-y-6">
                <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800">
                  <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300 mb-4 flex items-center gap-2">
                    <Info className="w-4 h-4 text-cyan-400" />
                    How SHAP Interpretation Works
                  </h3>
                  <div className="space-y-3 text-xs text-slate-400 leading-relaxed">
                    <p>
                      <strong className="text-slate-200">SHAP (SHapley Additive exPlanations)</strong> decomposes the Isolation Forest output into fair marginal contributions of each input attribute.
                    </p>
                    <div className="p-3 rounded-xl bg-red-950/20 border border-red-500/20 text-red-200">
                      <strong>Positive SHAP (+):</strong> Pushes the isolation score deeper into the anomaly domain, identifying characteristics atypical of legitimate traffic.
                    </div>
                    <div className="p-3 rounded-xl bg-emerald-950/20 border border-emerald-500/20 text-emerald-200">
                      <strong>Negative SHAP (-):</strong> Reinforces baseline conformity, pulling the anomaly score down towards normal behavior.
                    </div>
                  </div>
                </div>

                <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800">
                  <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300 mb-3">Model Calibration</h3>
                  <div className="space-y-2 text-xs">
                    <div className="flex justify-between py-1 border-b border-slate-800">
                      <span className="text-slate-400">ML Isolation Forest:</span>
                      <span className="text-slate-200 font-mono">{xaiData.is_anomaly ? 'Outlier Flagged' : 'Nominal'}</span>
                    </div>
                    <div className="flex justify-between py-1 border-b border-slate-800">
                      <span className="text-slate-400">Raw Anomaly Score:</span>
                      <span className="text-cyan-400 font-mono">{xaiData.ml_anomaly_score} / 100</span>
                    </div>
                    <div className="flex justify-between py-1 border-b border-slate-800">
                      <span className="text-slate-400">Model Structure:</span>
                      <span className="text-slate-200 font-mono">150 Isolation Trees</span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Tab 2: Rule-Based Explanations */}
          {activeTab === 'RULES' && (
            <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-4">
              <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300 mb-4 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-cyan-400" />
                Rule-Based Deterministic Signatures Triggered
              </h3>

              {xaiData.rule_explanations.length === 0 ? (
                <div className="p-8 text-center text-slate-400 bg-slate-950 rounded-xl border border-slate-800">
                  No deterministic heuristic signatures triggered for this request. Flagged solely through behavioral / ML feature divergence.
                </div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {xaiData.rule_explanations.map((rule, idx) => (
                    <div key={idx} className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-white text-sm">{rule.label}</span>
                        <span className="px-2 py-0.5 rounded text-[11px] font-bold bg-red-950/60 border border-red-500/40 text-red-300">
                          {rule.rule_severity}
                        </span>
                      </div>
                      <div className="text-xs font-mono text-cyan-400 bg-slate-900 px-2.5 py-1.5 rounded border border-slate-800 break-all">
                        Matched: {rule.matched_pattern}
                      </div>
                      <div className="flex items-center justify-between text-xs text-slate-400">
                        <span>Target: {rule.target_field}</span>
                        <span>Risk Weight: +{rule.weight}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
