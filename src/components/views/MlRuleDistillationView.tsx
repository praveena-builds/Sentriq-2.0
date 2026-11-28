import React, { useState, useEffect } from 'react';
import {
  Sparkles,
  ShieldCheck,
  ShieldAlert,
  Play,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  RotateCcw,
  Layers,
  Filter,
  SlidersHorizontal,
  ChevronRight,
  Info,
  Terminal,
  Activity,
  Zap,
  BarChart2,
  Lock,
  Unlock,
  AlertCircle
} from 'lucide-react';
import {
  DistilledRule,
  DistillationStatusData,
  UserRole
} from '../../types/security';
import {
  fetchDistillationStatus,
  fetchDistilledCandidates,
  generateDistilledCandidates,
  validateDistilledRules,
  approveDistilledRule,
  rejectDistilledRule,
  deactivateDistilledRule
} from '../../services/liveApi';

interface MlRuleDistillationViewProps {
  userRole: UserRole;
}

export const MlRuleDistillationView: React.FC<MlRuleDistillationViewProps> = ({ userRole }) => {
  const isAdmin = userRole === 'ADMIN';

  const [statusData, setStatusData] = useState<DistillationStatusData | null>(null);
  const [candidates, setCandidates] = useState<DistilledRule[]>([]);
  const [isLoading, setIsLoading] = useState(false);
  const [isGenerating, setIsGenerating] = useState(false);
  const [isValidating, setIsValidating] = useState(false);
  const [activeTab, setActiveTab] = useState<'ALL' | 'CANDIDATE' | 'VALIDATED' | 'APPROVED' | 'ACTIVE' | 'REJECTED'>('ALL');
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');
  const [actionFeedback, setActionFeedback] = useState<{ message: string; type: 'success' | 'error' } | null>(null);

  const loadData = async () => {
    setIsLoading(true);
    try {
      const [statusRes, candidatesRes] = await Promise.all([
        fetchDistillationStatus(),
        fetchDistilledCandidates()
      ]);
      if (statusRes.success) setStatusData(statusRes.status);
      if (candidatesRes.success) setCandidates(candidatesRes.candidates);
    } catch (err) {
      console.error('Failed to load distillation data:', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  const showFeedback = (message: string, type: 'success' | 'error' = 'success') => {
    setActionFeedback({ message, type });
    setTimeout(() => setActionFeedback(null), 5000);
  };

  // 1. Generate Candidates
  const handleGenerate = async () => {
    if (!isAdmin) {
      showFeedback('Unauthorized: Administrator privileges required to generate rules', 'error');
      return;
    }
    setIsGenerating(true);
    try {
      const res = await generateDistilledCandidates();
      if (res.success) {
        showFeedback(res.message);
        await loadData();
      } else {
        showFeedback('Candidate generation failed', 'error');
      }
    } catch (err: any) {
      showFeedback(`Generation error: ${err.message || err}`, 'error');
    } finally {
      setIsGenerating(false);
    }
  };

  // 2. Validate All or Specific Rule
  const handleValidate = async (candidateId?: string) => {
    setIsValidating(true);
    try {
      const res = await validateDistilledRules(candidateId);
      if (res.success) {
        showFeedback(res.message);
        await loadData();
      } else {
        showFeedback('Validation failed', 'error');
      }
    } catch (err: any) {
      showFeedback(`Validation error: ${err.message || err}`, 'error');
    } finally {
      setIsValidating(false);
    }
  };

  // 3. Approve Rule
  const handleApprove = async (candidateId: string, activate: boolean) => {
    if (!isAdmin) {
      showFeedback('Unauthorized: Administrator role required to approve rules', 'error');
      return;
    }
    try {
      const res = await approveDistilledRule(candidateId, activate);
      if (res.success) {
        showFeedback(res.message);
        await loadData();
      }
    } catch (err: any) {
      showFeedback(`Approval error: ${err.message || err}`, 'error');
    }
  };

  // 4. Reject Rule
  const handleReject = async (candidateId: string) => {
    if (!isAdmin) {
      showFeedback('Unauthorized: Administrator role required to reject rules', 'error');
      return;
    }
    const reason = window.prompt('Please provide a reason for rejecting this candidate rule:', 'Does not meet production specificity criteria.');
    if (reason === null) return;
    try {
      const res = await rejectDistilledRule(candidateId, reason);
      if (res.success) {
        showFeedback(res.message);
        await loadData();
      }
    } catch (err: any) {
      showFeedback(`Rejection error: ${err.message || err}`, 'error');
    }
  };

  // 5. Deactivate Rule
  const handleDeactivate = async (ruleId: string) => {
    if (!isAdmin) {
      showFeedback('Unauthorized: Administrator role required to deactivate rules', 'error');
      return;
    }
    try {
      const res = await deactivateDistilledRule(ruleId);
      if (res.success) {
        showFeedback(res.message);
        await loadData();
      }
    } catch (err: any) {
      showFeedback(`Deactivation error: ${err.message || err}`, 'error');
    }
  };

  // Filter candidates
  const filteredCandidates = candidates.filter(r => {
    const matchesTab =
      activeTab === 'ALL'
        ? true
        : activeTab === 'ACTIVE'
        ? r.is_active
        : r.status === activeTab;
    const matchesCat =
      selectedCategory === 'ALL' || r.attack_type === selectedCategory;
    return matchesTab && matchesCat;
  });

  return (
    <div className="p-8 space-y-8 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-cyan-500/10 pb-6">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-violet-500/10 border border-violet-500/20 text-violet-400">
            <Sparkles className="w-6 h-6 animate-pulse" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-3">
              ML-to-Rule Distillation Centre
              <span className="text-xs px-2.5 py-0.5 rounded-full border border-violet-500/30 bg-violet-950/50 text-violet-300 font-mono">
                SURROGATE CART INTERPRETER
              </span>
            </h1>
            <p className="text-sm text-slate-400 mt-1">
              Translates unsupervised Isolation Forest anomaly clusters into human-understandable, deterministic IF-THEN rules with empirical validation.
            </p>
          </div>
        </div>

        {/* Action Controls */}
        <div className="flex items-center gap-3">
          <button
            onClick={() => handleValidate()}
            disabled={isValidating}
            className="flex items-center gap-2 px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-200 text-xs font-medium transition-all cursor-pointer disabled:opacity-50"
          >
            <ShieldCheck className={`w-4 h-4 text-cyan-400 ${isValidating ? 'animate-spin' : ''}`} />
            {isValidating ? 'Validating Candidates...' : 'Validate All Rules'}
          </button>

          {isAdmin && (
            <button
              onClick={handleGenerate}
              disabled={isGenerating}
              className="flex items-center gap-2 px-4 py-2 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-white text-xs font-medium transition-all shadow-[0_0_15px_rgba(139,92,246,0.2)] cursor-pointer disabled:opacity-50"
            >
              <Play className={`w-4 h-4 ${isGenerating ? 'animate-spin' : ''}`} />
              {isGenerating ? 'Distilling Surrogate Trees...' : 'Generate Candidates'}
            </button>
          )}
        </div>
      </div>

      {/* Action Feedback Banner */}
      {actionFeedback && (
        <div
          className={`p-4 rounded-xl text-sm font-medium border flex items-center justify-between ${
            actionFeedback.type === 'success'
              ? 'bg-emerald-950/50 border-emerald-500/40 text-emerald-300'
              : 'bg-rose-950/50 border-rose-500/40 text-rose-300'
          }`}
        >
          <div className="flex items-center gap-2">
            {actionFeedback.type === 'success' ? (
              <CheckCircle2 className="w-4 h-4" />
            ) : (
              <AlertCircle className="w-4 h-4" />
            )}
            <span>{actionFeedback.message}</span>
          </div>
          <button
            onClick={() => setActionFeedback(null)}
            className="text-xs hover:underline cursor-pointer opacity-80"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Stats Summary Deck */}
      {statusData && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
          <div className="p-4 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-1">
            <span className="text-xs font-mono text-slate-400 uppercase">Total Candidates</span>
            <div className="text-2xl font-bold text-white font-mono">{statusData.total_candidates}</div>
            <span className="text-[11px] text-slate-500">Extracted from ML</span>
          </div>

          <div className="p-4 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-1">
            <span className="text-xs font-mono text-cyan-400 uppercase">Validated Rules</span>
            <div className="text-2xl font-bold text-cyan-300 font-mono">{statusData.validated_count}</div>
            <span className="text-[11px] text-slate-500">Benchmark Tested</span>
          </div>

          <div className="p-4 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-1">
            <span className="text-xs font-mono text-amber-400 uppercase">Admin Approved</span>
            <div className="text-2xl font-bold text-amber-300 font-mono">{statusData.approved_count}</div>
            <span className="text-[11px] text-slate-500">Signed by SecOps</span>
          </div>

          <div className="p-4 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-1">
            <span className="text-xs font-mono text-emerald-400 uppercase">Active in Engine</span>
            <div className="text-2xl font-bold text-emerald-300 font-mono">{statusData.active_count}</div>
            <span className="text-[11px] text-slate-500">Live RuleEngine Guard</span>
          </div>

          <div className="p-4 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-1">
            <span className="text-xs font-mono text-violet-400 uppercase">Average ML Fidelity</span>
            <div className="text-2xl font-bold text-violet-300 font-mono">{statusData.average_fidelity}%</div>
            <span className="text-[11px] text-slate-500">Tree vs IF Agreement</span>
          </div>
        </div>
      )}

      {/* Attack Category Telemetry & Support Matrix */}
      {statusData && (
        <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Layers className="w-5 h-5 text-violet-400" />
              <h3 className="text-base font-bold text-white">10 Attack Categories Distillation Coverage Matrix</h3>
            </div>
            <span className="text-xs font-mono text-slate-400">
              Evaluated across 15 HTTP telemetry features
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-3">
            {statusData.supported_categories.map((cat, idx) => {
              const isHigh = cat.support_level === 'HIGH_CONFIDENCE';
              const isMod = cat.support_level === 'MODERATE_CONFIDENCE';
              return (
                <div
                  key={idx}
                  className={`p-3 rounded-xl border text-xs space-y-2 transition-all ${
                    isHigh
                      ? 'bg-slate-950/60 border-emerald-500/30'
                      : isMod
                      ? 'bg-slate-950/60 border-amber-500/30'
                      : 'bg-slate-950/60 border-slate-800 opacity-70'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-white truncate">{cat.category}</span>
                    <span
                      className={`text-[9px] px-1.5 py-0.5 rounded font-mono ${
                        isHigh
                          ? 'bg-emerald-950 text-emerald-400 border border-emerald-500/20'
                          : isMod
                          ? 'bg-amber-950 text-amber-400 border border-amber-500/20'
                          : 'bg-slate-800 text-slate-400'
                      }`}
                    >
                      {cat.support_level.replace('_CONFIDENCE', '')}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400 line-clamp-2">
                    {cat.description}
                  </p>
                  <div className="flex items-center justify-between pt-1 border-t border-slate-800 text-[10px] font-mono text-slate-400">
                    <span>Rules: {cat.rule_count}</span>
                    <span className="text-cyan-400">{cat.features_used[0] || 'telemetry'}</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Filter Tabs & Category Selector */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        {/* Status Tabs */}
        <div className="flex flex-wrap gap-1 p-1 bg-slate-900 border border-slate-800 rounded-xl">
          {(['ALL', 'CANDIDATE', 'VALIDATED', 'APPROVED', 'ACTIVE', 'REJECTED'] as const).map(tab => (
            <button
              key={tab}
              onClick={() => setActiveTab(tab)}
              className={`px-3 py-1.5 rounded-lg text-xs font-mono font-medium transition-all cursor-pointer ${
                activeTab === tab
                  ? 'bg-violet-600 text-white shadow'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab}
            </button>
          ))}
        </div>

        {/* Category Filter */}
        <div className="flex items-center gap-2">
          <Filter className="w-4 h-4 text-slate-400" />
          <select
            value={selectedCategory}
            onChange={e => setSelectedCategory(e.target.value)}
            className="px-3 py-1.5 rounded-xl bg-slate-900 border border-slate-800 text-slate-300 text-xs font-mono focus:outline-none focus:border-violet-500 cursor-pointer"
          >
            <option value="ALL">All Attack Categories</option>
            {statusData?.supported_categories.map((c, i) => (
              <option key={i} value={c.category}>{c.category}</option>
            ))}
          </select>
        </div>
      </div>

      {/* Candidate Rules List */}
      <div className="space-y-4">
        {isLoading && (
          <div className="p-8 text-center text-slate-400 font-mono text-sm">
            Loading ML-distilled candidate rules...
          </div>
        )}

        {!isLoading && filteredCandidates.length === 0 && (
          <div className="p-12 text-center rounded-2xl bg-slate-900/40 border border-slate-800 space-y-3">
            <Info className="w-8 h-8 text-slate-500 mx-auto" />
            <h4 className="text-base font-bold text-white">No Distilled Rules Found</h4>
            <p className="text-xs text-slate-400 max-w-md mx-auto">
              No candidate rules match the selected filter. Click &ldquo;Generate Candidates&rdquo; to analyze recent ML model detections and synthesize new candidate rules.
            </p>
          </div>
        )}

        {filteredCandidates.map(rule => {
          const isRuleActive = rule.is_active;
          const isApproved = rule.status === 'APPROVED' || rule.status === 'ACTIVE';
          const isValidated = Boolean(rule.validation_metrics);
          const metrics = rule.validation_metrics;

          return (
            <div
              key={rule.id}
              className={`p-6 rounded-2xl border transition-all space-y-4 ${
                isRuleActive
                  ? 'bg-slate-900/80 border-emerald-500/40 shadow-[0_0_20px_rgba(16,185,129,0.05)]'
                  : rule.status === 'REJECTED'
                  ? 'bg-slate-900/40 border-rose-500/20 opacity-70'
                  : 'bg-slate-900/60 border-slate-800 hover:border-violet-500/30'
              }`}
            >
              {/* Rule Card Top Row */}
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex items-center gap-2.5">
                    <span className="text-xs font-mono text-cyan-400 font-bold bg-cyan-950/60 px-2.5 py-0.5 rounded border border-cyan-500/20">
                      {rule.id}
                    </span>
                    <h3 className="text-base font-bold text-white">{rule.name}</h3>
                    <span className="text-[10px] px-2 py-0.5 rounded font-mono bg-violet-950 text-violet-300 border border-violet-500/20">
                      ML-DISTILLED
                    </span>
                  </div>
                  <div className="flex items-center gap-2 text-xs text-slate-400">
                    <span className="font-semibold text-slate-300">Category:</span>
                    <span className="text-cyan-300">{rule.attack_type}</span>
                    <span>•</span>
                    <span className="font-semibold text-slate-300">Target:</span>
                    <span className="font-mono text-slate-400">{rule.target_field}</span>
                    <span>•</span>
                    <span className="font-semibold text-slate-300">Severity:</span>
                    <span
                      className={`font-bold ${
                        rule.severity === 'CRITICAL'
                          ? 'text-rose-400'
                          : rule.severity === 'HIGH'
                          ? 'text-orange-400'
                          : 'text-amber-400'
                      }`}
                    >
                      {rule.severity} (Weight: {rule.risk_weight})
                    </span>
                  </div>
                </div>

                {/* Status Badges */}
                <div className="flex items-center gap-2">
                  <span
                    className={`text-xs px-2.5 py-1 rounded-full font-mono font-semibold border ${
                      isRuleActive
                        ? 'bg-emerald-950 text-emerald-300 border-emerald-500/40'
                        : rule.status === 'APPROVED'
                        ? 'bg-cyan-950 text-cyan-300 border-cyan-500/40'
                        : rule.status === 'VALIDATED'
                        ? 'bg-blue-950 text-blue-300 border-blue-500/40'
                        : rule.status === 'REJECTED'
                        ? 'bg-rose-950 text-rose-300 border-rose-500/40'
                        : 'bg-slate-800 text-slate-300 border-slate-700'
                    }`}
                  >
                    STATUS: {rule.status}
                  </span>

                  {isRuleActive && (
                    <span className="flex items-center gap-1 text-xs px-2.5 py-1 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 font-mono">
                      <Zap className="w-3.5 h-3.5 text-emerald-400" />
                      LIVE ACTIVE
                    </span>
                  )}
                </div>
              </div>

              {/* Distilled IF-THEN Rule Syntax Display */}
              <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800 font-mono text-xs text-slate-200 space-y-1">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider font-semibold">
                  Synthesized Rule Conditions (Interpretable Surrogate Representation)
                </div>
                <div className="text-violet-300 font-bold break-all">
                  {rule.rule_syntax}
                </div>
                {rule.conditions && rule.conditions.length > 0 && (
                  <div className="flex flex-wrap gap-2 pt-1.5">
                    {rule.conditions.map((cond, ci) => (
                      <span
                        key={ci}
                        className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-[11px] text-slate-300 font-mono"
                      >
                        {cond.feature} <span className="text-violet-400">{cond.operator}</span> {cond.threshold} {cond.unit || ''}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              {/* Empirical Validation & Telemetry Matrix */}
              <div className="grid grid-cols-2 md:grid-cols-6 gap-3 text-xs font-mono">
                <div className="p-2.5 rounded-xl bg-slate-950/50 border border-slate-800/80">
                  <span className="text-slate-500 text-[10px] block">CONFIDENCE</span>
                  <span className="text-white font-bold text-sm">{rule.confidence}%</span>
                  <span className="text-[10px] text-slate-500 block">N={rule.supporting_samples}</span>
                </div>

                <div className="p-2.5 rounded-xl bg-slate-950/50 border border-slate-800/80">
                  <span className="text-slate-500 text-[10px] block">ML FIDELITY</span>
                  <span className="text-violet-300 font-bold text-sm">{rule.surrogate_fidelity}%</span>
                  <span className="text-[10px] text-slate-500 block">IF Model Agreement</span>
                </div>

                <div className="p-2.5 rounded-xl bg-slate-950/50 border border-slate-800/80">
                  <span className="text-slate-500 text-[10px] block">PRECISION</span>
                  <span className={`font-bold text-sm ${metrics ? 'text-emerald-400' : 'text-slate-500'}`}>
                    {metrics ? `${metrics.precision}%` : 'Pending'}
                  </span>
                  <span className="text-[10px] text-slate-500 block">{metrics ? `TP: ${metrics.true_positives || 0}` : 'Unvalidated'}</span>
                </div>

                <div className="p-2.5 rounded-xl bg-slate-950/50 border border-slate-800/80">
                  <span className="text-slate-500 text-[10px] block">RECALL</span>
                  <span className={`font-bold text-sm ${metrics ? 'text-cyan-400' : 'text-slate-500'}`}>
                    {metrics ? `${metrics.recall}%` : 'Pending'}
                  </span>
                  <span className="text-[10px] text-slate-500 block">{metrics ? `FN: ${metrics.false_negatives || 0}` : 'Unvalidated'}</span>
                </div>

                <div className="p-2.5 rounded-xl bg-slate-950/50 border border-slate-800/80">
                  <span className="text-slate-500 text-[10px] block">FALSE POSITIVE RATE</span>
                  <span
                    className={`font-bold text-sm ${
                      metrics
                        ? metrics.false_positive_rate <= 2.0
                          ? 'text-emerald-400'
                          : 'text-rose-400'
                        : 'text-slate-500'
                    }`}
                  >
                    {metrics ? `${metrics.false_positive_rate}%` : 'Pending'}
                  </span>
                  <span className="text-[10px] text-slate-500 block">{metrics ? `FP: ${metrics.false_positives || 0}` : 'Unvalidated'}</span>
                </div>

                <div className="p-2.5 rounded-xl bg-slate-950/50 border border-slate-800/80">
                  <span className="text-slate-500 text-[10px] block">VERDICT</span>
                  <span
                    className={`font-bold text-xs truncate block ${
                      metrics?.verdict === 'VALIDATED_HIGH_ACCURACY'
                        ? 'text-emerald-300'
                        : metrics?.verdict === 'REJECTED_HIGH_FPR'
                        ? 'text-rose-400'
                        : 'text-amber-400'
                    }`}
                  >
                    {metrics ? metrics.verdict.replace('_HIGH_ACCURACY', '') : 'UNTESTED'}
                  </span>
                  <span className="text-[10px] text-slate-500 block">{metrics ? `N=${metrics.sample_size}` : 'Requires Run'}</span>
                </div>
              </div>

              {/* Rejection / Approval Details */}
              {rule.rejection_reason && (
                <div className="p-3 rounded-xl bg-rose-950/30 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
                  <span><strong>Rejection Justification:</strong> {rule.rejection_reason}</span>
                </div>
              )}

              {rule.approved_by && (
                <div className="text-xs text-slate-400 font-mono flex items-center gap-2">
                  <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Approved by <strong>{rule.approved_by}</strong> on {rule.approved_at || 'Recently'}</span>
                </div>
              )}

              {/* Actions Footer */}
              <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-slate-800">
                <div className="text-[11px] text-slate-500 font-mono">
                  Created: {rule.created_at}
                </div>

                <div className="flex items-center gap-2">
                  {/* Validate Single */}
                  <button
                    onClick={() => handleValidate(rule.id)}
                    className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium transition-all cursor-pointer flex items-center gap-1.5"
                  >
                    <BarChart2 className="w-3.5 h-3.5 text-cyan-400" />
                    Validate Rule
                  </button>

                  {/* Admin Actions */}
                  {isAdmin && (
                    <>
                      {/* Approve & Deploy Button */}
                      {!isApproved && (
                        <button
                          onClick={() => handleApprove(rule.id, true)}
                          disabled={!isValidated || metrics?.verdict === 'REJECTED_HIGH_FPR'}
                          className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium transition-all cursor-pointer flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed shadow-[0_0_10px_rgba(16,185,129,0.2)]"
                          title={!isValidated ? 'Run validation first' : 'Approve and activate in RuleEngine'}
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Approve &amp; Activate
                        </button>
                      )}

                      {/* Approve only (Inactive) */}
                      {!isApproved && (
                        <button
                          onClick={() => handleApprove(rule.id, false)}
                          disabled={!isValidated || metrics?.verdict === 'REJECTED_HIGH_FPR'}
                          className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 text-xs font-medium transition-all cursor-pointer flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed"
                        >
                          Approve (Keep Inactive)
                        </button>
                      )}

                      {/* Toggle Active / Deactivate */}
                      {isApproved && isRuleActive && (
                        <button
                          onClick={() => handleDeactivate(rule.id)}
                          className="px-3 py-1.5 rounded-lg bg-amber-950/80 hover:bg-amber-900 border border-amber-500/40 text-amber-300 text-xs font-medium transition-all cursor-pointer flex items-center gap-1.5"
                        >
                          <Lock className="w-3.5 h-3.5" />
                          Deactivate / Rollback
                        </button>
                      )}

                      {isApproved && !isRuleActive && (
                        <button
                          onClick={() => handleApprove(rule.id, true)}
                          className="px-3 py-1.5 rounded-lg bg-emerald-950/80 hover:bg-emerald-900 border border-emerald-500/40 text-emerald-300 text-xs font-medium transition-all cursor-pointer flex items-center gap-1.5"
                        >
                          <Unlock className="w-3.5 h-3.5" />
                          Reactivate Rule
                        </button>
                      )}

                      {/* Reject */}
                      {rule.status !== 'REJECTED' && (
                        <button
                          onClick={() => handleReject(rule.id)}
                          className="px-3 py-1.5 rounded-lg bg-rose-950/60 hover:bg-rose-900 border border-rose-500/30 text-rose-300 text-xs font-medium transition-all cursor-pointer flex items-center gap-1.5"
                        >
                          <XCircle className="w-3.5 h-3.5" />
                          Reject
                        </button>
                      )}
                    </>
                  )}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
