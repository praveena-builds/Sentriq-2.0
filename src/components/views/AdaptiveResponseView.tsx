import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  Sliders,
  CheckCircle2,
  AlertTriangle,
  Ban,
  Activity,
  History,
  Unlock,
  Eye,
  FileCheck,
  RefreshCw,
  Search,
  Check,
  Clock,
  Layers
} from 'lucide-react';
import { AdaptiveResponseAction, AdaptivePolicies, UserRole } from '../../types/security';
import {
  fetchAdaptiveActions,
  fetchAdaptivePolicies,
  updateAdaptivePolicies,
  reviewAdaptiveIncident,
  releaseAdaptiveQuarantine
} from '../../services/liveApi';

interface AdaptiveResponseViewProps {
  userRole: UserRole;
}

export const AdaptiveResponseView: React.FC<AdaptiveResponseViewProps> = ({ userRole }) => {
  const [actions, setActions] = useState<AdaptiveResponseAction[]>([]);
  const [policies, setPolicies] = useState<AdaptivePolicies | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedReviewAction, setSelectedReviewAction] = useState<AdaptiveResponseAction | null>(null);
  const [reviewDisposition, setReviewDisposition] = useState('CONFIRMED_MALICIOUS');
  const [reviewNotes, setReviewNotes] = useState('');
  const [releaseIpInput, setReleaseIpInput] = useState('');
  const [releaseReason, setReleaseReason] = useState('Administrative verification and pardon');
  const [showReleaseModal, setShowReleaseModal] = useState(false);
  const [feedbackMsg, setFeedbackMsg] = useState<{ text: string; type: 'success' | 'error' } | null>(null);

  const loadData = async () => {
    setIsLoading(true);
    try {
      const [actionsRes, policiesRes] = await Promise.all([
        fetchAdaptiveActions(50),
        fetchAdaptivePolicies()
      ]);
      setActions(actionsRes.actions || []);
      setPolicies(policiesRes.policies);
    } catch (err) {
      console.error('Failed to load adaptive response data:', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
    const interval = setInterval(loadData, 5000);
    return () => clearInterval(interval);
  }, []);

  const handleSavePolicies = async () => {
    if (!policies) return;
    try {
      await updateAdaptivePolicies(policies);
      setFeedbackMsg({ text: 'Adaptive defense policies successfully updated.', type: 'success' });
      setTimeout(() => setFeedbackMsg(null), 4000);
    } catch (err) {
      setFeedbackMsg({ text: 'Failed to update policies. Requires ADMIN privileges.', type: 'error' });
      setTimeout(() => setFeedbackMsg(null), 4000);
    }
  };

  const handleReviewSubmit = async () => {
    if (!selectedReviewAction) return;
    try {
      await reviewAdaptiveIncident(selectedReviewAction.id, reviewDisposition, reviewNotes);
      setSelectedReviewAction(null);
      setReviewNotes('');
      setFeedbackMsg({ text: `Incident #${selectedReviewAction.id} reviewed successfully.`, type: 'success' });
      setTimeout(() => setFeedbackMsg(null), 4000);
      void loadData();
    } catch (err) {
      setFeedbackMsg({ text: 'Failed to submit incident review.', type: 'error' });
      setTimeout(() => setFeedbackMsg(null), 4000);
    }
  };

  const handleReleaseQuarantine = async () => {
    if (!releaseIpInput.trim()) return;
    try {
      await releaseAdaptiveQuarantine(releaseIpInput.trim(), releaseReason);
      setShowReleaseModal(false);
      setReleaseIpInput('');
      setFeedbackMsg({ text: `Host ${releaseIpInput} successfully released from quarantine.`, type: 'success' });
      setTimeout(() => setFeedbackMsg(null), 4000);
      void loadData();
    } catch (err) {
      setFeedbackMsg({ text: 'Failed to release host. Requires ADMIN privileges.', type: 'error' });
      setTimeout(() => setFeedbackMsg(null), 4000);
    }
  };

  const filteredActions = actions.filter(a =>
    a.source_ip.toLowerCase().includes(searchQuery.toLowerCase()) ||
    a.action_taken.toLowerCase().includes(searchQuery.toLowerCase()) ||
    a.attack_type.toLowerCase().includes(searchQuery.toLowerCase()) ||
    a.reason.toLowerCase().includes(searchQuery.toLowerCase())
  );

  return (
    <div className="p-8 space-y-8 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-cyan-500/10 pb-6">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-orange-500/10 border border-orange-500/20 text-orange-400">
            <Activity className="w-6 h-6 animate-pulse" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-3">
              Adaptive Threat Response Center
              <span className="text-xs px-2.5 py-0.5 rounded-full border border-orange-500/30 bg-orange-950/50 text-orange-300 font-mono">
                AUTONOMOUS MITIGATION
              </span>
            </h1>
            <p className="text-sm text-slate-400 mt-1">
              Dynamic 4-tier graduated defensive responses scaled proportionally to computed risk scores with administrative oversight.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          {userRole === 'ADMIN' && (
            <button
              onClick={() => setShowReleaseModal(true)}
              className="flex items-center gap-2 px-4 py-2 rounded-xl bg-emerald-600/80 hover:bg-emerald-500 text-white text-sm font-medium transition-all shadow-[0_0_15px_rgba(16,185,129,0.2)] cursor-pointer"
            >
              <Unlock className="w-4 h-4" />
              Release Quarantined Host
            </button>
          )}

          <button
            onClick={loadData}
            className="p-2.5 rounded-xl bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-all cursor-pointer"
          >
            <RefreshCw className={`w-4 h-4 ${isLoading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {feedbackMsg && (
        <div
          className={`p-4 rounded-xl text-sm font-medium border ${
            feedbackMsg.type === 'success'
              ? 'bg-emerald-950/50 border-emerald-500/40 text-emerald-300'
              : 'bg-red-950/50 border-red-500/40 text-red-300'
          }`}
        >
          {feedbackMsg.text}
        </div>
      )}

      {/* 4 Tier Response Framework Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Tier 1: LOW */}
        <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800 hover:border-emerald-500/30 transition-all">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-mono px-2 py-0.5 rounded bg-emerald-950/50 text-emerald-400 border border-emerald-500/20">
              TIER 1 (0 - {policies?.low_threshold ?? 29})
            </span>
            <CheckCircle2 className="w-5 h-5 text-emerald-400" />
          </div>
          <h3 className="font-bold text-white text-base">LOW: Allow &amp; Monitor</h3>
          <p className="text-xs text-slate-400 mt-2 leading-relaxed">
            Requests permitted freely. Ambient behavioral telemetry and velocity metrics recorded into rolling historical baseline.
          </p>
          <div className="mt-4 pt-3 border-t border-slate-800 flex justify-between items-center text-[11px] text-slate-500">
            <span>Action:</span>
            <span className="font-mono text-emerald-400">ALLOW_AND_MONITOR</span>
          </div>
        </div>

        {/* Tier 2: MEDIUM */}
        <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800 hover:border-cyan-500/30 transition-all">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-mono px-2 py-0.5 rounded bg-cyan-950/50 text-cyan-400 border border-cyan-500/20">
              TIER 2 ({(policies?.low_threshold ?? 29) + 1} - {policies?.medium_threshold ?? 59})
            </span>
            <Eye className="w-5 h-5 text-cyan-400" />
          </div>
          <h3 className="font-bold text-white text-base">MEDIUM: Enhanced Forensics</h3>
          <p className="text-xs text-slate-400 mt-2 leading-relaxed">
            Elevated logging activated. Full request headers and payload cached for cross-request session and velocity correlation.
          </p>
          <div className="mt-4 pt-3 border-t border-slate-800 flex justify-between items-center text-[11px] text-slate-500">
            <span>Action:</span>
            <span className="font-mono text-cyan-400">ENHANCED_LOGGING</span>
          </div>
        </div>

        {/* Tier 3: HIGH */}
        <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800 hover:border-amber-500/30 transition-all">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-mono px-2 py-0.5 rounded bg-amber-950/50 text-amber-400 border border-amber-500/20">
              TIER 3 ({(policies?.medium_threshold ?? 59) + 1} - {policies?.high_threshold ?? 79})
            </span>
            <Clock className="w-5 h-5 text-amber-400" />
          </div>
          <h3 className="font-bold text-white text-base">HIGH: Rate Limit &amp; Alert</h3>
          <p className="text-xs text-slate-400 mt-2 leading-relaxed">
            Dynamic throttling applied (10 req/min). High-priority security dispatch delivered to SOC analyst dashboard.
          </p>
          <div className="mt-4 pt-3 border-t border-slate-800 flex justify-between items-center text-[11px] text-slate-500">
            <span>Action:</span>
            <span className="font-mono text-amber-400">RATE_LIMIT_AND_ALERT</span>
          </div>
        </div>

        {/* Tier 4: CRITICAL */}
        <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800 hover:border-red-500/30 transition-all">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-mono px-2 py-0.5 rounded bg-red-950/50 text-red-400 border border-red-500/20">
              TIER 4 ({policies?.critical_threshold ?? 80} - 100)
            </span>
            <Ban className="w-5 h-5 text-red-400" />
          </div>
          <h3 className="font-bold text-white text-base">CRITICAL: Quarantine Host</h3>
          <p className="text-xs text-slate-400 mt-2 leading-relaxed">
            Source IP quarantined immediately. Socket closed with HTTP 403 Forbidden. Full AES-256 payload locked in forensic chain.
          </p>
          <div className="mt-4 pt-3 border-t border-slate-800 flex justify-between items-center text-[11px] text-slate-500">
            <span>Action:</span>
            <span className="font-mono text-red-400">QUARANTINE_SOURCE</span>
          </div>
        </div>
      </div>

      {/* Threshold Configuration Policy Sliders (Role Protected) */}
      {policies && (
        <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-6">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-bold text-white flex items-center gap-2">
              <Sliders className="w-5 h-5 text-cyan-400" />
              Configurable Adaptive Policy Thresholds
            </h2>
            {userRole === 'ADMIN' && (
              <button
                onClick={handleSavePolicies}
                className="px-4 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-medium cursor-pointer transition-all"
              >
                Save Threshold Policies
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div>
              <div className="flex justify-between text-xs text-slate-400 mb-1.5">
                <span>Medium Threshold:</span>
                <span className="font-mono text-cyan-400">{policies.medium_threshold}</span>
              </div>
              <input
                type="range"
                min="20"
                max="50"
                disabled={userRole !== 'ADMIN'}
                value={policies.medium_threshold}
                onChange={e => setPolicies({ ...policies, medium_threshold: Number(e.target.value) })}
                className="w-full accent-cyan-400 cursor-pointer"
              />
            </div>

            <div>
              <div className="flex justify-between text-xs text-slate-400 mb-1.5">
                <span>High Threshold (Rate Limit):</span>
                <span className="font-mono text-amber-400">{policies.high_threshold}</span>
              </div>
              <input
                type="range"
                min="51"
                max="79"
                disabled={userRole !== 'ADMIN'}
                value={policies.high_threshold}
                onChange={e => setPolicies({ ...policies, high_threshold: Number(e.target.value) })}
                className="w-full accent-amber-400 cursor-pointer"
              />
            </div>

            <div>
              <div className="flex justify-between text-xs text-slate-400 mb-1.5">
                <span>Critical Quarantine Threshold:</span>
                <span className="font-mono text-red-400">{policies.critical_threshold}</span>
              </div>
              <input
                type="range"
                min="70"
                max="95"
                disabled={userRole !== 'ADMIN'}
                value={policies.critical_threshold}
                onChange={e => setPolicies({ ...policies, critical_threshold: Number(e.target.value) })}
                className="w-full accent-red-400 cursor-pointer"
              />
            </div>
          </div>
        </div>
      )}

      {/* Action History Table */}
      <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <h2 className="text-base font-bold text-white flex items-center gap-2">
            <History className="w-5 h-5 text-cyan-400" />
            Adaptive Response Execution Audit Trail ({filteredActions.length})
          </h2>

          <div className="relative">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search response actions..."
              value={searchQuery}
              onChange={e => setSearchQuery(e.target.value)}
              className="pl-9 pr-4 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-400 w-64"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs text-slate-300">
            <thead className="bg-slate-950/80 text-slate-400 font-mono uppercase tracking-wider border-b border-slate-800">
              <tr>
                <th className="py-3 px-4">Action ID</th>
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4">Source IP</th>
                <th className="py-3 px-4">Risk &amp; Level</th>
                <th className="py-3 px-4">Action Enforced</th>
                <th className="py-3 px-4">Trigger Reason</th>
                <th className="py-3 px-4">Analyst Review</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-sans">
              {filteredActions.map(action => (
                <tr key={action.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-3 px-4 font-mono text-cyan-400">#{action.id}</td>
                  <td className="py-3 px-4 font-mono text-slate-400">{action.timestamp}</td>
                  <td className="py-3 px-4 font-mono text-white font-medium">{action.source_ip}</td>
                  <td className="py-3 px-4">
                    <span
                      className={`px-2 py-0.5 rounded text-[11px] font-bold ${
                        action.response_level === 'CRITICAL'
                          ? 'bg-red-950/60 text-red-400 border border-red-500/30'
                          : action.response_level === 'HIGH'
                          ? 'bg-amber-950/60 text-amber-400 border border-amber-500/30'
                          : 'bg-emerald-950/60 text-emerald-400 border border-emerald-500/30'
                      }`}
                    >
                      {action.risk_score} - {action.response_level}
                    </span>
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-200">{action.action_taken}</td>
                  <td className="py-3 px-4 max-w-xs truncate text-slate-400" title={action.reason}>
                    {action.reason}
                  </td>
                  <td className="py-3 px-4">
                    {action.reviewed ? (
                      <span className="text-[11px] text-emerald-400 flex items-center gap-1">
                        <Check className="w-3.5 h-3.5" /> Reviewed by {action.reviewed_by}
                      </span>
                    ) : (
                      <span className="text-[11px] text-slate-500">Pending Review</span>
                    )}
                  </td>
                  <td className="py-3 px-4 text-right">
                    {(userRole === 'ADMIN' || userRole === 'SECURITY ANALYST') && (
                      <button
                        onClick={() => setSelectedReviewAction(action)}
                        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] font-medium transition-all cursor-pointer"
                      >
                        Review
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Analyst Review Modal */}
      {selectedReviewAction && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
          <div className="w-full max-w-lg bg-[#0b0d10] border border-cyan-500/30 rounded-2xl p-6 space-y-4 shadow-2xl">
            <h3 className="text-lg font-bold text-white flex items-center gap-2">
              <FileCheck className="w-5 h-5 text-cyan-400" />
              Analyst Incident Review: Action #{selectedReviewAction.id}
            </h3>

            <div className="space-y-2 text-xs text-slate-300 bg-slate-900 p-4 rounded-xl border border-slate-800">
              <div className="flex justify-between">
                <span className="text-slate-500">Source Host:</span>
                <span className="font-mono text-cyan-300">{selectedReviewAction.source_ip}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">Attack Type:</span>
                <span className="text-white font-medium">{selectedReviewAction.attack_type}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">Risk Score / Severity:</span>
                <span className="text-red-400 font-bold">{selectedReviewAction.risk_score} ({selectedReviewAction.severity})</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">Action Enforced:</span>
                <span className="font-mono text-amber-300">{selectedReviewAction.action_taken}</span>
              </div>
            </div>

            <div>
              <label className="text-xs text-slate-400 block mb-1">Analyst Disposition</label>
              <select
                value={reviewDisposition}
                onChange={e => setReviewDisposition(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 focus:outline-none focus:border-cyan-400"
              >
                <option value="CONFIRMED_MALICIOUS">Confirmed Malicious (Uphold Defense)</option>
                <option value="FALSE_POSITIVE_RESOLVED">False Positive (Pardon &amp; Adjust Rule)</option>
                <option value="ESCALATE_TO_INCIDENT_COMMAND">Escalate to SOC Incident Commander</option>
              </select>
            </div>

            <div>
              <label className="text-xs text-slate-400 block mb-1">Investigation Notes</label>
              <textarea
                rows={3}
                value={reviewNotes}
                onChange={e => setReviewNotes(e.target.value)}
                placeholder="Document forensic findings and reasoning..."
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 focus:outline-none focus:border-cyan-400"
              />
            </div>

            <div className="flex justify-end gap-3 pt-2">
              <button
                onClick={() => setSelectedReviewAction(null)}
                className="px-4 py-2 rounded-lg bg-slate-800 text-slate-300 text-xs font-medium cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={handleReviewSubmit}
                className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-medium cursor-pointer"
              >
                Submit Review Findings
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Admin Quarantine Release Modal */}
      {showReleaseModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
          <div className="w-full max-w-md bg-[#0b0d10] border border-emerald-500/30 rounded-2xl p-6 space-y-4 shadow-2xl">
            <h3 className="text-lg font-bold text-white flex items-center gap-2">
              <Unlock className="w-5 h-5 text-emerald-400" />
              Administrative Quarantine Release
            </h3>
            <p className="text-xs text-slate-400">
              Releases an IP address from quarantine firewall blocks, allowing traffic to resume.
            </p>

            <div>
              <label className="text-xs text-slate-400 block mb-1">Target IP Address</label>
              <input
                type="text"
                placeholder="e.g. 198.51.100.42"
                value={releaseIpInput}
                onChange={e => setReleaseIpInput(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 font-mono focus:outline-none focus:border-emerald-400"
              />
            </div>

            <div>
              <label className="text-xs text-slate-400 block mb-1">Release Justification / Reason</label>
              <input
                type="text"
                value={releaseReason}
                onChange={e => setReleaseReason(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 focus:outline-none focus:border-emerald-400"
              />
            </div>

            <div className="flex justify-end gap-3 pt-2">
              <button
                onClick={() => setShowReleaseModal(false)}
                className="px-4 py-2 rounded-lg bg-slate-800 text-slate-300 text-xs font-medium cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={handleReleaseQuarantine}
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium cursor-pointer"
              >
                Confirm Release
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
