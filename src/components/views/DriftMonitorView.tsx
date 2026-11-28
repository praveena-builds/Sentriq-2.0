import React, { useState, useEffect } from 'react';
import {
  TrendingUp,
  Sliders,
  AlertTriangle,
  RefreshCw,
  CheckCircle2,
  ShieldCheck,
  Brain,
  Layers,
  Database,
  Lock,
  ArrowRight
} from 'lucide-react';
import { ModelDriftStatus, UserRole } from '../../types/security';
import { fetchModelDriftStatus, triggerModelRetraining } from '../../services/liveApi';

interface DriftMonitorViewProps {
  userRole: UserRole;
}

export const DriftMonitorView: React.FC<DriftMonitorViewProps> = ({ userRole }) => {
  const [driftData, setDriftData] = useState<ModelDriftStatus | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isRetraining, setIsRetraining] = useState(false);
  const [showConfirmModal, setShowConfirmModal] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const loadData = async () => {
    setIsLoading(true);
    try {
      const res = await fetchModelDriftStatus();
      setDriftData(res);
    } catch (err) {
      console.error('Failed to load model drift status:', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
    const interval = setInterval(loadData, 6000);
    return () => clearInterval(interval);
  }, []);

  const handleRetrainSubmit = async () => {
    setIsRetraining(true);
    try {
      const res = await triggerModelRetraining();
      setShowConfirmModal(false);
      setFeedback(res.message);
      setTimeout(() => setFeedback(null), 5000);
      void loadData();
    } catch (err) {
      setFeedback('Failed to execute retraining. Requires ADMIN role authorization.');
      setTimeout(() => setFeedback(null), 5000);
    } finally {
      setIsRetraining(false);
    }
  };

  return (
    <div className="p-8 space-y-8 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-cyan-500/10 pb-6">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-400">
            <TrendingUp className="w-6 h-6 animate-pulse" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-3">
              ML Model Drift Monitor
              <span className="text-xs px-2.5 py-0.5 rounded-full border border-amber-500/30 bg-amber-950/50 text-amber-300 font-mono">
                POPULATION STABILITY INDEX (PSI)
              </span>
            </h1>
            <p className="text-sm text-slate-400 mt-1">
              Tracks statistical divergence of incoming request attributes against the baseline training distribution to detect covariate shift and concept drift.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          {userRole === 'ADMIN' && (
            <button
              onClick={() => setShowConfirmModal(true)}
              disabled={isRetraining}
              className="flex items-center gap-2 px-4 py-2 rounded-xl bg-gradient-to-r from-amber-600 to-orange-600 hover:from-amber-500 hover:to-orange-500 text-white text-xs font-medium transition-all shadow-[0_0_15px_rgba(245,158,11,0.2)] cursor-pointer disabled:opacity-50"
            >
              <Brain className="w-4 h-4" />
              Retrain Production Model (Admin)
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

      {feedback && (
        <div className="p-4 rounded-xl text-sm font-medium border bg-amber-950/50 border-amber-500/40 text-amber-300">
          {feedback}
        </div>
      )}

      {driftData && (
        <div className="space-y-6">
          {/* Executive Overview Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800">
              <span className="text-xs text-slate-400 font-mono uppercase">Overall Drift State</span>
              <div className="flex items-baseline gap-2 mt-2">
                <span className={`text-2xl font-black font-mono ${
                  driftData.overall_drift_status === 'CRITICAL_DRIFT' ? 'text-red-400' :
                  driftData.overall_drift_status === 'MODERATE_DRIFT' ? 'text-amber-400' : 'text-emerald-400'
                }`}>
                  {driftData.overall_drift_status}
                </span>
              </div>
              <span className="text-xs text-slate-400 mt-2 block">
                Overall PSI: <strong className="text-cyan-400 font-mono">{driftData.overall_psi}</strong>
              </span>
            </div>

            <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800">
              <span className="text-xs text-slate-400 font-mono uppercase">Covariate Data Drift</span>
              <div className="flex items-center gap-2 mt-2">
                {driftData.data_drift_detected ? (
                  <>
                    <AlertTriangle className="w-5 h-5 text-amber-400" />
                    <span className="text-base font-bold text-amber-400 font-mono">DETECTED</span>
                  </>
                ) : (
                  <>
                    <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                    <span className="text-base font-bold text-emerald-400 font-mono">STABLE (NORMAL)</span>
                  </>
                )}
              </div>
              <span className="text-xs text-slate-500 mt-2 block">
                Input feature domain shifting
              </span>
            </div>

            <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800">
              <span className="text-xs text-slate-400 font-mono uppercase">Accuracy Drift</span>
              <div className="flex items-center gap-2 mt-2">
                {driftData.accuracy_drift_detected ? (
                  <>
                    <AlertTriangle className="w-5 h-5 text-red-400" />
                    <span className="text-base font-bold text-red-400 font-mono">RISK DEGRADATION</span>
                  </>
                ) : (
                  <>
                    <ShieldCheck className="w-5 h-5 text-emerald-400" />
                    <span className="text-base font-bold text-emerald-400 font-mono">NOMINAL ACCURACY</span>
                  </>
                )}
              </div>
              <span className="text-xs text-slate-500 mt-2 block">
                Decision boundary stability
              </span>
            </div>

            <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800">
              <span className="text-xs text-slate-400 font-mono uppercase">Retraining Gate</span>
              <div className="flex items-center gap-2 mt-2">
                <Lock className="w-5 h-5 text-cyan-400" />
                <span className="text-base font-bold text-white font-mono">
                  {driftData.retraining_recommended ? 'RECOMMENDED' : 'NOT REQUIRED'}
                </span>
              </div>
              <span className="text-xs text-slate-500 mt-2 block">
                Admin approval strictly enforced
              </span>
            </div>
          </div>

          {/* Recommendation Banner */}
          <div className="p-5 rounded-2xl bg-slate-900/80 border border-cyan-500/30 flex items-start gap-4">
            <div className="p-2 rounded-xl bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 mt-0.5">
              <Brain className="w-5 h-5" />
            </div>
            <div className="space-y-1">
              <span className="text-xs font-mono text-cyan-400 uppercase font-semibold">Automated Engineering Recommendation</span>
              <p className="text-sm text-slate-200">
                {driftData.recommendation}
              </p>
              <p className="text-xs text-slate-500">
                Production model last retrained: {driftData.model_metadata.last_retrained_at} ({driftData.model_metadata.model_type})
              </p>
            </div>
          </div>

          {/* 15 Feature PSI Breakdown Table */}
          <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-4">
            <h2 className="text-base font-bold text-white flex items-center justify-between">
              <span>Feature-by-Feature Population Stability Index (PSI)</span>
              <span className="text-xs font-mono text-slate-500">Samples Analyzed: {driftData.analyzed_samples}</span>
            </h2>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs text-slate-300">
                <thead className="bg-slate-950/80 text-slate-400 font-mono uppercase tracking-wider border-b border-slate-800">
                  <tr>
                    <th className="py-3 px-4">Feature Name</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-4">PSI Metric</th>
                    <th className="py-3 px-4">Observed Mean (μ)</th>
                    <th className="py-3 px-4">Observed Std (σ)</th>
                    <th className="py-3 px-4">Drift Severity Meter</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-sans">
                  {driftData.feature_drift_metrics.map(feat => {
                    const isSignificant = feat.psi >= 0.25;
                    const isModerate = feat.psi >= 0.10 && feat.psi < 0.25;
                    const meterWidth = Math.min(100, Math.max(5, feat.psi * 200));

                    return (
                      <tr key={feat.feature} className="hover:bg-slate-800/30 transition-colors">
                        <td className="py-3 px-4">
                          <span className="font-semibold text-white block">{feat.label}</span>
                          <span className="font-mono text-[10px] text-slate-500">{feat.feature}</span>
                        </td>
                        <td className="py-3 px-4">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            isSignificant ? 'bg-red-950/60 text-red-400 border border-red-500/30' :
                            isModerate ? 'bg-amber-950/60 text-amber-400 border border-amber-500/30' :
                            'bg-emerald-950/60 text-emerald-400 border border-emerald-500/30'
                          }`}>
                            {feat.status}
                          </span>
                        </td>
                        <td className="py-3 px-4 font-mono font-bold text-slate-200">
                          {feat.psi}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-400">{feat.mean_observed}</td>
                        <td className="py-3 px-4 font-mono text-slate-400">{feat.std_observed}</td>
                        <td className="py-3 px-4 w-48">
                          <div className="h-2 w-full rounded-full bg-slate-800 overflow-hidden">
                            <div
                              style={{ width: `${meterWidth}%` }}
                              className={`h-full rounded-full ${
                                isSignificant ? 'bg-red-500' :
                                isModerate ? 'bg-amber-500' : 'bg-emerald-500'
                              }`}
                            />
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Admin Retraining Confirmation Modal */}
      {showConfirmModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
          <div className="w-full max-w-md bg-[#0b0d10] border border-amber-500/30 rounded-2xl p-6 space-y-4 shadow-2xl">
            <h3 className="text-lg font-bold text-white flex items-center gap-2">
              <Brain className="w-5 h-5 text-amber-400" />
              Confirm Production Model Retraining
            </h3>
            <p className="text-xs text-slate-300 leading-relaxed">
              You are about to recalibrate the <strong>Isolation Forest</strong> production model on the current operational baseline.
              This will update decision boundaries and reset Population Stability Index tracking.
            </p>

            <div className="p-3 rounded-xl bg-amber-950/30 border border-amber-500/20 text-xs text-amber-200">
              <strong>Security Policy:</strong> In compliance with safe automated deployment principles, the model is never replaced autonomously without explicit administrator sign-off.
            </div>

            <div className="flex justify-end gap-3 pt-2">
              <button
                onClick={() => setShowConfirmModal(false)}
                className="px-4 py-2 rounded-lg bg-slate-800 text-slate-300 text-xs font-medium cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={handleRetrainSubmit}
                disabled={isRetraining}
                className="px-4 py-2 rounded-lg bg-gradient-to-r from-amber-600 to-orange-600 hover:from-amber-500 hover:to-orange-500 text-white text-xs font-medium cursor-pointer disabled:opacity-50"
              >
                {isRetraining ? 'Retraining...' : 'Approve & Retrain'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
