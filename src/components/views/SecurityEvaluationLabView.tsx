import React, { useState, useEffect } from 'react';
import {
  FlaskConical,
  Play,
  Download,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Layers,
  Zap,
  Clock,
  ShieldCheck,
  FileSpreadsheet,
  Activity,
  Cpu
} from 'lucide-react';
import { SecurityEvaluationReport, UserRole } from '../../types/security';
import { fetchLatestEvaluation, runSecurityEvaluation } from '../../services/liveApi';

interface SecurityEvaluationLabViewProps {
  userRole: UserRole;
}

export const SecurityEvaluationLabView: React.FC<SecurityEvaluationLabViewProps> = ({ userRole }) => {
  const [report, setReport] = useState<SecurityEvaluationReport | null>(null);
  const [isRunning, setIsRunning] = useState(false);
  const [selectedTab, setSelectedTab] = useState<'METRICS' | 'SAMPLES'>('METRICS');
  const [feedback, setFeedback] = useState<string | null>(null);

  const loadReport = async () => {
    try {
      const res = await fetchLatestEvaluation();
      setReport(res);
    } catch (err) {
      console.error('Failed to load evaluation report:', err);
    }
  };

  useEffect(() => {
    void loadReport();
  }, []);

  const handleRunExperiment = async () => {
    setIsRunning(true);
    try {
      const res = await runSecurityEvaluation();
      setReport(res);
      setFeedback('Evaluation experiment successfully completed across all 3 engine configurations.');
      setTimeout(() => setFeedback(null), 4000);
    } catch (err) {
      setFeedback('Failed to execute evaluation experiment.');
      setTimeout(() => setFeedback(null), 4000);
    } finally {
      setIsRunning(false);
    }
  };

  const handleDownloadCsv = () => {
    window.open('/api/evaluation/export?format=csv', '_blank');
  };

  return (
    <div className="p-8 space-y-8 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-cyan-500/10 pb-6">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
            <FlaskConical className="w-6 h-6 animate-pulse" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-3">
              Automated Security Evaluation Lab
              <span className="text-xs px-2.5 py-0.5 rounded-full border border-emerald-500/30 bg-emerald-950/50 text-emerald-300 font-mono">
                BENCHMARK TEST HARNESS
              </span>
            </h1>
            <p className="text-sm text-slate-400 mt-1">
              Controlled, isolated evaluation measuring empirical performance (Accuracy, Precision, Recall, F1, FPR, Latencies) across 3 detection configurations.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={handleDownloadCsv}
            className="flex items-center gap-2 px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-200 text-xs font-medium transition-all cursor-pointer"
          >
            <Download className="w-4 h-4 text-cyan-400" />
            Export CSV Report
          </button>

          <button
            onClick={handleRunExperiment}
            disabled={isRunning}
            className="flex items-center gap-2 px-4 py-2 rounded-xl bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 text-white text-xs font-medium transition-all shadow-[0_0_15px_rgba(16,185,129,0.2)] cursor-pointer disabled:opacity-50"
          >
            <Play className={`w-4 h-4 ${isRunning ? 'animate-spin' : ''}`} />
            {isRunning ? 'Running Benchmark...' : 'Run Lab Benchmark'}
          </button>
        </div>
      </div>

      {feedback && (
        <div className="p-4 rounded-xl text-sm font-medium border bg-emerald-950/50 border-emerald-500/40 text-emerald-300">
          {feedback}
        </div>
      )}

      {report && (
        <div className="space-y-6">
          {/* Dataset & Execution Metadata Card */}
          <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div>
              <span className="text-xs font-mono text-cyan-400 uppercase font-semibold">Active Benchmark Test Suite</span>
              <h3 className="text-base font-bold text-white mt-0.5">{report.dataset_name}</h3>
              <p className="text-xs text-slate-400 mt-1">
                {report.total_samples} total curated test vectors: {report.benign_samples} normal benign requests, {report.attack_samples} verified representative exploit vectors.
              </p>
            </div>

            <div className="flex items-center gap-4 text-xs font-mono text-slate-400">
              <span className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800">
                Executed: {report.executed_at}
              </span>
              <span className="px-3 py-1.5 rounded-lg bg-emerald-950/40 border border-emerald-500/30 text-emerald-300">
                Isolation: PRODUCTION_ISOLATED
              </span>
            </div>
          </div>

          {/* 3 Configurations Performance Matrix Cards */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            {/* Config 1: Rule-Based Only */}
            <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 hover:border-cyan-500/30 transition-all space-y-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-500/20">
                  CONFIGURATION 1
                </span>
                <Cpu className="w-5 h-5 text-cyan-400" />
              </div>
              <h3 className="text-base font-bold text-white">Rule-Based Engine Only</h3>

              <div className="space-y-2 text-xs font-mono">
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Accuracy:</span>
                  <span className="text-white font-bold">{report.configurations.rule_based_only.accuracy}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Precision:</span>
                  <span className="text-cyan-400 font-bold">{report.configurations.rule_based_only.precision}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Recall:</span>
                  <span className="text-white font-bold">{report.configurations.rule_based_only.recall}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">F1-Score:</span>
                  <span className="text-cyan-300 font-bold">{report.configurations.rule_based_only.f1_score}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">False Positive Rate:</span>
                  <span className="text-emerald-400 font-bold">{report.configurations.rule_based_only.false_positive_rate}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Detection Latency:</span>
                  <span className="text-slate-300">{report.configurations.rule_based_only.detection_latency_ms} ms</span>
                </div>
                <div className="flex justify-between py-1">
                  <span className="text-slate-400">Response Latency:</span>
                  <span className="text-slate-300">{report.configurations.rule_based_only.response_latency_ms} ms</span>
                </div>
              </div>
            </div>

            {/* Config 2: Isolation Forest ML Only */}
            <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 hover:border-amber-500/30 transition-all space-y-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono px-2 py-0.5 rounded bg-amber-950 text-amber-400 border border-amber-500/20">
                  CONFIGURATION 2
                </span>
                <Activity className="w-5 h-5 text-amber-400" />
              </div>
              <h3 className="text-base font-bold text-white">Isolation Forest ML Only</h3>

              <div className="space-y-2 text-xs font-mono">
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Accuracy:</span>
                  <span className="text-white font-bold">{report.configurations.isolation_forest_only.accuracy}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Precision:</span>
                  <span className="text-amber-400 font-bold">{report.configurations.isolation_forest_only.precision}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Recall:</span>
                  <span className="text-white font-bold">{report.configurations.isolation_forest_only.recall}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">F1-Score:</span>
                  <span className="text-amber-300 font-bold">{report.configurations.isolation_forest_only.f1_score}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">False Positive Rate:</span>
                  <span className="text-amber-400 font-bold">{report.configurations.isolation_forest_only.false_positive_rate}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Detection Latency:</span>
                  <span className="text-slate-300">{report.configurations.isolation_forest_only.detection_latency_ms} ms</span>
                </div>
                <div className="flex justify-between py-1">
                  <span className="text-slate-400">Response Latency:</span>
                  <span className="text-slate-300">{report.configurations.isolation_forest_only.response_latency_ms} ms</span>
                </div>
              </div>
            </div>

            {/* Config 3: Complete Hybrid Detection Engine */}
            <div className="p-6 rounded-2xl bg-gradient-to-b from-slate-900/90 to-emerald-950/20 border border-emerald-500/40 shadow-[0_0_30px_rgba(16,185,129,0.15)] space-y-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono px-2 py-0.5 rounded bg-emerald-950 text-emerald-400 border border-emerald-500/30">
                  CONFIGURATION 3 (OPTIMAL)
                </span>
                <ShieldCheck className="w-5 h-5 text-emerald-400" />
              </div>
              <h3 className="text-base font-bold text-white">Complete Hybrid Engine</h3>

              <div className="space-y-2 text-xs font-mono">
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Accuracy:</span>
                  <span className="text-emerald-400 font-bold text-sm">{report.configurations.hybrid_engine.accuracy}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Precision:</span>
                  <span className="text-emerald-400 font-bold text-sm">{report.configurations.hybrid_engine.precision}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Recall:</span>
                  <span className="text-emerald-400 font-bold text-sm">{report.configurations.hybrid_engine.recall}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">F1-Score:</span>
                  <span className="text-emerald-300 font-bold text-sm">{report.configurations.hybrid_engine.f1_score}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">False Positive Rate:</span>
                  <span className="text-emerald-400 font-bold">{report.configurations.hybrid_engine.false_positive_rate}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Detection Latency:</span>
                  <span className="text-slate-300">{report.configurations.hybrid_engine.detection_latency_ms} ms</span>
                </div>
                <div className="flex justify-between py-1">
                  <span className="text-slate-400">Response Latency:</span>
                  <span className="text-slate-300">{report.configurations.hybrid_engine.response_latency_ms} ms</span>
                </div>
              </div>
            </div>
          </div>

          {/* Sample Breakdown Table */}
          <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-4">
            <h3 className="text-base font-bold text-white flex items-center justify-between">
              <span>Ground-Truth Benchmark Sample Classifications ({report.detailed_samples.length})</span>
              <span className="text-xs text-slate-500 font-mono">Isolated Test Space</span>
            </h3>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs text-slate-300 font-mono">
                <thead className="bg-slate-950/80 text-slate-400 uppercase tracking-wider border-b border-slate-800">
                  <tr>
                    <th className="py-3 px-4">Sample #</th>
                    <th className="py-3 px-4">Category</th>
                    <th className="py-3 px-4">Request Path</th>
                    <th className="py-3 px-4">Ground Truth</th>
                    <th className="py-3 px-4">Rule Engine</th>
                    <th className="py-3 px-4">Isolation Forest</th>
                    <th className="py-3 px-4">Hybrid Engine</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-sans">
                  {report.detailed_samples.map(sample => (
                    <tr key={sample.id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-3 px-4 font-mono text-cyan-400">#{sample.id}</td>
                      <td className="py-3 px-4 font-medium text-white">{sample.category}</td>
                      <td className="py-3 px-4 font-mono text-slate-400 max-w-xs truncate" title={sample.url}>
                        {sample.url}
                      </td>
                      <td className="py-3 px-4">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          sample.is_actual_attack ? 'bg-red-950 text-red-400 border border-red-500/20' : 'bg-emerald-950 text-emerald-400 border border-emerald-500/20'
                        }`}>
                          {sample.is_actual_attack ? 'ATTACK' : 'BENIGN'}
                        </span>
                      </td>
                      <td className="py-3 px-4">
                        {sample.rule_detected ? (
                          <span className="text-red-400 font-semibold text-[11px]">TRIGGERED</span>
                        ) : (
                          <span className="text-slate-500 text-[11px]">Clean</span>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        {sample.ml_detected ? (
                          <span className="text-amber-400 font-semibold text-[11px]">ANOMALY</span>
                        ) : (
                          <span className="text-slate-500 text-[11px]">Nominal</span>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold font-mono ${
                          sample.hybrid_detected ? 'bg-red-950 text-red-300 border border-red-500/30' : 'bg-emerald-950 text-emerald-300 border border-emerald-500/30'
                        }`}>
                          {sample.hybrid_detected ? `DETECTED (${sample.hybrid_risk_score})` : 'PASSED'}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
