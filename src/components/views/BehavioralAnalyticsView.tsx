import React, { useState, useEffect } from 'react';
import {
  Activity,
  Clock,
  TrendingUp,
  AlertTriangle,
  RefreshCw,
  Sliders,
  CheckCircle2,
  Compass,
  ArrowUpRight,
  Database,
  BarChart2
} from 'lucide-react';
import { BehavioralBaselineProfile, UserRole } from '../../types/security';
import { fetchBehavioralBaseline, recalibrateBehavioralBaseline } from '../../services/liveApi';

interface BehavioralAnalyticsViewProps {
  userRole: UserRole;
}

export const BehavioralAnalyticsView: React.FC<BehavioralAnalyticsViewProps> = ({ userRole }) => {
  const [profile, setProfile] = useState<BehavioralBaselineProfile | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [feedback, setFeedback] = useState<string | null>(null);

  const loadData = async () => {
    setIsLoading(true);
    try {
      const res = await fetchBehavioralBaseline();
      setProfile(res);
    } catch (err) {
      console.error('Failed to load behavioral baseline:', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
    const interval = setInterval(loadData, 6000);
    return () => clearInterval(interval);
  }, []);

  const handleRecalibrate = async () => {
    try {
      const res = await recalibrateBehavioralBaseline();
      setFeedback(res.message);
      setTimeout(() => setFeedback(null), 4000);
      void loadData();
    } catch (err) {
      setFeedback('Failed to recalibrate. Requires ADMIN privileges.');
      setTimeout(() => setFeedback(null), 4000);
    }
  };

  return (
    <div className="p-8 space-y-8 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-cyan-500/10 pb-6">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-purple-500/10 border border-purple-500/20 text-purple-400">
            <Compass className="w-6 h-6 animate-pulse" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-3">
              Behavioural Baseline Analytics
              <span className="text-xs px-2.5 py-0.5 rounded-full border border-purple-500/30 bg-purple-950/50 text-purple-300 font-mono">
                DIURNAL &amp; VELOCITY PROFILING
              </span>
            </h1>
            <p className="text-sm text-slate-400 mt-1">
              Statistical baseline modeling of request timing, circadian rhythm, and velocity Z-scores to spot abnormal shifts without false alarms.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          {userRole === 'ADMIN' && (
            <button
              onClick={handleRecalibrate}
              className="flex items-center gap-2 px-4 py-2 rounded-xl bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 text-white text-sm font-medium transition-all shadow-[0_0_15px_rgba(168,85,247,0.2)] cursor-pointer"
            >
              <RefreshCw className="w-4 h-4" />
              Recalibrate Baseline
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
        <div className="p-4 rounded-xl text-sm font-medium border bg-purple-950/50 border-purple-500/40 text-purple-300">
          {feedback}
        </div>
      )}

      {profile && (
        <div className="space-y-6">
          {/* Top Metric Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800">
              <span className="text-xs text-slate-400 font-mono uppercase">Deviation Score</span>
              <div className="flex items-baseline gap-2 mt-2">
                <span className={`text-3xl font-black ${
                  profile.current_deviation.overall_deviation_score >= 70 ? 'text-red-400' :
                  profile.current_deviation.overall_deviation_score >= 40 ? 'text-amber-400' : 'text-emerald-400'
                }`}>
                  {profile.current_deviation.overall_deviation_score}
                </span>
                <span className="text-xs text-slate-500 font-mono">/ 100</span>
              </div>
              <span className="text-xs text-slate-400 mt-2 block font-medium">
                Status: <strong className="text-cyan-400">{profile.current_deviation.status}</strong>
              </span>
            </div>

            <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800">
              <span className="text-xs text-slate-400 font-mono uppercase">Velocity Z-Score</span>
              <div className="flex items-baseline gap-2 mt-2">
                <span className="text-3xl font-black text-white font-mono">
                  {profile.current_deviation.metrics.velocity_zscore}
                </span>
                <span className="text-xs text-slate-500">σ from mean</span>
              </div>
              <span className="text-xs text-slate-400 mt-2 block">
                Current: {profile.current_deviation.metrics.current_rate_per_min} req/min
              </span>
            </div>

            <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800">
              <span className="text-xs text-slate-400 font-mono uppercase">Diurnal Alignment</span>
              <div className="flex items-baseline gap-2 mt-2">
                <span className="text-3xl font-black text-purple-400 font-mono">
                  {profile.current_deviation.metrics.hourly_traffic_expected_pct}%
                </span>
                <span className="text-xs text-slate-500">expected share</span>
              </div>
              <span className="text-xs text-slate-400 mt-2 block">Current hour circadian weight</span>
            </div>

            <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800">
              <span className="text-xs text-slate-400 font-mono uppercase">Learned Training Depth</span>
              <div className="flex items-baseline gap-2 mt-2">
                <span className="text-3xl font-black text-cyan-400 font-mono">
                  {profile.baseline.total_samples_learned.toLocaleString()}
                </span>
                <span className="text-xs text-slate-500">requests</span>
              </div>
              <span className="text-xs text-slate-400 mt-2 block">
                Last updated: {profile.baseline.last_recalibrated}
              </span>
            </div>
          </div>

          {/* Diurnal 24-Hour Circadian Curve Chart */}
          <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <Clock className="w-5 h-5 text-purple-400" />
                  24-Hour Circadian Diurnal Curve (UTC)
                </h3>
                <p className="text-xs text-slate-400 mt-1">
                  Comparing historical expected traffic distribution against live sliding window observed volume.
                </p>
              </div>

              <div className="flex items-center gap-4 text-xs font-mono">
                <div className="flex items-center gap-1.5 text-purple-400">
                  <div className="w-3 h-3 rounded-sm bg-purple-500/30 border border-purple-500" />
                  Baseline Expected (%)
                </div>
                <div className="flex items-center gap-1.5 text-cyan-400">
                  <div className="w-3 h-3 rounded-sm bg-cyan-500/30 border border-cyan-500" />
                  Observed Actual (%)
                </div>
              </div>
            </div>

            {/* Custom SVG Bar Chart */}
            <div className="h-48 w-full pt-4 flex items-end gap-1.5">
              {profile.diurnal_chart_data.labels.map((label, idx) => {
                const baseVal = profile.diurnal_chart_data.baseline_distribution[idx] || 0;
                const obsVal = profile.diurnal_chart_data.observed_distribution[idx] || 0;
                const maxVal = 10;
                const baseHeight = Math.min(100, (baseVal / maxVal) * 100);
                const obsHeight = Math.min(100, (obsVal / maxVal) * 100);

                return (
                  <div key={idx} className="flex-1 flex flex-col items-center h-full justify-end group relative">
                    {/* Tooltip on hover */}
                    <div className="absolute -top-10 opacity-0 group-hover:opacity-100 transition-opacity bg-slate-950 border border-slate-800 text-[10px] text-slate-200 px-2 py-1 rounded pointer-events-none z-10 whitespace-nowrap shadow-xl">
                      {label} | Base: {baseVal}% | Obs: {obsVal}%
                    </div>

                    <div className="w-full flex items-end gap-0.5 h-full">
                      <div
                        style={{ height: `${baseHeight}%` }}
                        className="w-1/2 rounded-t bg-purple-500/40 border-t border-purple-400 group-hover:bg-purple-500/70 transition-all"
                      />
                      <div
                        style={{ height: `${obsHeight || 4}%` }}
                        className="w-1/2 rounded-t bg-cyan-500/40 border-t border-cyan-400 group-hover:bg-cyan-500/70 transition-all"
                      />
                    </div>
                    <span className="text-[9px] font-mono text-slate-500 mt-1 truncate max-w-full">
                      {label.replace(':00', 'h')}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Endpoint Distribution & Behavioral Alerts */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Learned Popular Endpoints */}
            <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-4">
              <h3 className="text-base font-bold text-white flex items-center gap-2">
                <BarChart2 className="w-5 h-5 text-cyan-400" />
                Learned Normal Endpoint Popularity
              </h3>

              <div className="space-y-3">
                {Object.entries(profile.baseline.popular_endpoints).map(([ep, pct], idx) => (
                  <div key={idx} className="space-y-1">
                    <div className="flex justify-between text-xs font-mono">
                      <span className="text-slate-300">{ep}</span>
                      <span className="text-cyan-400">{pct}%</span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                      <div
                        style={{ width: `${pct * 2.5}%` }}
                        className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-blue-500"
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Behavioral Alerts */}
            <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-4">
              <h3 className="text-base font-bold text-white flex items-center gap-2">
                <AlertTriangle className="w-5 h-5 text-amber-400" />
                Behavioral Deviation Alerts ({profile.recent_alerts.length})
              </h3>

              <div className="space-y-3 max-h-64 overflow-y-auto pr-1">
                {profile.recent_alerts.length === 0 ? (
                  <p className="text-xs text-slate-500 italic py-4 text-center">
                    No active behavioral deviation alerts. Traffic conforms to historical baseline.
                  </p>
                ) : (
                  profile.recent_alerts.map(alert => (
                    <div key={alert.id} className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-mono text-cyan-400 font-semibold">{alert.source_ip}</span>
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-950/60 text-amber-300 border border-amber-500/30">
                          Deviation: {alert.deviation_score}/100
                        </span>
                      </div>
                      <p className="text-xs text-slate-300">{alert.details}</p>
                      <div className="flex justify-between text-[11px] text-slate-500 font-mono pt-1">
                        <span>{alert.deviation_type}</span>
                        <span>{alert.timestamp}</span>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
