import React, { useState, useEffect } from 'react';
import {
  Fingerprint,
  ShieldAlert,
  Network,
  AlertTriangle,
  Search,
  CheckCircle2,
  RefreshCw,
  ExternalLink,
  Ban,
  Filter,
  Flame,
  Activity,
  Layers,
  ChevronRight,
  Clock,
  Tag
} from 'lucide-react';
import {
  FingerprintCluster,
  IntelligenceMetrics,
  UserRole
} from '../../types/security';
import {
  fetchFingerprints,
  fetchFingerprintDetails,
  fetchIntelligenceStats,
  blockCorrelatedIp,
  blockAllCorrelatedIps
} from '../../services/liveApi';

interface AttackerIntelligenceViewProps {
  userRole: UserRole;
  onNavigateToIps?: () => void;
  onNavigateToEvents?: () => void;
}

export const AttackerIntelligenceView: React.FC<AttackerIntelligenceViewProps> = ({
  userRole,
  onNavigateToIps,
  onNavigateToEvents
}) => {
  const [clusters, setClusters] = useState<FingerprintCluster[]>([]);
  const [metrics, setMetrics] = useState<IntelligenceMetrics>({
    total_fingerprints: 0,
    multi_ip_campaigns: 0,
    high_confidence_clusters: 0,
    medium_confidence_clusters: 0,
    pending_analyst_reviews: 0,
    average_similarity_pct: 0
  });
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [confidenceFilter, setConfidenceFilter] = useState('');
  const [multiIpOnly, setMultiIpOnly] = useState(false);
  const [selectedCluster, setSelectedCluster] = useState<FingerprintCluster | null>(null);
  const [actionLoading, setActionLoading] = useState(false);
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  const loadData = async () => {
    try {
      setLoading(true);
      const [fpsData, stats] = await Promise.all([
        fetchFingerprints({
          confidence: confidenceFilter || undefined,
          search: searchQuery || undefined,
          multi_ip_only: multiIpOnly
        }),
        fetchIntelligenceStats()
      ]);
      setClusters(fpsData.fingerprints);
      setMetrics(stats);
    } catch (err) {
      console.error('Failed to load intelligence data:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
    const interval = setInterval(loadData, 5000);
    return () => clearInterval(interval);
  }, [confidenceFilter, multiIpOnly]);

  const handleOpenCluster = async (fpId: string) => {
    try {
      const details = await fetchFingerprintDetails(fpId);
      setSelectedCluster(details);
      setActionMessage(null);
    } catch (err) {
      console.error('Failed to load cluster details:', err);
    }
  };

  const handleBlockSingleIp = async (ip: string) => {
    if (!selectedCluster) return;
    if (!confirm(`Are you sure you want to quarantine IP ${ip} based on attacker fingerprint ${selectedCluster.fingerprint_id}?`)) {
      return;
    }
    try {
      setActionLoading(true);
      await blockCorrelatedIp(selectedCluster.fingerprint_id, ip);
      setActionMessage(`IP ${ip} quarantined successfully.`);
      const updated = await fetchFingerprintDetails(selectedCluster.fingerprint_id);
      setSelectedCluster(updated);
      loadData();
    } catch (err) {
      alert(`Action failed: ${err}`);
    } finally {
      setActionLoading(false);
    }
  };

  const handleBlockAllIps = async () => {
    if (!selectedCluster) return;
    if (!confirm(`WARNING: Quarantine ALL ${selectedCluster.observed_ips.length} IP addresses associated with campaign ${selectedCluster.fingerprint_id}?`)) {
      return;
    }
    try {
      setActionLoading(true);
      await blockAllCorrelatedIps(selectedCluster.fingerprint_id);
      setActionMessage(`All ${selectedCluster.observed_ips.length} correlated IP addresses quarantined successfully.`);
      const updated = await fetchFingerprintDetails(selectedCluster.fingerprint_id);
      setSelectedCluster(updated);
      loadData();
    } catch (err) {
      alert(`Action failed: ${err}`);
    } finally {
      setActionLoading(false);
    }
  };

  const filteredClusters = clusters.filter(c => {
    if (!searchQuery) return true;
    const q = searchQuery.toLowerCase();
    const matchId = c.fingerprint_id.toLowerCase().includes(q);
    const matchIp = c.observed_ips.some(ip => ip.toLowerCase().includes(q));
    const matchAttack = c.attack_categories.some(cat => cat.toLowerCase().includes(q));
    return matchId || matchIp || matchAttack;
  });

  return (
    <div className="p-6 lg:p-8 space-y-6 max-w-7xl mx-auto">
      {/* View Header */}
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 border-b border-slate-800 pb-5">
        <div>
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
              <Fingerprint className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-tight text-white flex items-center gap-2">
                Attacker Behavioral Intelligence
                <span className="px-2.5 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
                  SENTRIQ 2.0
                </span>
              </h1>
              <p className="text-xs text-slate-400 mt-0.5">
                Multi-signal behavioral correlation across rotating IP addresses
              </p>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={loadData}
            className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 hover:bg-slate-800 text-xs font-mono text-slate-300 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* Metrics Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-[11px] font-mono uppercase tracking-wider">Identified Fingerprints</span>
            <Layers className="w-4 h-4 text-cyan-400" />
          </div>
          <p className="text-2xl font-bold font-mono text-white mt-1.5">{metrics.total_fingerprints}</p>
          <p className="text-[11px] text-slate-500 mt-1">Unique behavioral profiles</p>
        </div>

        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-[11px] font-mono uppercase tracking-wider text-purple-400">Multi-IP Campaigns</span>
            <Network className="w-4 h-4 text-purple-400" />
          </div>
          <p className="text-2xl font-bold font-mono text-purple-300 mt-1.5">{metrics.multi_ip_campaigns}</p>
          <p className="text-[11px] text-slate-500 mt-1">Rotating across &ge; 2 IPs</p>
        </div>

        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-[11px] font-mono uppercase tracking-wider text-rose-400">High Confidence</span>
            <Flame className="w-4 h-4 text-rose-400" />
          </div>
          <p className="text-2xl font-bold font-mono text-rose-400 mt-1.5">{metrics.high_confidence_clusters}</p>
          <p className="text-[11px] text-slate-500 mt-1">&ge; 3 Independent Signals</p>
        </div>

        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-[11px] font-mono uppercase tracking-wider text-amber-400">Reviews Recommended</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <p className="text-2xl font-bold font-mono text-amber-300 mt-1.5">{metrics.pending_analyst_reviews}</p>
          <p className="text-[11px] text-slate-500 mt-1">Aggregate risk &ge; 60</p>
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 flex flex-col md:flex-row items-center justify-between gap-4 font-mono text-xs">
        <div className="flex flex-wrap items-center gap-3 w-full md:w-auto">
          <div className="relative flex-1 md:w-64">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search by IP, FP-ID, or attack..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="flex items-center gap-2">
            <Filter className="w-3.5 h-3.5 text-slate-400" />
            <select
              value={confidenceFilter}
              onChange={(e) => setConfidenceFilter(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="">All Confidence Levels</option>
              <option value="HIGH">HIGH Confidence</option>
              <option value="MEDIUM">MEDIUM Confidence</option>
              <option value="LOW">LOW Confidence</option>
            </select>
          </div>

          <label className="flex items-center gap-2 text-slate-300 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={multiIpOnly}
              onChange={(e) => setMultiIpOnly(e.target.checked)}
              className="rounded bg-slate-950 border-slate-700 text-cyan-500 focus:ring-0"
            />
            <span>Multi-IP Only</span>
          </label>
        </div>

        <div className="text-[11px] text-slate-400">
          Showing <span className="font-bold text-white">{filteredClusters.length}</span> clusters
        </div>
      </div>

      {/* Clusters Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-2xl">
        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead className="bg-slate-950/80 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3.5">Fingerprint ID</th>
                <th className="p-3.5">Correlated IPs</th>
                <th className="p-3.5">Attack Categories</th>
                <th className="p-3.5">Similarity</th>
                <th className="p-3.5">Confidence</th>
                <th className="p-3.5">Events</th>
                <th className="p-3.5">First / Last Seen</th>
                <th className="p-3.5">Aggregate Risk</th>
                <th className="p-3.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filteredClusters.length === 0 ? (
                <tr>
                  <td colSpan={9} className="p-8 text-center text-slate-500 font-sans">
                    No matching attacker behavioral clusters detected.
                  </td>
                </tr>
              ) : (
                filteredClusters.map((cluster) => {
                  const confBadgeClass =
                    cluster.confidence_level === 'HIGH'
                      ? 'bg-rose-500/10 text-rose-400 border-rose-500/30 font-bold'
                      : cluster.confidence_level === 'MEDIUM'
                      ? 'bg-amber-500/10 text-amber-400 border-amber-500/30 font-bold'
                      : 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30';

                  const riskColor =
                    cluster.aggregate_risk >= 80
                      ? 'text-rose-400'
                      : cluster.aggregate_risk >= 60
                      ? 'text-amber-400'
                      : 'text-cyan-400';

                  return (
                    <tr key={cluster.fingerprint_id} className="hover:bg-slate-800/40 transition">
                      <td className="p-3.5 font-bold text-cyan-300">
                        {cluster.fingerprint_id}
                      </td>

                      <td className="p-3.5">
                        {cluster.correlated_ips_count > 1 ? (
                          <div className="flex items-center gap-1.5">
                            <span className="px-2 py-0.5 rounded bg-purple-500/20 text-purple-300 font-bold border border-purple-500/30">
                              {cluster.correlated_ips_count} IPs
                            </span>
                            <span className="text-[11px] text-slate-400 truncate max-w-[140px]">
                              {cluster.observed_ips.slice(0, 2).join(', ')}
                              {cluster.correlated_ips_count > 2 ? '...' : ''}
                            </span>
                          </div>
                        ) : (
                          <span className="text-slate-300">{cluster.observed_ips[0] || '127.0.0.1'}</span>
                        )}
                      </td>

                      <td className="p-3.5">
                        <div className="flex flex-wrap gap-1">
                          {cluster.attack_categories.map((cat, i) => (
                            <span key={i} className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px]">
                              {cat}
                            </span>
                          ))}
                        </div>
                      </td>

                      <td className="p-3.5">
                        <div className="flex items-center gap-2">
                          <div className="w-14 bg-slate-800 h-1.5 rounded-full overflow-hidden">
                            <div
                              className="bg-cyan-400 h-full"
                              style={{ width: `${cluster.similarity_score}%` }}
                            />
                          </div>
                          <span className="text-slate-300">{cluster.similarity_score}%</span>
                        </div>
                      </td>

                      <td className="p-3.5">
                        <span className={`px-2 py-0.5 rounded border text-[10px] ${confBadgeClass}`}>
                          {cluster.confidence_level}
                        </span>
                      </td>

                      <td className="p-3.5 font-bold text-slate-200">
                        {cluster.total_events}
                      </td>

                      <td className="p-3.5 text-slate-400 text-[10px]">
                        <div>{cluster.first_seen}</div>
                        <div className="text-slate-500">{cluster.last_seen}</div>
                      </td>

                      <td className="p-3.5">
                        <div className="flex items-center gap-1.5">
                          <span className={`font-bold ${riskColor}`}>{cluster.aggregate_risk}</span>
                          {cluster.recommend_review && (
                            <span className="px-1.5 py-0.2 rounded bg-amber-500/10 text-amber-400 border border-amber-500/30 text-[9px] font-bold">
                              REVIEW
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="p-3.5 text-right">
                        <button
                          onClick={() => handleOpenCluster(cluster.fingerprint_id)}
                          className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-cyan-400 hover:text-cyan-300 rounded border border-slate-700 transition"
                        >
                          Investigate
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Investigation Modal */}
      {selectedCluster && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-4xl w-full max-h-[90vh] flex flex-col overflow-hidden shadow-2xl">
            
            {/* Modal Header */}
            <div className="p-5 border-b border-slate-800 flex justify-between items-center bg-slate-950">
              <div className="flex items-center gap-3">
                <span className="p-2 rounded-lg bg-cyan-500/10 text-cyan-400 font-mono font-bold text-sm">
                  {selectedCluster.fingerprint_id}
                </span>
                <div>
                  <h2 className="text-base font-bold text-white">Attacker Behavioral Investigation</h2>
                  <p className="text-xs text-slate-400">Cross-IP correlation & multi-signal attribution analysis</p>
                </div>
              </div>
              <button
                onClick={() => setSelectedCluster(null)}
                className="text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800 text-lg"
              >
                &times;
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-6 overflow-y-auto space-y-6 font-mono text-xs">
              
              {actionMessage && (
                <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>{actionMessage}</span>
                </div>
              )}

              {/* KPI Strip */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <span className="text-[10px] text-slate-500">CONFIDENCE LEVEL</span>
                  <div className="mt-1 font-bold text-sm text-cyan-400">
                    {selectedCluster.confidence_level}
                  </div>
                </div>
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <span className="text-[10px] text-slate-500">AGGREGATE RISK</span>
                  <div className="mt-1 font-bold text-sm text-rose-400">
                    {selectedCluster.aggregate_risk} / 100
                  </div>
                </div>
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <span className="text-[10px] text-slate-500">CORRELATED IPS</span>
                  <div className="mt-1 font-bold text-sm text-purple-400">
                    {selectedCluster.correlated_ips_count}
                  </div>
                </div>
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <span className="text-[10px] text-slate-500">TOTAL EVENTS</span>
                  <div className="mt-1 font-bold text-sm text-white">
                    {selectedCluster.total_events}
                  </div>
                </div>
              </div>

              {/* Correlated Behavioral Signals */}
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-4">
                <h3 className="text-xs font-semibold text-slate-300 uppercase mb-2 font-sans flex items-center gap-2">
                  <Activity className="w-3.5 h-3.5 text-cyan-400" />
                  Independent Correlated Signals
                </h3>
                <div className="flex flex-wrap gap-2">
                  {selectedCluster.correlated_signals.length > 0 ? (
                    selectedCluster.correlated_signals.map((sig, i) => (
                      <span key={i} className="px-2 py-1 rounded bg-slate-900 border border-slate-800 text-slate-300 text-[10px]">
                        {sig}
                      </span>
                    ))
                  ) : (
                    <span className="text-slate-500 text-[10px]">Baseline single-signal profile</span>
                  )}
                </div>
              </div>

              {/* Correlated Source IPs with Administrative Controls */}
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
                <div className="flex justify-between items-center">
                  <h3 className="text-xs font-semibold text-slate-300 uppercase font-sans flex items-center gap-2">
                    <Network className="w-3.5 h-3.5 text-purple-400" />
                    Observed Source IP Addresses
                  </h3>
                  {userRole === 'ADMIN' && selectedCluster.observed_ips.length > 1 && (
                    <button
                      onClick={handleBlockAllIps}
                      disabled={actionLoading}
                      className="px-2.5 py-1 bg-rose-600/80 hover:bg-rose-600 disabled:opacity-50 text-white rounded text-[11px] font-semibold transition flex items-center gap-1.5"
                    >
                      <Ban className="w-3 h-3" />
                      Quarantine Entire Campaign
                    </button>
                  )}
                </div>

                <div className="space-y-2">
                  {selectedCluster.observed_ips_details?.map((ipDetail) => (
                    <div
                      key={ipDetail.ip_address}
                      className="flex items-center justify-between p-2.5 rounded bg-slate-900 border border-slate-800"
                    >
                      <div className="flex items-center gap-2.5">
                        <span className="font-bold text-slate-200">{ipDetail.ip_address}</span>
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] ${
                            ipDetail.is_blocked
                              ? 'bg-rose-500/10 text-rose-400 border border-rose-500/30'
                              : 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                          }`}
                        >
                          {ipDetail.status}
                        </span>
                      </div>

                      {userRole === 'ADMIN' && !ipDetail.is_blocked ? (
                        <button
                          onClick={() => handleBlockSingleIp(ipDetail.ip_address)}
                          disabled={actionLoading}
                          className="px-2 py-1 bg-rose-600/70 hover:bg-rose-600 text-white rounded text-[10px] transition"
                        >
                          Quarantine IP
                        </button>
                      ) : (
                        <span className="text-slate-500 text-[10px]">
                          {ipDetail.is_blocked ? 'Quarantined' : 'Read-only'}
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* Activity Timeline */}
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
                <h3 className="text-xs font-semibold text-slate-300 uppercase font-sans flex items-center gap-2">
                  <Clock className="w-3.5 h-3.5 text-cyan-400" />
                  Correlated Incident Timeline
                </h3>
                <div className="space-y-2 max-h-56 overflow-y-auto">
                  {selectedCluster.activity_timeline.map((item, idx) => (
                    <div
                      key={idx}
                      className="p-2.5 rounded bg-slate-900 border border-slate-800 flex justify-between items-center text-[11px]"
                    >
                      <div className="space-y-0.5">
                        <div>
                          <span className="text-slate-500 font-bold">[#{item.event_id}]</span>{' '}
                          <span className="text-slate-400">{item.timestamp}</span> &bull;{' '}
                          <span className="text-cyan-400 font-bold">{item.ip_address}</span>
                        </div>
                        <div className="text-slate-300">
                          {item.method} {item.endpoint_category}
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="text-rose-400 font-bold">{item.attack_type}</span>
                        <span className="px-1.5 py-0.5 rounded bg-slate-800 text-[10px] font-bold text-slate-300">
                          Risk {item.risk_score}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

            </div>

            {/* Modal Footer */}
            <div className="p-4 border-t border-slate-800 bg-slate-950 flex justify-end">
              <button
                onClick={() => setSelectedCluster(null)}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-white rounded-lg text-xs font-semibold transition"
              >
                Close Investigation
              </button>
            </div>

          </div>
        </div>
      )}
    </div>
  );
};
