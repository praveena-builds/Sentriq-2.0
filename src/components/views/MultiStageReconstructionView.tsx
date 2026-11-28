import React, { useState, useEffect } from 'react';
import {
  GitFork,
  Activity,
  ShieldAlert,
  Server,
  Globe,
  RefreshCw,
  Search,
  Filter,
  Info,
  ChevronRight,
  X,
  ExternalLink,
  Layers,
  Zap,
  Clock,
  Fingerprint,
  CheckCircle2,
  AlertTriangle,
  HelpCircle,
  ShieldCheck,
  ShieldX,
  Eye,
  Sliders,
  Sparkles
} from 'lucide-react';
import {
  ReconstructionData,
  ReconstructionNode,
  ReconstructionEdge,
  ReconstructionCampaign,
  ReconstructionPath,
  ReconstructionTimelineItem,
  UserRole
} from '../../types/security';
import { fetchReconstructionData } from '../../services/liveApi';

interface MultiStageReconstructionViewProps {
  userRole: UserRole;
}

export const MultiStageReconstructionView: React.FC<MultiStageReconstructionViewProps> = ({ userRole }) => {
  const [data, setData] = useState<ReconstructionData | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [selectedNode, setSelectedNode] = useState<ReconstructionNode | null>(null);
  const [selectedCampaign, setSelectedCampaign] = useState<string>('ALL');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [minConfidence, setMinConfidence] = useState<number>(0.35);
  const [activeTab, setActiveTab] = useState<'graph' | 'timeline' | 'campaigns' | 'cross-ip'>('graph');

  const STAGE_COLORS: Record<string, { bg: string; border: string; text: string; dot: string }> = {
    INITIAL_ACCESS: { bg: 'bg-blue-950/40', border: 'border-blue-500/30', text: 'text-blue-400', dot: '#3b82f6' },
    RECONNAISSANCE: { bg: 'bg-cyan-950/40', border: 'border-cyan-500/30', text: 'text-cyan-400', dot: '#06b6d4' },
    AUTHENTICATION_ABUSE: { bg: 'bg-amber-950/40', border: 'border-amber-500/30', text: 'text-amber-400', dot: '#f59e0b' },
    PRIVILEGE_ESCALATION: { bg: 'bg-orange-950/40', border: 'border-orange-500/30', text: 'text-orange-400', dot: '#f97316' },
    SENSITIVE_RESOURCE_ACCESS: { bg: 'bg-rose-950/40', border: 'border-rose-500/30', text: 'text-rose-400', dot: '#f43f5e' },
    DATA_EXFILTRATION: { bg: 'bg-purple-950/40', border: 'border-purple-500/30', text: 'text-purple-400', dot: '#a855f7' },
    UNKNOWN: { bg: 'bg-slate-900', border: 'border-slate-700', text: 'text-slate-400', dot: '#64748b' }
  };

  const CLASSIFICATION_BADGES: Record<string, { label: string; color: string; desc: string }> = {
    OBSERVED: { label: 'Observed Event', color: 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300', desc: 'Directly captured by rules/ML' },
    CORRELATED: { label: 'Correlated Event', color: 'bg-cyan-950/60 border-cyan-500/40 text-cyan-300', desc: 'Correlated through verified shared evidence' },
    INFERRED: { label: 'Inferred Stage', color: 'bg-amber-950/60 border-amber-500/40 text-amber-300', desc: 'Analytically deduced progression (unconfirmed)' },
    CONFIRMED_OUTCOME: { label: 'Confirmed Outcome', color: 'bg-rose-950/60 border-rose-500/40 text-rose-300', desc: 'Enforced mitigation (Blocked/Quarantined)' },
    UNKNOWN_ACTIVITY: { label: 'Unknown Activity', color: 'bg-slate-900 border-slate-700 text-slate-400', desc: 'Ambiguous baseline traffic' }
  };

  const loadReconstruction = async () => {
    setIsLoading(true);
    try {
      const res = await fetchReconstructionData(severityFilter, minConfidence, selectedCampaign);
      setData(res);
      if (res.graph.nodes.length > 0 && !selectedNode) {
        setSelectedNode(res.graph.nodes[0]);
      }
    } catch (err) {
      console.error('Failed to load attack reconstruction:', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    void loadReconstruction();
  }, [severityFilter, minConfidence, selectedCampaign]);

  // Coordinate computation for SVG Graph Layout
  const getNodeCoordinates = (index: number, total: number, nodeType: string, stage: string) => {
    const width = 840;
    const height = 480;
    const centerX = width / 2;
    const centerY = height / 2;

    if (nodeType === 'IP_ADDRESS') {
      const radius = 290;
      const angle = (index / Math.max(total, 1)) * Math.PI - Math.PI / 2;
      return { x: centerX - radius * Math.cos(angle), y: centerY + radius * Math.sin(angle) * 0.7 };
    } else if (nodeType === 'ENDPOINT') {
      const radius = 290;
      const angle = (index / Math.max(total, 1)) * Math.PI - Math.PI / 2;
      return { x: centerX + radius * Math.cos(angle), y: centerY + radius * Math.sin(angle) * 0.7 };
    } else if (nodeType === 'SECURITY_EVENT') {
      const stageOffsets: Record<string, number> = {
        INITIAL_ACCESS: -260,
        RECONNAISSANCE: -160,
        AUTHENTICATION_ABUSE: -60,
        PRIVILEGE_ESCALATION: 40,
        SENSITIVE_RESOURCE_ACCESS: 150,
        DATA_EXFILTRATION: 260,
        UNKNOWN: 0
      };
      const xOffset = stageOffsets[stage] || 0;
      const yOffset = ((index % 3) - 1) * 75;
      return { x: centerX + xOffset, y: centerY + yOffset };
    } else {
      const radius = 180;
      const angle = (index / Math.max(total, 1)) * 2 * Math.PI;
      return { x: centerX + radius * Math.cos(angle), y: centerY + radius * Math.sin(angle) };
    }
  };

  return (
    <div className="p-8 space-y-8 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-cyan-500/10 pb-6">
        <div className="flex items-center gap-3">
          <div className="p-3 rounded-xl bg-cyan-500/10 border border-cyan-500/20 text-cyan-400">
            <GitFork className="w-6 h-6 animate-pulse" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-3">
              Multi-Stage Attack Reconstruction
              <span className="text-xs px-2.5 py-0.5 rounded-full border border-cyan-500/30 bg-cyan-950/50 text-cyan-300 font-mono">
                GRAPH ANALYTICS ENGINE
              </span>
            </h1>
            <p className="text-sm text-slate-400 mt-1">
              Reconstructs multi-step attack sequences across time, endpoints, and disparate IP origins using directed graph analysis.
            </p>
          </div>
        </div>

        {/* Global Controls */}
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2 bg-slate-900 border border-slate-800 rounded-xl px-3 py-1.5 text-xs text-slate-300">
            <Filter className="w-3.5 h-3.5 text-slate-400" />
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="bg-transparent border-none text-slate-200 focus:outline-none cursor-pointer"
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical Only</option>
              <option value="HIGH">High & Above</option>
              <option value="MEDIUM">Medium & Above</option>
            </select>
          </div>

          <div className="flex items-center gap-2 bg-slate-900 border border-slate-800 rounded-xl px-3 py-1.5 text-xs text-slate-300">
            <Sliders className="w-3.5 h-3.5 text-slate-400" />
            <span className="text-slate-400">Min Conf:</span>
            <select
              value={minConfidence}
              onChange={(e) => setMinConfidence(parseFloat(e.target.value))}
              className="bg-transparent border-none text-slate-200 focus:outline-none cursor-pointer"
            >
              <option value="0.20">20% (Broad)</option>
              <option value="0.35">35% (Default)</option>
              <option value="0.50">50% (Strict)</option>
              <option value="0.75">75% (High Conf)</option>
            </select>
          </div>

          <button
            onClick={loadReconstruction}
            className="p-2.5 rounded-xl bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-all cursor-pointer"
            title="Refresh Reconstruction"
          >
            <RefreshCw className={`w-4 h-4 ${isLoading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Summary Cards */}
      {data && (
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
          <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 backdrop-blur-sm">
            <span className="text-xs font-mono text-slate-400 uppercase tracking-wider">Campaigns</span>
            <div className="text-2xl font-bold text-white mt-1">{data.summary.total_reconstructed_campaigns}</div>
            <div className="text-xs text-cyan-400 mt-1 font-mono">Reconstructed</div>
          </div>

          <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 backdrop-blur-sm">
            <span className="text-xs font-mono text-slate-400 uppercase tracking-wider">Multi-IP Attacks</span>
            <div className="text-2xl font-bold text-amber-400 mt-1">{data.summary.multi_ip_campaigns_count}</div>
            <div className="text-xs text-slate-400 mt-1 font-mono">Cross-IP Links</div>
          </div>

          <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 backdrop-blur-sm">
            <span className="text-xs font-mono text-slate-400 uppercase tracking-wider">Critical Impact</span>
            <div className="text-2xl font-bold text-rose-400 mt-1">{data.summary.critical_campaigns_count}</div>
            <div className="text-xs text-slate-400 mt-1 font-mono">Quarantined</div>
          </div>

          <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 backdrop-blur-sm">
            <span className="text-xs font-mono text-slate-400 uppercase tracking-wider">Graph Topology</span>
            <div className="text-2xl font-bold text-white mt-1">{data.graph.total_nodes} <span className="text-xs font-normal text-slate-400">/ {data.graph.total_edges}e</span></div>
            <div className="text-xs text-slate-400 mt-1 font-mono">Nodes / Edges</div>
          </div>

          <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 backdrop-blur-sm">
            <span className="text-xs font-mono text-slate-400 uppercase tracking-wider">Stage Coverage</span>
            <div className="text-2xl font-bold text-purple-400 mt-1">{data.summary.stage_coverage_percentage}%</div>
            <div className="text-xs text-slate-400 mt-1 font-mono">{data.summary.attack_stages_represented.length} / 6 Stages</div>
          </div>

          <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 backdrop-blur-sm">
            <span className="text-xs font-mono text-slate-400 uppercase tracking-wider">Path Confidence</span>
            <div className="text-2xl font-bold text-emerald-400 mt-1">{(data.summary.average_path_confidence * 100).toFixed(1)}%</div>
            <div className="text-xs text-slate-400 mt-1 font-mono">Explainable Avg</div>
          </div>
        </div>
      )}

      {/* Analytical Stage Pipeline Legend */}
      <div className="p-4 rounded-2xl bg-slate-900/40 border border-slate-800">
        <div className="flex items-center justify-between mb-3">
          <span className="text-xs font-mono text-slate-400 tracking-wider flex items-center gap-1.5 uppercase">
            <Layers className="w-3.5 h-3.5 text-cyan-400" />
            Analytical Attack Progression Pipeline (Non-guaranteed analytical stages)
          </span>
          <span className="text-xs text-slate-500 font-mono">
            Scientific Principle: Inferred stages are not displayed as confirmed attacks
          </span>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-6 gap-2">
          {[
            { stage: 'INITIAL_ACCESS', name: '1. Initial Access' },
            { stage: 'RECONNAISSANCE', name: '2. Reconnaissance' },
            { stage: 'AUTHENTICATION_ABUSE', name: '3. Auth Abuse' },
            { stage: 'PRIVILEGE_ESCALATION', name: '4. Privilege Escalation' },
            { stage: 'SENSITIVE_RESOURCE_ACCESS', name: '5. Resource Access' },
            { stage: 'DATA_EXFILTRATION', name: '6. Exfiltration' },
          ].map((item) => {
            const style = STAGE_COLORS[item.stage];
            const isRepresented = data?.summary.attack_stages_represented.includes(item.stage);
            return (
              <div
                key={item.stage}
                className={`p-2.5 rounded-xl border text-center transition-all ${
                  isRepresented
                    ? `${style.bg} ${style.border} ${style.text} shadow-[0_0_12px_rgba(0,0,0,0.3)]`
                    : 'bg-slate-950/40 border-slate-800/60 text-slate-600'
                }`}
              >
                <div className="text-xs font-bold font-mono">{item.name}</div>
                <div className="text-[10px] mt-0.5 opacity-80 font-mono">
                  {isRepresented ? 'ACTIVE IN TELEMETRY' : 'NO DETECTIONS'}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
        {[
          { id: 'graph', label: 'Interactive Attack Graph', icon: GitFork },
          { id: 'timeline', label: 'Attack Stage Timeline', icon: Clock },
          { id: 'campaigns', label: 'Reconstructed Campaigns', icon: ShieldAlert },
          { id: 'cross-ip', label: 'Cross-IP Behavioral Correlation', icon: Fingerprint },
        ].map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id as any)}
              className={`flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-medium transition-all cursor-pointer ${
                isActive
                  ? 'bg-cyan-500/15 border border-cyan-500/30 text-cyan-300'
                  : 'text-slate-400 hover:text-white hover:bg-slate-900 border border-transparent'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* TAB 1: INTERACTIVE ATTACK GRAPH */}
      {activeTab === 'graph' && data && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Main SVG Graph Canvas */}
          <div className="lg:col-span-2 p-6 rounded-2xl bg-[#030712] border border-cyan-500/20 shadow-[0_0_30px_rgba(0,0,0,0.5)] flex flex-col justify-between min-h-[540px]">
            <div className="flex items-center justify-between mb-4 pb-3 border-b border-slate-800/80">
              <div className="flex items-center gap-3 text-xs font-mono">
                <span className="flex items-center gap-1.5 text-blue-400">
                  <span className="w-2.5 h-2.5 rounded-full bg-blue-400" />
                  Initial Access
                </span>
                <span className="flex items-center gap-1.5 text-cyan-400">
                  <span className="w-2.5 h-2.5 rounded-full bg-cyan-400" />
                  Recon
                </span>
                <span className="flex items-center gap-1.5 text-amber-400">
                  <span className="w-2.5 h-2.5 rounded-full bg-amber-400" />
                  Auth
                </span>
                <span className="flex items-center gap-1.5 text-rose-400">
                  <span className="w-2.5 h-2.5 rounded-full bg-rose-400" />
                  Resource/Exfil
                </span>
              </div>
              <div className="text-xs text-slate-500 font-mono">
                Directed Multi-Entity DAG
              </div>
            </div>

            {/* SVG Visualizer */}
            <div className="relative w-full h-[420px] overflow-hidden rounded-xl bg-slate-950/80 border border-slate-900 flex items-center justify-center">
              <svg className="w-full h-full" viewBox="0 0 840 480">
                <defs>
                  <marker
                    id="arrow-progression"
                    viewBox="0 0 10 10"
                    refX="18"
                    refY="5"
                    markerWidth="6"
                    markerHeight="6"
                    orient="auto-start-reverse"
                  >
                    <path d="M 0 0 L 10 5 L 0 10 z" fill="#06b6d4" />
                  </marker>
                  <marker
                    id="arrow-structural"
                    viewBox="0 0 10 10"
                    refX="16"
                    refY="5"
                    markerWidth="5"
                    markerHeight="5"
                    orient="auto-start-reverse"
                  >
                    <path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b" />
                  </marker>
                </defs>

                {/* Render Edges */}
                {data.graph.edges.map((edge, idx) => {
                  const sourceNode = data.graph.nodes.find((n) => n.id === edge.source);
                  const targetNode = data.graph.nodes.find((n) => n.id === edge.target);
                  if (!sourceNode || !targetNode) return null;

                  const sIdx = data.graph.nodes.indexOf(sourceNode);
                  const tIdx = data.graph.nodes.indexOf(targetNode);
                  const sCoords = getNodeCoordinates(sIdx, data.graph.nodes.length, sourceNode.node_type, sourceNode.stage);
                  const tCoords = getNodeCoordinates(tIdx, data.graph.nodes.length, targetNode.node_type, targetNode.stage);

                  const isProgression = edge.relationship_type === 'POSSIBLE_ATTACK_PROGRESSION' || edge.relationship_type === 'TEMPORAL_SEQUENCE';
                  const strokeColor = isProgression ? '#06b6d4' : edge.relationship_type === 'SIMILAR_BEHAVIOR' ? '#f59e0b' : '#334155';
                  const strokeWidth = Math.max(1, edge.confidence_score * 3);

                  return (
                    <g key={`edge-${idx}`}>
                      <line
                        x1={sCoords.x}
                        y1={sCoords.y}
                        x2={tCoords.x}
                        y2={tCoords.y}
                        stroke={strokeColor}
                        strokeWidth={strokeWidth}
                        strokeDasharray={isProgression ? '4 2' : undefined}
                        strokeOpacity={0.65}
                        markerEnd={isProgression ? 'url(#arrow-progression)' : 'url(#arrow-structural)'}
                      />
                    </g>
                  );
                })}

                {/* Render Nodes */}
                {data.graph.nodes.map((node, idx) => {
                  const coords = getNodeCoordinates(idx, data.graph.nodes.length, node.node_type, node.stage);
                  const isSelected = selectedNode?.id === node.id;
                  const style = STAGE_COLORS[node.stage] || STAGE_COLORS.UNKNOWN;
                  const isEvent = node.node_type === 'SECURITY_EVENT';

                  return (
                    <g
                      key={`node-${node.id}`}
                      transform={`translate(${coords.x}, ${coords.y})`}
                      className="cursor-pointer transition-all"
                      onClick={() => setSelectedNode(node)}
                    >
                      {/* Pulse Glow for Selected / Critical */}
                      {isSelected && (
                        <circle
                          r={isEvent ? 26 : 22}
                          className="animate-ping"
                          fill="none"
                          stroke={style.dot}
                          strokeWidth="2"
                          strokeOpacity={0.4}
                        />
                      )}

                      <circle
                        r={isEvent ? 18 : 14}
                        fill="#0b0f19"
                        stroke={isSelected ? '#38bdf8' : style.dot}
                        strokeWidth={isSelected ? 3 : 2}
                        className="transition-all hover:scale-125"
                      />

                      {/* Inner Dot */}
                      <circle
                        r={isEvent ? 8 : 5}
                        fill={style.dot}
                      />

                      {/* Label Text */}
                      <text
                        y={isEvent ? 28 : 24}
                        textAnchor="middle"
                        fill="#cbd5e1"
                        fontSize={10}
                        fontFamily="monospace"
                        className="pointer-events-none select-none font-semibold"
                      >
                        {node.label.length > 20 ? node.label.slice(0, 18) + '...' : node.label}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>

            <div className="flex items-center justify-between mt-3 text-xs text-slate-500 font-mono">
              <span>Click any node to inspect traceable evidence &amp; stage confidence</span>
              <span>NetworkX Compatibility: {data.graph.networkx_available ? 'ONLINE' : 'NATIVE ENGINE ACTIVE'}</span>
            </div>
          </div>

          {/* Node Inspector Drawer */}
          <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 backdrop-blur-sm flex flex-col justify-between">
            {selectedNode ? (
              <div className="space-y-5">
                <div className="flex items-center justify-between pb-3 border-b border-slate-800">
                  <div className="flex items-center gap-2">
                    <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-400">
                      <Zap className="w-4 h-4" />
                    </div>
                    <div>
                      <div className="text-sm font-bold text-white">{selectedNode.label}</div>
                      <div className="text-xs text-slate-400 font-mono">{selectedNode.node_type}</div>
                    </div>
                  </div>
                  <span className={`text-[10px] font-mono px-2 py-0.5 rounded-full border ${
                    selectedNode.severity === 'CRITICAL' ? 'bg-rose-950/60 border-rose-500/40 text-rose-300' :
                    selectedNode.severity === 'HIGH' ? 'bg-orange-950/60 border-orange-500/40 text-orange-300' :
                    'bg-slate-800 border-slate-700 text-slate-300'
                  }`}>
                    {selectedNode.severity} ({selectedNode.risk_score})
                  </span>
                </div>

                {/* Analytical Stage Classification */}
                <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2">
                  <div className="text-xs font-mono text-slate-400">Stage Classification</div>
                  <div className="flex items-center gap-2">
                    <span className={`text-xs px-2.5 py-1 rounded-lg border font-mono font-semibold ${
                      CLASSIFICATION_BADGES[selectedNode.classification]?.color || 'bg-slate-800 text-slate-300'
                    }`}>
                      {CLASSIFICATION_BADGES[selectedNode.classification]?.label || selectedNode.classification}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400">
                    {CLASSIFICATION_BADGES[selectedNode.classification]?.desc}
                  </p>
                </div>

                {/* Analytical Attack Stage */}
                <div className="space-y-1">
                  <div className="text-xs font-mono text-slate-400">Analytical Stage</div>
                  <div className={`p-2.5 rounded-xl border text-xs font-mono font-semibold ${STAGE_COLORS[selectedNode.stage]?.bg} ${STAGE_COLORS[selectedNode.stage]?.border} ${STAGE_COLORS[selectedNode.stage]?.text}`}>
                    {selectedNode.stage_display} (Stage #{selectedNode.stage_order})
                  </div>
                </div>

                {/* Node Properties */}
                <div className="space-y-2 text-xs font-mono">
                  <div className="text-slate-400">Observed Properties:</div>
                  <div className="space-y-1.5 p-3 rounded-xl bg-slate-950/60 border border-slate-900 text-slate-300">
                    {selectedNode.properties.source_ip && (
                      <div className="flex justify-between">
                        <span className="text-slate-500">Source Host:</span>
                        <span className="text-cyan-400">{selectedNode.properties.source_ip}</span>
                      </div>
                    )}
                    {selectedNode.properties.endpoint && (
                      <div className="flex justify-between">
                        <span className="text-slate-500">Target Endpoint:</span>
                        <span className="text-purple-400">{selectedNode.properties.endpoint}</span>
                      </div>
                    )}
                    {selectedNode.properties.method && (
                      <div className="flex justify-between">
                        <span className="text-slate-500">HTTP Method:</span>
                        <span>{selectedNode.properties.method}</span>
                      </div>
                    )}
                    {selectedNode.properties.action_taken && (
                      <div className="flex justify-between">
                        <span className="text-slate-500">Enforced Action:</span>
                        <span className={selectedNode.properties.action_taken === 'BLOCKED' ? 'text-rose-400' : 'text-slate-300'}>
                          {selectedNode.properties.action_taken}
                        </span>
                      </div>
                    )}
                    {selectedNode.properties.fingerprint_id && (
                      <div className="flex justify-between">
                        <span className="text-slate-500">Fingerprint ID:</span>
                        <span className="text-amber-400">{selectedNode.properties.fingerprint_id}</span>
                      </div>
                    )}
                  </div>
                </div>

                {/* Traceable Supporting Evidence */}
                {selectedNode.properties.detection_reason && (
                  <div className="space-y-1.5 text-xs font-mono">
                    <div className="text-slate-400">Traceable Evidence:</div>
                    <p className="p-3 rounded-xl bg-slate-950/60 border border-slate-900 text-slate-300 text-[11px] leading-relaxed">
                      {selectedNode.properties.detection_reason}
                    </p>
                  </div>
                )}
              </div>
            ) : (
              <div className="text-center py-16 text-slate-500 text-xs font-mono">
                Select a graph node to inspect details
              </div>
            )}

            <div className="pt-4 border-t border-slate-800 text-[11px] font-mono text-slate-500">
              Role: <span className="text-slate-300 font-bold">{userRole}</span> (RBAC Active)
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: ATTACK STAGE TIMELINE */}
      {activeTab === 'timeline' && data && (
        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 text-xs font-mono text-slate-400 flex items-center justify-between">
            <span>Chronologically Ordered Incident Progression Sequence ({data.timeline.length} events)</span>
            <span>Temporal Sequence Validator Active</span>
          </div>

          <div className="space-y-3">
            {data.timeline.map((item, idx) => {
              const stageStyle = STAGE_COLORS[item.stage] || STAGE_COLORS.UNKNOWN;
              const classBadge = CLASSIFICATION_BADGES[item.classification];

              return (
                <div
                  key={`timeline-${item.event_id}-${idx}`}
                  className="p-5 rounded-2xl bg-slate-900/40 border border-slate-800/80 hover:border-cyan-500/30 transition-all space-y-3"
                >
                  <div className="flex flex-col md:flex-row md:items-center justify-between gap-2 border-b border-slate-800/60 pb-3">
                    <div className="flex items-center gap-3">
                      <div className="w-8 h-8 rounded-xl bg-slate-800 border border-slate-700 flex items-center justify-center font-mono font-bold text-xs text-cyan-400">
                        #{idx + 1}
                      </div>
                      <div>
                        <div className="text-sm font-bold text-white flex items-center gap-2">
                          {item.attack_type}
                          <span className={`text-[10px] font-mono px-2 py-0.5 rounded-full border ${stageStyle.bg} ${stageStyle.border} ${stageStyle.text}`}>
                            {item.stage_display}
                          </span>
                        </div>
                        <div className="text-xs text-slate-400 font-mono mt-0.5">
                          {item.timestamp} UTC (Event #{item.event_id})
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      <span className={`text-xs px-2.5 py-1 rounded-lg border font-mono font-semibold ${classBadge?.color}`}>
                        {classBadge?.label}
                      </span>
                      <span className={`text-xs px-2.5 py-1 rounded-lg font-mono font-bold ${
                        item.severity === 'CRITICAL' ? 'bg-rose-950/80 text-rose-300 border border-rose-500/30' :
                        item.severity === 'HIGH' ? 'bg-orange-950/80 text-orange-300 border border-orange-500/30' :
                        'bg-slate-800 text-slate-300 border border-slate-700'
                      }`}>
                        Risk {item.risk_score}
                      </span>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs font-mono">
                    <div className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-900">
                      <span className="text-slate-500">Source Host:</span>
                      <div className="text-cyan-400 font-bold mt-0.5">{item.source_ip}</div>
                    </div>
                    <div className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-900">
                      <span className="text-slate-500">Target Endpoint:</span>
                      <div className="text-purple-400 font-bold mt-0.5">{item.endpoint}</div>
                    </div>
                    <div className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-900">
                      <span className="text-slate-500">Action Enforced:</span>
                      <div className={item.action_taken === 'BLOCKED' ? 'text-rose-400 font-bold mt-0.5' : 'text-slate-300 mt-0.5'}>
                        {item.action_taken}
                      </div>
                    </div>
                    <div className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-900">
                      <span className="text-slate-500">Campaign Cluster:</span>
                      <div className="text-amber-400 font-bold mt-0.5">{item.campaign_id || 'Standalone'}</div>
                    </div>
                  </div>

                  {item.detection_reason && (
                    <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-900 text-xs font-mono text-slate-300">
                      <span className="text-slate-500">Traceable Detection Evidence: </span>
                      {item.detection_reason}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* TAB 3: RECONSTRUCTED CAMPAIGNS */}
      {activeTab === 'campaigns' && data && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {data.campaigns.map((camp) => (
              <div
                key={camp.campaign_id}
                className="p-6 rounded-2xl bg-slate-900/50 border border-slate-800 space-y-4 hover:border-cyan-500/40 transition-all"
              >
                <div className="flex items-center justify-between pb-3 border-b border-slate-800">
                  <div className="flex items-center gap-2.5">
                    <div className="p-2 rounded-lg bg-amber-500/10 text-amber-400">
                      <ShieldAlert className="w-5 h-5" />
                    </div>
                    <div>
                      <div className="text-sm font-bold text-white">{camp.title}</div>
                      <div className="text-xs text-slate-400 font-mono">{camp.campaign_id}</div>
                    </div>
                  </div>
                  <span className={`text-xs px-2.5 py-1 rounded-lg font-mono font-bold ${
                    camp.severity === 'CRITICAL' ? 'bg-rose-950/80 text-rose-300 border border-rose-500/30' :
                    'bg-orange-950/80 text-orange-300 border border-orange-500/30'
                  }`}>
                    {camp.severity}
                  </span>
                </div>

                {/* Stage Progression Pills */}
                <div className="space-y-1.5">
                  <div className="text-xs font-mono text-slate-400">Reconstructed Stage Progression:</div>
                  <div className="flex flex-wrap items-center gap-2">
                    {camp.stage_progression.map((st, i) => (
                      <React.Fragment key={`${camp.campaign_id}-st-${i}`}>
                        <span className="text-[11px] font-mono px-2.5 py-1 rounded-lg bg-slate-800 border border-slate-700 text-slate-200">
                          {st.replace('_', ' ')}
                        </span>
                        {i < camp.stage_progression.length - 1 && (
                          <ChevronRight className="w-3.5 h-3.5 text-cyan-400" />
                        )}
                      </React.Fragment>
                    ))}
                  </div>
                </div>

                {/* Campaign Metadata */}
                <div className="grid grid-cols-2 gap-3 text-xs font-mono pt-2">
                  <div className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-900">
                    <span className="text-slate-500">Participating Hosts:</span>
                    <div className="text-cyan-400 font-bold mt-0.5">{camp.source_ips.join(', ')}</div>
                  </div>
                  <div className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-900">
                    <span className="text-slate-500">Events / Paths:</span>
                    <div className="text-white font-bold mt-0.5">{camp.event_ids.length} events / {camp.attack_paths.length} paths</div>
                  </div>
                  <div className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-900">
                    <span className="text-slate-500">First Seen:</span>
                    <div className="text-slate-300 mt-0.5">{camp.first_seen}</div>
                  </div>
                  <div className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-900">
                    <span className="text-slate-500">Relationship Confidence:</span>
                    <div className="text-emerald-400 font-bold mt-0.5">{(camp.confidence_score * 100).toFixed(1)}%</div>
                  </div>
                </div>

                {/* Cross IP Box */}
                {camp.cross_ip_evidence && (
                  <div className="p-3 rounded-xl bg-amber-950/30 border border-amber-500/20 text-xs font-mono text-amber-300">
                    <div className="font-bold flex items-center gap-1.5 mb-1">
                      <Fingerprint className="w-3.5 h-3.5" />
                      Multi-IP Behavioral Link Confirmed
                    </div>
                    <p className="text-[11px] text-amber-300/80">
                      {camp.cross_ip_evidence.corroboration}
                    </p>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 4: CROSS-IP BEHAVIORAL CORRELATION */}
      {activeTab === 'cross-ip' && data && (
        <div className="space-y-6">
          <div className="p-5 rounded-2xl bg-slate-900/50 border border-slate-800 space-y-3">
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              <Fingerprint className="w-4 h-4 text-cyan-400" />
              Multi-Signal Cross-IP Attack Correlation Safeguards
            </h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              SentriQ 2.0 enforces strict anti-hallucination policies for cross-IP correlation.
              Different IP addresses are <strong>never</strong> linked based on behavioral fingerprint similarity alone.
              A valid link requires multiple independent corroborating factors: behavioral similarity ($\ge 75\%$),
              common endpoint targeting, logical kill-chain progression, and verified temporal window constraints.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {data.graph.edges
              .filter((e) => e.relationship_type === 'SIMILAR_BEHAVIOR')
              .map((edge, idx) => (
                <div
                  key={`cross-ip-edge-${idx}`}
                  className="p-5 rounded-2xl bg-slate-900/40 border border-slate-800 space-y-3 hover:border-amber-500/40 transition-all"
                >
                  <div className="flex items-center justify-between pb-2 border-b border-slate-800">
                    <span className="text-xs font-mono font-bold text-amber-400 flex items-center gap-1.5">
                      <Fingerprint className="w-3.5 h-3.5" />
                      SIMILAR BEHAVIOR LINK
                    </span>
                    <span className="text-xs font-mono px-2 py-0.5 rounded-full bg-emerald-950/60 border border-emerald-500/40 text-emerald-300">
                      {(edge.confidence_score * 100).toFixed(1)}% Confidence
                    </span>
                  </div>

                  <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                    <div className="p-2 rounded-lg bg-slate-950/80 border border-slate-900">
                      <span className="text-slate-500">Source:</span>
                      <div className="text-cyan-400 font-bold">{edge.source}</div>
                    </div>
                    <div className="p-2 rounded-lg bg-slate-950/80 border border-slate-900">
                      <span className="text-slate-500">Target:</span>
                      <div className="text-cyan-400 font-bold">{edge.target}</div>
                    </div>
                  </div>

                  <p className="text-xs font-mono text-slate-300 bg-slate-950/60 p-3 rounded-xl border border-slate-900">
                    {edge.explanation}
                  </p>

                  {edge.evidence.traceable_evidence && (
                    <div className="space-y-1">
                      <span className="text-[11px] font-mono text-slate-400">Traceable Supporting Signals:</span>
                      <ul className="list-disc list-inside text-[11px] font-mono text-slate-300 space-y-0.5">
                        {edge.evidence.traceable_evidence.map((evItem: string, eIdx: number) => (
                          <li key={eIdx}>{evItem}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              ))}
          </div>

          {data.graph.edges.filter((e) => e.relationship_type === 'SIMILAR_BEHAVIOR').length === 0 && (
            <div className="p-12 text-center rounded-2xl bg-slate-900/30 border border-slate-800 text-xs font-mono text-slate-500">
              No cross-IP links meet the strict multi-signal corroboration threshold for the current filter.
            </div>
          )}
        </div>
      )}
    </div>
  );
};
