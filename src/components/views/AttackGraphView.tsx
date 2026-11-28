import React, { useState, useEffect, useRef } from 'react';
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
  Zap
} from 'lucide-react';
import { AttackGraphTopology, GraphNode, NodeIncidentDetail, UserRole } from '../../types/security';
import { fetchAttackGraphTopology, fetchGraphNodeDetails } from '../../services/liveApi';

interface AttackGraphViewProps {
  userRole: UserRole;
}

export const AttackGraphView: React.FC<AttackGraphViewProps> = ({ userRole }) => {
  const [graphData, setGraphData] = useState<AttackGraphTopology | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [nodeDetail, setNodeDetail] = useState<NodeIncidentDetail | null>(null);
  const [isDetailLoading, setIsDetailLoading] = useState(false);
  const [severityFilter, setSeverityFilter] = useState('ALL');

  const loadGraph = async () => {
    setIsLoading(true);
    try {
      const res = await fetchAttackGraphTopology(severityFilter);
      setGraphData(res);
    } catch (err) {
      console.error('Failed to load attack graph topology:', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    void loadGraph();
  }, [severityFilter]);

  const handleSelectNode = async (node: GraphNode) => {
    setSelectedNode(node);
    setIsDetailLoading(true);
    try {
      const res = await fetchGraphNodeDetails(node.id);
      setNodeDetail(res);
    } catch (err) {
      console.error('Failed to load node incident details:', err);
    } finally {
      setIsDetailLoading(false);
    }
  };

  // Node position calculation helper for clean circular / orbital layout
  const getNodeCoordinates = (index: number, total: number, type: string) => {
    const width = 800;
    const height = 480;
    const centerX = width / 2;
    const centerY = height / 2;

    if (type === 'CAMPAIGN') {
      return { x: centerX, y: centerY };
    } else if (type === 'IP') {
      const radius = 220;
      const angle = (index / Math.max(total, 1)) * 2 * Math.PI - Math.PI / 2;
      return { x: centerX + radius * Math.cos(angle), y: centerY + radius * Math.sin(angle) };
    } else if (type === 'ATTACK_TYPE') {
      const radius = 130;
      const angle = (index / Math.max(total, 1)) * 2 * Math.PI;
      return { x: centerX + radius * Math.cos(angle), y: centerY + radius * Math.sin(angle) };
    } else {
      // ENDPOINT
      const radius = 300;
      const angle = (index / Math.max(total, 1)) * 2 * Math.PI + Math.PI / 4;
      return { x: centerX + radius * Math.cos(angle), y: centerY + radius * Math.sin(angle) };
    }
  };

  return (
    <div className="p-8 space-y-8 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-cyan-500/10 pb-6">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/20 text-cyan-400">
            <GitFork className="w-6 h-6 animate-pulse" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-3">
              Attack Relationship Graph
              <span className="text-xs px-2.5 py-0.5 rounded-full border border-cyan-500/30 bg-cyan-950/50 text-cyan-300 font-mono">
                MULTI-ENTITY KNOWLEDGE GRAPH
              </span>
            </h1>
            <p className="text-sm text-slate-400 mt-1">
              Visualizes interconnected relationships between source host IPs, targeted API endpoints, attack categories, and campaign clusters.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 bg-slate-900 border border-slate-800 rounded-xl px-3 py-1.5 text-xs text-slate-300">
            <Filter className="w-3.5 h-3.5 text-slate-400" />
            <select
              value={severityFilter}
              onChange={e => setSeverityFilter(e.target.value)}
              className="bg-transparent border-none text-slate-200 focus:outline-none cursor-pointer"
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical Only</option>
              <option value="HIGH">High &amp; Above</option>
              <option value="MEDIUM">Medium &amp; Above</option>
            </select>
          </div>

          <button
            onClick={loadGraph}
            className="p-2.5 rounded-xl bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-all cursor-pointer"
          >
            <RefreshCw className={`w-4 h-4 ${isLoading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {graphData && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Main Graph Canvas Area */}
          <div className="lg:col-span-2 p-6 rounded-2xl bg-[#030712] border border-cyan-500/20 shadow-[0_0_30px_rgba(0,0,0,0.5)] flex flex-col justify-between">
            <div className="flex items-center justify-between mb-4 pb-3 border-b border-slate-800/80">
              <div className="flex items-center gap-4 text-xs font-mono">
                <div className="flex items-center gap-1.5 text-cyan-400">
                  <div className="w-2.5 h-2.5 rounded-full bg-cyan-400 shadow-[0_0_8px_rgba(34,211,238,0.5)]" />
                  Source IPs ({graphData.summary.total_source_ips})
                </div>
                <div className="flex items-center gap-1.5 text-purple-400">
                  <div className="w-2.5 h-2.5 rounded-full bg-purple-400" />
                  Endpoints ({graphData.summary.total_endpoints})
                </div>
                <div className="flex items-center gap-1.5 text-rose-400">
                  <div className="w-2.5 h-2.5 rounded-full bg-rose-400" />
                  Attack Types ({graphData.summary.total_attack_types})
                </div>
                <div className="flex items-center gap-1.5 text-amber-400">
                  <div className="w-2.5 h-2.5 rounded-full bg-amber-400" />
                  Campaigns ({graphData.summary.coordinated_campaigns})
                </div>
              </div>

              <span className="text-[11px] font-mono text-slate-500">
                Click any node to inspect incident trail
              </span>
            </div>

            {/* Interactive SVG Node-Link Graph */}
            <div className="relative w-full overflow-hidden flex items-center justify-center min-h-[480px]">
              <svg viewBox="0 0 800 480" className="w-full h-full select-none">
                {/* Background Grid Lines */}
                <defs>
                  <pattern id="graph-grid" width="40" height="40" patternUnits="userSpaceOnUse">
                    <path d="M 40 0 L 0 0 0 40" fill="none" stroke="rgba(34,211,238,0.03)" strokeWidth="1" />
                  </pattern>
                </defs>
                <rect width="800" height="480" fill="url(#graph-grid)" />

                {/* Concentric Orbital Rings */}
                <circle cx="400" cy="240" r="130" fill="none" stroke="rgba(255,255,255,0.03)" strokeDasharray="4 4" />
                <circle cx="400" cy="240" r="220" fill="none" stroke="rgba(34,211,238,0.04)" strokeDasharray="6 6" />
                <circle cx="400" cy="240" r="300" fill="none" stroke="rgba(168,85,247,0.04)" strokeDasharray="8 8" />

                {/* Graph Links */}
                {graphData.links.map((link, idx) => {
                  const sourceNodeIndex = graphData.nodes.findIndex(n => n.id === link.source);
                  const targetNodeIndex = graphData.nodes.findIndex(n => n.id === link.target);
                  if (sourceNodeIndex === -1 || targetNodeIndex === -1) return null;

                  const sNode = graphData.nodes[sourceNodeIndex];
                  const tNode = graphData.nodes[targetNodeIndex];

                  const sPos = getNodeCoordinates(sourceNodeIndex, graphData.nodes.length, sNode.type);
                  const tPos = getNodeCoordinates(targetNodeIndex, graphData.nodes.length, tNode.type);

                  const isHighRisk = link.risk_score >= 80;
                  const isSelected = selectedNode && (selectedNode.id === sNode.id || selectedNode.id === tNode.id);

                  return (
                    <line
                      key={idx}
                      x1={sPos.x}
                      y1={sPos.y}
                      x2={tPos.x}
                      y2={tPos.y}
                      stroke={isSelected ? '#38bdf8' : isHighRisk ? '#f43f5e' : 'rgba(100,116,139,0.3)'}
                      strokeWidth={isSelected ? 2.5 : isHighRisk ? 1.8 : 1}
                      strokeOpacity={isSelected ? 1.0 : 0.6}
                      strokeDasharray={link.relation === 'CORRELATED_CAMPAIGN' ? '4 3' : undefined}
                    />
                  );
                })}

                {/* Graph Nodes */}
                {graphData.nodes.map((node, idx) => {
                  const pos = getNodeCoordinates(idx, graphData.nodes.length, node.type);
                  const isSelected = selectedNode?.id === node.id;
                  const nodeSize = node.type === 'CAMPAIGN' ? 24 : node.type === 'ATTACK_TYPE' ? 20 : node.type === 'IP' ? 18 : 15;

                  return (
                    <g
                      key={node.id}
                      transform={`translate(${pos.x}, ${pos.y})`}
                      onClick={() => handleSelectNode(node)}
                      className="cursor-pointer transition-transform hover:scale-125"
                    >
                      {/* Luminous Glow for high risk */}
                      {node.risk_score >= 80 && (
                        <circle
                          r={nodeSize + 6}
                          fill={node.color}
                          opacity="0.2"
                          className="animate-pulse"
                        />
                      )}

                      {/* Main Node Circle */}
                      <circle
                        r={nodeSize}
                        fill={node.color}
                        stroke={isSelected ? '#ffffff' : '#030712'}
                        strokeWidth={isSelected ? 2.5 : 1.5}
                        className="transition-all"
                      />

                      {/* Node Label */}
                      <text
                        y={nodeSize + 13}
                        textAnchor="middle"
                        fill={isSelected ? '#38bdf8' : '#cbd5e1'}
                        fontSize="10"
                        fontFamily="ui-monospace, monospace"
                        fontWeight={isSelected ? 'bold' : 'normal'}
                      >
                        {node.label.length > 20 ? node.label.substring(0, 18) + '...' : node.label}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>

            {/* Bottom Graph Footer */}
            <div className="pt-3 border-t border-slate-800/80 flex justify-between items-center text-xs text-slate-500 font-mono">
              <span>Nodes: {graphData.total_nodes} | Links: {graphData.total_links}</span>
              <span>RBAC Mode: {userRole}</span>
            </div>
          </div>

          {/* Right Inspection Drawer for Selected Node */}
          <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-4">
            <h2 className="text-base font-bold text-white flex items-center justify-between">
              <span>Entity Relationship Inspector</span>
              {selectedNode && (
                <button
                  onClick={() => { setSelectedNode(null); setNodeDetail(null); }}
                  className="text-slate-500 hover:text-white cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              )}
            </h2>

            {!selectedNode ? (
              <div className="p-8 text-center text-slate-500 text-xs italic bg-slate-950 rounded-xl border border-slate-800">
                Click on any node in the relationship graph to explore connected attack incidents, targeted assets, and correlation details.
              </div>
            ) : (
              <div className="space-y-4">
                {/* Node Metadata Card */}
                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-800 text-cyan-400">
                      {selectedNode.type}
                    </span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                      selectedNode.risk_score >= 80 ? 'bg-red-950 text-red-400 border border-red-500/30' :
                      selectedNode.risk_score >= 60 ? 'bg-amber-950 text-amber-400 border border-amber-500/30' :
                      'bg-emerald-950 text-emerald-400 border border-emerald-500/30'
                    }`}>
                      Risk: {selectedNode.risk_score}
                    </span>
                  </div>

                  <h3 className="text-sm font-bold text-white break-all font-mono">{selectedNode.label}</h3>
                  <div className="flex justify-between text-xs text-slate-400 pt-1">
                    <span>Category: {selectedNode.category}</span>
                    <span>Total Events: {selectedNode.event_count}</span>
                  </div>
                </div>

                {/* Connected Incidents Trail */}
                <h3 className="text-xs font-mono uppercase tracking-wider text-slate-400 pt-2">
                  Connected Incident Trail ({nodeDetail?.total_incidents || 0})
                </h3>

                {isDetailLoading ? (
                  <div className="p-6 text-center text-xs text-slate-500 animate-pulse">
                    Querying multi-entity graph database...
                  </div>
                ) : (
                  <div className="space-y-2.5 max-h-80 overflow-y-auto pr-1">
                    {nodeDetail?.incidents.map(inc => (
                      <div key={inc.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800/80 space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-semibold text-white font-mono">{inc.attack_type}</span>
                          <span className="text-[10px] font-mono text-cyan-400">{inc.action_taken}</span>
                        </div>
                        <p className="text-[11px] font-mono text-slate-400 truncate" title={inc.request_url}>
                          {inc.request_url}
                        </p>
                        <div className="flex justify-between text-[10px] text-slate-500 font-mono">
                          <span>{inc.source_ip}</span>
                          <span>{inc.timestamp}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
