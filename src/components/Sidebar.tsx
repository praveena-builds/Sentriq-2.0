import React from 'react';
import {
  ShieldAlert,
  Activity,
  Terminal,
  Ban,
  FileCode2,
  Users,
  BarChart3,
  History,
  Sliders,
  Code,
  ShieldCheck,
  Zap,
  Globe,
  Fingerprint,
  Brain,
  TrendingUp,
  FlaskConical,
  Compass,
  Link as LinkIcon,
  GitFork,
  Sparkles,
} from 'lucide-react';

import { UserRole } from '../types/security';

export type NavView =
  | 'dashboard'
  | 'monitor'
  | 'api-security'
  | 'events'
  | 'ips'
  | 'intelligence'
  | 'xai'
  | 'adaptive-response'
  | 'behavioral-baseline'
  | 'forensic-integrity'
  | 'drift-monitor'
  | 'attack-graph'
  | 'attack-reconstruction'
  | 'evaluation-lab'
  | 'distillation'
  | 'rules'
  | 'users'
  | 'reports'
  | 'audit'
  | 'settings'
  | 'code';

interface SidebarProps {
  currentView: NavView;
  onSelectView: (view: NavView) => void;
  userRole: UserRole;
  blockedCount: number;
  criticalCount: number;
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentView,
  onSelectView,
  userRole,
  blockedCount,
  criticalCount,
}) => {
  const navItems = [
    {
      id: 'dashboard' as NavView,
      label: 'SOC Dashboard',
      icon: Activity,
    },
    {
      id: 'monitor' as NavView,
      label: 'Live Security Monitor',
      icon: Terminal,
      highlight: true,
    },
    {
      id: 'api-security' as NavView,
      label: 'API Security',
      icon: Globe,
      kicker: 'REST / JSON',
    },
    {
      id: 'events' as NavView,
      label: 'Attack Events',
      icon: ShieldAlert,
      badge: criticalCount > 0 ? criticalCount : undefined,
    },
    {
      id: 'ips' as NavView,
      label: 'IP Management',
      icon: Ban,
      badge: blockedCount > 0 ? blockedCount : undefined,
    },
    {
      id: 'intelligence' as NavView,
      label: 'Attacker Intelligence',
      icon: Fingerprint,
      kicker: 'CROSS-IP',
    },
    {
      id: 'xai' as NavView,
      label: 'Explainable AI',
      icon: Brain,
      kicker: 'SHAP / XAI',
    },
    {
      id: 'adaptive-response' as NavView,
      label: 'Adaptive Response',
      icon: Activity,
      kicker: '4-TIER MITIGATION',
    },
    {
      id: 'behavioral-baseline' as NavView,
      label: 'Behavioural Analytics',
      icon: Compass,
      kicker: 'DIURNAL CURVES',
    },
    {
      id: 'forensic-integrity' as NavView,
      label: 'Forensic Integrity',
      icon: LinkIcon,
      kicker: 'SHA-256 CHAIN',
    },
    {
      id: 'drift-monitor' as NavView,
      label: 'ML Drift Monitor',
      icon: TrendingUp,
      kicker: 'PSI METRICS',
    },
    {
      id: 'attack-graph' as NavView,
      label: 'Attack Graph',
      icon: GitFork,
      kicker: 'TOPOLOGY',
    },
    {
      id: 'attack-reconstruction' as NavView,
      label: 'Multi-Stage Reconstruction',
      icon: GitFork,
      kicker: 'GRAPH ENGINE',
    },
    {
      id: 'evaluation-lab' as NavView,
      label: 'Evaluation Lab',
      icon: FlaskConical,
      kicker: 'BENCHMARK',
    },
    {
      id: 'distillation' as NavView,
      label: 'ML-to-Rule Distillation',
      icon: Sparkles,
      kicker: 'SURROGATE DT',
    },
    {
      id: 'rules' as NavView,
      label: 'Detection Rules',
      icon: FileCode2,
    },
    {
      id: 'users' as NavView,
      label: 'Users & Roles',
      icon: Users,
    },
    {
      id: 'reports' as NavView,
      label: 'Threat Reports',
      icon: BarChart3,
    },
    {
      id: 'audit' as NavView,
      label: 'Audit Logs',
      icon: History,
    },
    {
      id: 'settings' as NavView,
      label: 'Engine Settings',
      icon: Sliders,
    },
    {
      id: 'code' as NavView,
      label: 'Backend Source Code',
      icon: Code,
      kicker: 'PYTHON / MYSQL',
    },
  ];

  return (
    <aside className="w-72 bg-[#020617] border-r border-cyan-500/10 flex flex-col shrink-0 select-none h-screen shadow-[8px_0_30px_rgba(0,0,0,0.25)]">

      {/* ================================================= */}
      {/* SENTRIQ BRAND */}
      {/* ================================================= */}

      <div className="px-5 pt-5 pb-4 border-b border-slate-800/80">

        <div className="flex items-center gap-3">

          {/* Logo */}
          <div className="relative">

            <div className="absolute inset-0 rounded-xl bg-cyan-400/20 blur-xl animate-pulse" />

            <div className="relative w-11 h-11 rounded-xl border border-cyan-400/30 bg-slate-900 flex items-center justify-center shadow-[0_0_20px_rgba(34,211,238,0.15)]">

              <ShieldCheck className="w-6 h-6 text-cyan-400" />

            </div>

          </div>

          {/* Brand */}
          <div className="min-w-0">

            <div className="flex items-center gap-2">

              <span className="text-xl font-extrabold tracking-[0.08em] text-white">
                SENTRIQ
              </span>

              <span className="text-xs font-bold text-cyan-400 bg-cyan-400/10 border border-cyan-400/20 px-1.5 py-0.5 rounded">
                2.0
              </span>

            </div>

            <div className="text-[9px] uppercase tracking-[0.16em] text-slate-500 mt-1">
              Security Intelligence Platform
            </div>

          </div>

        </div>

        {/* Online Status */}

        <div className="mt-4 flex items-center justify-between rounded-lg border border-emerald-500/10 bg-emerald-500/5 px-3 py-2">

          <div className="flex items-center gap-2">

            <span className="relative flex h-2 w-2">

              <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />

              <span className="relative inline-flex h-2 w-2 rounded-full bg-emerald-400" />

            </span>

            <span className="text-[10px] font-mono text-emerald-400">
              SECURITY ENGINE ONLINE
            </span>

          </div>

          <Zap className="w-3.5 h-3.5 text-emerald-400" />

        </div>

      </div>


      {/* ================================================= */}
      {/* NAVIGATION */}
      {/* ================================================= */}

      <nav className="flex-1 p-3 space-y-1 overflow-y-auto">

        <div className="px-2 pb-2 pt-1 text-[9px] font-bold tracking-[0.18em] text-slate-600 uppercase">
          Security Operations
        </div>

        {navItems.map((item) => {

          const Icon = item.icon;

          const isActive = currentView === item.id;

          return (
            <button
              key={item.id}
              onClick={() => onSelectView(item.id)}
              className={`relative w-full flex items-center justify-between px-3 py-2.5 rounded-xl text-xs font-medium transition-all duration-200 group ${
                isActive
                  ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-400/20 shadow-[0_0_18px_rgba(34,211,238,0.06)]'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900/80 border border-transparent'
              }`}
            >

              {/* Active indicator */}

              {isActive && (
                <span className="absolute left-0 top-2 bottom-2 w-0.5 rounded-full bg-cyan-400 shadow-[0_0_10px_rgba(34,211,238,0.8)]" />
              )}

              <div className="flex items-center gap-3 min-w-0">

                <div
                  className={`flex items-center justify-center w-7 h-7 rounded-lg transition-all ${
                    isActive
                      ? 'bg-cyan-400/10'
                      : 'bg-slate-900 group-hover:bg-slate-800'
                  }`}
                >

                  <Icon
                    className={`w-4 h-4 shrink-0 ${
                      isActive
                        ? 'text-cyan-400'
                        : 'text-slate-500 group-hover:text-slate-300'
                    }`}
                  />

                </div>

                <span className="truncate">
                  {item.label}
                </span>

              </div>


              <div className="flex items-center gap-1.5 shrink-0">

                {item.kicker && (
                  <span className="text-[8px] font-mono text-cyan-400/70 bg-cyan-950/50 px-1.5 py-1 rounded border border-cyan-800/20">
                    {item.kicker}
                  </span>
                )}

                {item.badge !== undefined && (
                  <span
                    className={`text-[10px] font-mono px-1.5 py-0.5 rounded-full font-bold ${
                      item.id === 'events'
                        ? 'bg-rose-500/15 text-rose-300 border border-rose-500/20'
                        : 'bg-amber-500/15 text-amber-300 border border-amber-500/20'
                    }`}
                  >
                    {item.badge}
                  </span>
                )}

              </div>

            </button>
          );
        })}

      </nav>


      {/* ================================================= */}
      {/* ENGINE STATUS */}
      {/* ================================================= */}

      <div className="p-3 border-t border-slate-800/80">

        <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-3 space-y-2.5">

          <div className="flex items-center justify-between">

            <span className="text-[9px] uppercase tracking-wider text-slate-500">
              Heuristic Rules
            </span>

            <span className="text-[9px] font-mono font-bold text-emerald-400">
              ARMED
            </span>

          </div>

          <div className="flex items-center justify-between">

            <span className="text-[9px] uppercase tracking-wider text-slate-500">
              Anomaly Engine
            </span>

            <span className="text-[9px] font-mono font-bold text-cyan-400">
              ACTIVE
            </span>

          </div>

          <div className="flex items-center justify-between">

            <span className="text-[9px] uppercase tracking-wider text-slate-500">
              Payload Cipher
            </span>

            <span className="text-[9px] font-mono font-bold text-slate-300">
              AES-256-GCM
            </span>

          </div>

        </div>

        {/* Version */}

        <div className="flex items-center justify-between px-1 pt-3">

          <span className="text-[8px] font-mono text-slate-600">
            SENTRIQ SECURITY CORE
          </span>

          <span className="text-[8px] font-mono text-cyan-500/50">
            v2.0
          </span>

        </div>

      </div>

    </aside>
  );
};