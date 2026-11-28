import React, { useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  Bell,
  Zap,
  UserCheck,
  ChevronDown,
  Sun,
  Moon
} from 'lucide-react';

import {
  UserRole,
  SystemMetrics,
  SecurityEvent
} from '../types/security';

interface HeaderProps {
  title: string;
  subtitle: string;
  metrics: SystemMetrics;
  userRole: UserRole;
  onRoleChange: (role: UserRole) => void;
  onOpenSimulator: () => void;
  recentCriticalEvents: SecurityEvent[];
  onSelectEvent: (event: SecurityEvent) => void;

  // Theme
  isDarkMode: boolean;
  onToggleTheme: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  title,
  subtitle,
  metrics,
  userRole,
  onRoleChange,
  onOpenSimulator,
  recentCriticalEvents,
  onSelectEvent,
  isDarkMode,
  onToggleTheme
}) => {

  const [roleDropdownOpen, setRoleDropdownOpen] = useState(false);
  const [alertsOpen, setAlertsOpen] = useState(false);

  const roles: UserRole[] = [
    'ADMIN',
    'SECURITY ANALYST',
    'VIEWER'
  ];

  return (
    <header
      className={`h-16 border-b px-6 flex items-center justify-between shrink-0 z-20 backdrop-blur-md transition-colors ${
        isDarkMode
          ? 'border-slate-800/80 bg-[#0b0d10]/90'
          : 'border-slate-200 bg-white/90'
      }`}
    >

      {/* Zone 1 */}
      <div className="flex items-center gap-3">

        <h1
          className={`text-base font-semibold tracking-tight ${
            isDarkMode ? 'text-white' : 'text-slate-900'
          }`}
        >
          {title}
        </h1>

        <span
          className={
            isDarkMode ? 'text-slate-600' : 'text-slate-300'
          }
        >
          /
        </span>

        <span
          className={`text-xs font-mono hidden sm:inline ${
            isDarkMode ? 'text-slate-400' : 'text-slate-500'
          }`}
        >
          {subtitle}
        </span>

      </div>


      {/* Zone 2 */}
      <div className="flex items-center gap-3">

        {/* Posture */}
        <div
          className={`hidden lg:flex items-center gap-2 px-2.5 py-1 rounded border text-xs font-mono ${
            isDarkMode
              ? 'bg-slate-900 border-slate-800'
              : 'bg-slate-50 border-slate-200'
          }`}
        >

          {metrics.currentRiskLevel.includes('CRITICAL') ? (
            <ShieldAlert className="w-3.5 h-3.5 text-rose-400 animate-pulse" />
          ) : (
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
          )}

          <span
            className={
              isDarkMode ? 'text-slate-400' : 'text-slate-500'
            }
          >
            Posture:
          </span>

          <span
            className={`font-semibold ${
              metrics.currentRiskLevel.includes('CRITICAL')
                ? 'text-rose-400'
                : metrics.currentRiskLevel.includes('HIGH')
                ? 'text-amber-400'
                : 'text-emerald-400'
            }`}
          >
            {metrics.currentRiskLevel}
          </span>

        </div>


        {/* Simulator */}
        <button
          onClick={onOpenSimulator}
          className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-cyan-300 bg-cyan-950/80 border border-cyan-800/80 hover:bg-cyan-900 hover:border-cyan-600 rounded-lg transition-all shadow-sm"
        >
          <Zap className="w-3.5 h-3.5 text-cyan-400" />
          <span>Test Live Simulator</span>
        </button>


        {/* THEME BUTTON */}
        <button
          onClick={onToggleTheme}
          className={`p-2 rounded-lg border transition ${
            isDarkMode
              ? 'text-amber-300 bg-slate-900 border-slate-800 hover:bg-slate-800'
              : 'text-indigo-600 bg-slate-100 border-slate-200 hover:bg-slate-200'
          }`}
          title={
            isDarkMode
              ? 'Switch to Light Mode'
              : 'Switch to Dark Mode'
          }
        >
          {isDarkMode ? (
            <Sun className="w-4 h-4" />
          ) : (
            <Moon className="w-4 h-4" />
          )}
        </button>


        {/* Alerts */}
        <div className="relative">

          <button
            onClick={() => setAlertsOpen(!alertsOpen)}
            className={`relative p-2 rounded-lg border transition ${
              isDarkMode
                ? 'text-slate-400 hover:text-white hover:bg-slate-900 border-slate-800'
                : 'text-slate-500 hover:text-slate-900 hover:bg-slate-100 border-slate-200'
            }`}
            title="Active Security Alerts"
          >

            <Bell className="w-4 h-4" />

            {recentCriticalEvents.length > 0 && (
              <span className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-rose-500 animate-ping" />
            )}

          </button>


          {alertsOpen && (

            <div
              className={`absolute right-0 mt-2 w-80 rounded-xl shadow-2xl p-3 z-50 text-xs border ${
                isDarkMode
                  ? 'bg-slate-900 border-slate-800'
                  : 'bg-white border-slate-200'
              }`}
            >

              <div
                className={`flex items-center justify-between pb-2 border-b ${
                  isDarkMode
                    ? 'border-slate-800'
                    : 'border-slate-200'
                }`}
              >

                <span
                  className={`font-semibold ${
                    isDarkMode ? 'text-white' : 'text-slate-900'
                  }`}
                >
                  Active Threat Alerts
                </span>

                <span className="text-[10px] font-mono text-slate-400">
                  {recentCriticalEvents.length} High/Critical
                </span>

              </div>

              <div className="mt-2 space-y-2 max-h-60 overflow-y-auto font-mono">

                {recentCriticalEvents.length === 0 ? (

                  <p className="text-slate-500 p-3 text-center">
                    No active critical threats.
                  </p>

                ) : (

                  recentCriticalEvents.map(ev => (

                    <div
                      key={ev.id}
                      onClick={() => {
                        onSelectEvent(ev);
                        setAlertsOpen(false);
                      }}
                      className="p-2 rounded bg-slate-950 border border-rose-950/60 hover:border-rose-700 cursor-pointer transition"
                    >

                      <div className="flex justify-between items-center text-[11px]">

                        <span className="text-rose-400 font-bold">
                          {ev.attackType}
                        </span>

                        <span className="text-slate-400">
                          {ev.riskScore}/100
                        </span>

                      </div>

                      <div className="text-[10px] text-slate-300 truncate mt-0.5">
                        {ev.sourceIp} &bull; {ev.requestMethod} {ev.requestUrl}
                      </div>

                    </div>

                  ))

                )}

              </div>

            </div>

          )}

        </div>


        {/* Role Switcher */}
        <div className="relative">

          <button
            onClick={() =>
              setRoleDropdownOpen(!roleDropdownOpen)
            }
            className={`flex items-center gap-2 px-2.5 py-1.5 rounded-lg border text-xs transition ${
              isDarkMode
                ? 'bg-slate-900 border-slate-800 text-slate-200 hover:border-slate-700'
                : 'bg-slate-50 border-slate-200 text-slate-700 hover:border-slate-300'
            }`}
          >

            <UserCheck className="w-3.5 h-3.5 text-cyan-400" />

            <div className="text-left font-mono">

              <div className="text-[10px] text-slate-500 leading-none">
                CLEARANCE
              </div>

              <div className="font-bold text-cyan-400 leading-tight">
                {userRole}
              </div>

            </div>

            <ChevronDown className="w-3 h-3 text-slate-500" />

          </button>


          {roleDropdownOpen && (

            <div
              className={`absolute right-0 mt-2 w-56 rounded-xl shadow-2xl p-2 z-50 text-xs border ${
                isDarkMode
                  ? 'bg-slate-900 border-slate-800'
                  : 'bg-white border-slate-200'
              }`}
            >

              <div className="px-2 py-1 text-[10px] font-mono text-slate-500 border-b border-slate-800 mb-1">
                SWITCH SIMULATED RBAC ROLE
              </div>

              {roles.map(r => (

                <button
                  key={r}
                  onClick={() => {
                    onRoleChange(r);
                    setRoleDropdownOpen(false);
                  }}
                  className={`w-full text-left px-2.5 py-2 rounded-lg font-mono transition flex items-center justify-between ${
                    userRole === r
                      ? 'bg-cyan-500/20 text-cyan-300 font-bold'
                      : isDarkMode
                      ? 'text-slate-400 hover:bg-slate-800 hover:text-white'
                      : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                  }`}
                >

                  <span>{r}</span>

                  {userRole === r && (
                    <span className="text-[10px] text-cyan-400">
                      ACTIVE
                    </span>
                  )}

                </button>

              ))}

            </div>

          )}

        </div>

      </div>

    </header>
  );
};