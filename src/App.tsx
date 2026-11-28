/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useEffect } from 'react';

import { Sidebar, NavView } from './components/Sidebar';
import { Header } from './components/Header';

import { DashboardView } from './components/views/DashboardView';
import { LiveMonitorView } from './components/views/LiveMonitorView';
import { ApiSecurityView } from './components/views/ApiSecurityView';
import { AttackEventsView } from './components/views/AttackEventsView';
import { AttackDetailsModal } from './components/views/AttackDetailsModal';
import { IpManagementView } from './components/views/IpManagementView';
import { AttackerIntelligenceView } from './components/views/AttackerIntelligenceView';
import { DetectionRulesView } from './components/views/DetectionRulesView';
import { UsersRolesView } from './components/views/UsersRolesView';
import { ReportsView } from './components/views/ReportsView';
import { AuditLogsView } from './components/views/AuditLogsView';
import { SettingsView } from './components/views/SettingsView';
import { CodeExplorerView } from './components/views/CodeExplorerView';
import { ExplainableAiView } from './components/views/ExplainableAiView';
import { AdaptiveResponseView } from './components/views/AdaptiveResponseView';
import { BehavioralAnalyticsView } from './components/views/BehavioralAnalyticsView';
import { ForensicIntegrityView } from './components/views/ForensicIntegrityView';
import { DriftMonitorView } from './components/views/DriftMonitorView';
import { AttackGraphView } from './components/views/AttackGraphView';
import { MultiStageReconstructionView } from './components/views/MultiStageReconstructionView';
import { SecurityEvaluationLabView } from './components/views/SecurityEvaluationLabView';
import { MlRuleDistillationView } from './components/views/MlRuleDistillationView';

import { securityEngine } from './services/detectionEngine';
import { analyzeLiveRequest, analyzeApiSecurityRequest, fetchLiveEvents, fetchMonitorStatus } from './services/liveApi';

import {
  SecurityEvent,
  BlockedIp,
  DetectionRule,
  AuditLogEntry,
  UserRole,
  SystemMetrics,
  RequestAnalysisInput,
  ApiSecurityAnalysisInput,
  ApiSecurityAnalysisResult
} from './types/security';


export default function App() {

  // ==========================================
  // SENTRIQ 2.0 LOADING SCREEN
  // ==========================================

  const [isLoading, setIsLoading] = useState(true);

  // ==========================================
  // THEME
  // ==========================================

  const [isDarkMode, setIsDarkMode] = useState(true);

  const handleToggleTheme = () => {
    setIsDarkMode(prev => !prev);
  };

  useEffect(() => {

    const timer = setTimeout(() => {
      setIsLoading(false);
    }, 3000);

    return () => clearTimeout(timer);

  }, []);

  // ==========================================
  // APPLICATION STATE
  // ==========================================

  const [currentView, setCurrentView] =
    useState<NavView>('dashboard');

  const [userRole, setUserRole] =
    useState<UserRole>(
      securityEngine.getCurrentUser().role
    );

  const [events, setEvents] =
    useState<SecurityEvent[]>([]);


  const [blockedIps, setBlockedIps] =
    useState<BlockedIp[]>(
      securityEngine.getBlockedIps()
    );

  const [rules, setRules] =
    useState<DetectionRule[]>(
      securityEngine.getRules()
    );

  const [auditLogs, setAuditLogs] =
    useState<AuditLogEntry[]>(
      securityEngine.getAuditLogs()
    );

  const [metrics, setMetrics] =
    useState<SystemMetrics>(
      securityEngine.getMetrics()
    );

  const [selectedEvent, setSelectedEvent] =
    useState<SecurityEvent | null>(null);

  useEffect(() => {
    let active = true;
    const pollLiveData = async () => {
      try {
        const [feed, monitor] = await Promise.all([fetchLiveEvents(), fetchMonitorStatus()]);
        if (!active) return;
        setEvents(feed.events);
        const requestTotal = Math.max(feed.total, monitor.requests_inspected || 0);
        const attacks = feed.events.filter(event => event.attackType !== 'Normal Request').length;
        const critical = feed.events.filter(event => event.severity === 'CRITICAL').length;
        setMetrics({
          totalRequests: requestTotal,
          detectedAttacks: attacks,
          blockedIpsCount: feed.events.filter(event => event.actionTaken === 'BLOCKED').length,
          criticalEventsCount: critical,
          currentRiskLevel: critical > 0 ? 'ELEVATED (CRITICAL)' : attacks > 0 ? 'MODERATE (HIGH)' : 'NORMAL (LOW)',
          systemStatus: critical > 0 ? 'ACTIVE_MITIGATION' : attacks > 0 ? 'HEIGHTENED_ALERT' : 'NOMINAL_MONITORING'
        });
      } catch {
        // Preserve the last known feed while the Flask API is temporarily unavailable.
      }
    };
    void pollLiveData();
    const timer = window.setInterval(pollLiveData, 1000);
    return () => { active = false; window.clearInterval(timer); };
  }, []);


  // ==========================================
  // SYNC ENGINE STATE
  // ==========================================

  const refreshEngineState = () => {

    setBlockedIps([
      ...securityEngine.getBlockedIps()
    ]);

    setRules([
      ...securityEngine.getRules()
    ]);

    setAuditLogs([
      ...securityEngine.getAuditLogs()
    ]);

  };


  // ==========================================
  // ROLE MANAGEMENT
  // ==========================================

  const handleRoleChange = (
    newRole: UserRole
  ) => {

    securityEngine.setCurrentRole(newRole);

    setUserRole(newRole);

    refreshEngineState();
  };


  // ==========================================
  // REQUEST ANALYSIS
  // ==========================================

  const handleAnalyzeRequest = (
    input: RequestAnalysisInput
  ): Promise<SecurityEvent> => {
    return analyzeLiveRequest(input).then(newEvent => {
      setEvents(current => [newEvent, ...current.filter(event => event.id !== newEvent.id)]);
      return newEvent;
    });
  };

  const handleAnalyzeApiSecurityRequest = (
    input: ApiSecurityAnalysisInput
  ): Promise<ApiSecurityAnalysisResult> => {
    return analyzeApiSecurityRequest(input).then(analysisResult => {
      if (analysisResult.event) {
        const newEvent = analysisResult.event;
        setEvents(current => [newEvent, ...current.filter(event => event.id !== newEvent.id)]);
      }
      return analysisResult;
    });
  };


  // ==========================================
  // EVENT STATUS
  // ==========================================

  const handleUpdateStatus = (
    id: number,
    status: SecurityEvent['status']
  ) => {

    securityEngine.updateEventStatus(
      id,
      status
    );

    if (
      selectedEvent &&
      selectedEvent.id === id
    ) {

      setSelectedEvent({
        ...selectedEvent,
        status
      });

    }

    refreshEngineState();
  };


  // ==========================================
  // IP MANAGEMENT
  // ==========================================

  const handleBlockIp = (
    ip: string,
    reason: string,
    score: number,
    duration: number
  ) => {

    securityEngine.blockIp(
      ip,
      reason,
      score,
      duration
    );

    refreshEngineState();
  };


  const handleUnblockIp = (
    ip: string
  ) => {

    securityEngine.unblockIp(ip);

    refreshEngineState();
  };


  // ==========================================
  // DETECTION RULES
  // ==========================================

  const handleAddRule = (
    rule: Omit<
      DetectionRule,
      'id' | 'createdAt'
    >
  ) => {

    securityEngine.addRule(rule);

    refreshEngineState();
  };


  const handleToggleRule = (
    id: number
  ) => {

    securityEngine.toggleRule(id);

    refreshEngineState();
  };


  const handleDeleteRule = (
    id: number
  ) => {

    securityEngine.deleteRule(id);

    refreshEngineState();
  };


  // ==========================================
  // RESET DEMO
  // ==========================================

  const handleResetDemo = () => {

    securityEngine.resetDemoData();

    setUserRole('ADMIN');

    refreshEngineState();
  };


  // ==========================================
  // BREADCRUMBS
  // ==========================================

  const getBreadcrumb = () => {

    switch (currentView) {

      case 'dashboard':
        return {
          title:
            'Security Operations Center (SOC)',
          subtitle:
            'Real-Time Threat Intelligence'
        };

      case 'monitor':
        return {
          title:
            'Live Security Monitor',
          subtitle:
            'Packet Inspector & Simulator'
        };

      case 'api-security':
        return {
          title:
            'API Security Monitoring',
          subtitle:
            'RESTful Endpoint & Token Threat Analysis'
        };

      case 'events':
        return {
          title:
            'Attack Incidents',
          subtitle:
            'Forensic Detection Logs'
        };

      case 'ips':
        return {
          title:
            'IP Management',
          subtitle:
            'Host Quarantine & Firewall'
        };

      case 'xai':
        return {
          title:
            'Explainable AI Center',
          subtitle:
            'SHAP Feature Attributions & Narrative Reasoning'
        };

      case 'adaptive-response':
        return {
          title:
            'Adaptive Threat Response Center',
          subtitle:
            'Graduated Defense Tiers & Quarantine Controls'
        };

      case 'behavioral-baseline':
        return {
          title:
            'Behavioural Baseline Analytics',
          subtitle:
            'Diurnal Traffic Curves & Velocity Z-Scores'
        };

      case 'forensic-integrity':
        return {
          title:
            'Forensic Integrity Monitor',
          subtitle:
            'SHA-256 Hash Chained Evidence Verification'
        };

      case 'drift-monitor':
        return {
          title:
            'ML Model Drift Monitor',
          subtitle:
            'Covariate Shift & Population Stability Index'
        };

      case 'attack-graph':
        return {
          title:
            'Attack Relationship Graph',
          subtitle:
            'Multi-Entity Security Knowledge Topology'
        };

      case 'attack-reconstruction':
        return {
          title:
            'Multi-Stage Attack Reconstruction',
          subtitle:
            'Graph-Based Cyber Attack Progression & Campaign Synthesis'
        };

      case 'evaluation-lab':
        return {
          title:
            'Security Evaluation Lab',
          subtitle:
            'Controlled Benchmark Testing & Comparative Metrics'
        };

      case 'rules':
        return {
          title:
            'Detection Rules',
          subtitle:
            'Heuristic & Regex Signatures'
        };

      case 'users':
        return {
          title:
            'Users & Roles',
          subtitle:
            'Role-Based Access Control (RBAC)'
        };

      case 'reports':
        return {
          title:
            'Threat Intelligence Reports',
          subtitle:
            'Executive Posture & CSV/JSON Export'
        };

      case 'audit':
        return {
          title:
            'Compliance Audit Logs',
          subtitle:
            'System Operator Traceability'
        };

      case 'settings':
        return {
          title:
            'Engine Settings',
          subtitle:
            'Defense Parameters & Cryptography'
        };

      case 'code':
        return {
          title:
            'Backend Source Code',
          subtitle:
            'Python Flask / MySQL / AES-256'
        };

      default:
        return {
          title:
            'SENTRIQ 2.0',
          subtitle:
            'Cyber Defense'
        };
    }
  };


  // ==========================================
  // DASHBOARD DATA
  // ==========================================

  const recentCritical =
    events
      .filter(
        e =>
          e.severity === 'CRITICAL' ||
          e.severity === 'HIGH'
      )
      .slice(0, 5);

  const breadcrumb =
    getBreadcrumb();


  // ==========================================
  // SENTRIQ 2.0 LOADING SCREEN
  // ==========================================

  if (isLoading) {

    return (

      <div className="relative flex h-screen w-screen items-center justify-center overflow-hidden bg-[#0b0d10]">

        {/* Background Glow */}

        <div className="absolute h-[500px] w-[500px] rounded-full bg-cyan-500/10 blur-[120px] animate-pulse" />


        {/* Loading Content */}

        <div className="relative z-10 flex flex-col items-center text-center">


          {/* SENTRIQ Logo */}

          <div className="relative mb-8">

            <div className="absolute inset-0 rounded-full bg-cyan-400/20 blur-3xl animate-pulse" />

            <img
              src="/sentriq-logo.png"
              alt="SENTRIQ 2.0"
              className="relative h-56 w-56 object-contain animate-pulse"
            />

          </div>


          {/* Brand Name */}

          <h1 className="text-4xl font-bold tracking-[0.25em] text-white">

            SENTRIQ{' '}

            <span className="text-cyan-400">
              2.0
            </span>

          </h1>


          {/* Tagline */}

          <p className="mt-3 text-sm tracking-[0.2em] text-slate-400">
            INTELLIGENT WEB ATTACK DETECTION
          </p>

          <p className="text-sm tracking-[0.2em] text-slate-400">
            &amp; PREVENTION SYSTEM
          </p>


          {/* Loading Bar */}

          <div className="mt-10 h-1.5 w-64 overflow-hidden rounded-full bg-slate-800">

            <div className="h-full w-1/2 rounded-full bg-gradient-to-r from-cyan-400 to-blue-500 animate-[loading_2s_ease-in-out_infinite]" />

          </div>


          {/* Loading Message */}

          <p className="mt-4 font-mono text-xs tracking-widest text-cyan-400">
            INITIALIZING SECURITY ENGINE...
          </p>


          {/* Connection Status */}

          <div className="mt-5 flex items-center gap-2 text-xs text-slate-500">

            <span className="h-2 w-2 animate-pulse rounded-full bg-cyan-400" />

            SECURE CONNECTION ESTABLISHED

          </div>

        </div>

      </div>

    );
  }


  // ==========================================
  // MAIN APPLICATION
  // ==========================================

  return (

    <div
      className={`flex h-screen w-screen overflow-hidden font-sans antialiased transition-colors ${
        isDarkMode
          ? 'bg-[#0b0d10] text-slate-100'
          : 'bg-slate-100 text-slate-900'
      }`}
    >


      {/* ======================================
          SIDEBAR
      ====================================== */}

      <Sidebar
        currentView={currentView}

        onSelectView={(v) =>
          setCurrentView(v)
        }

        userRole={userRole}

        blockedCount={
          blockedIps.filter(
            b => b.status === 'ACTIVE'
          ).length
        }

        criticalCount={
          events.filter(
            e =>
              e.severity === 'CRITICAL'
          ).length
        }
      />


      {/* ======================================
          MAIN CONTENT
      ====================================== */}

      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">


        {/* ====================================
            HEADER
        ==================================== */}

        <Header
          title={breadcrumb.title}
          subtitle={breadcrumb.subtitle}
          metrics={metrics}
          userRole={userRole}

          onRoleChange={
            handleRoleChange
          }

          onOpenSimulator={() =>
            setCurrentView('monitor')
          }

          recentCriticalEvents={
            recentCritical
          }

          onSelectEvent={(ev) =>
            setSelectedEvent(ev)
          }

          isDarkMode={
            isDarkMode
          }

          onToggleTheme={
            handleToggleTheme
          }
        />


        {/* ====================================
            VIEWPORT
        ==================================== */}

        <main className="flex-1 overflow-y-auto">


          {/* ==================================
              DASHBOARD
          ================================== */}

          {currentView === 'dashboard' && (

            <DashboardView
              metrics={metrics}
              events={events}
              blockedIps={blockedIps}

              onSelectEvent={(ev) =>
                setSelectedEvent(ev)
              }

              onNavigateToMonitor={() =>
                setCurrentView('monitor')
              }

              onNavigateToIps={() =>
                setCurrentView('ips')
              }

              onNavigateToEvents={() =>
                setCurrentView('events')
              }
            />

          )}


          {/* ==================================
              LIVE MONITOR
          ================================== */}

          {currentView === 'monitor' && (

            <LiveMonitorView
              onAnalyze={
                handleAnalyzeRequest
              }

              onOpenDetails={(ev) =>
                setSelectedEvent(ev)
              }
            />

          )}


          {/* ==================================
              API SECURITY MONITORING
          ================================== */}

          {currentView === 'api-security' && (

            <ApiSecurityView
              onAnalyze={
                handleAnalyzeApiSecurityRequest
              }

              onOpenDetails={(ev) =>
                setSelectedEvent(ev)
              }
            />

          )}


          {/* ==================================
              ATTACK EVENTS
          ================================== */}

          {currentView === 'events' && (

            <AttackEventsView
              events={events}

              onSelectEvent={(ev) =>
                setSelectedEvent(ev)
              }

              onNavigateToMonitor={() =>
                setCurrentView('monitor')
              }
            />

          )}


          {/* ==================================
              IP MANAGEMENT
          ================================== */}

          {currentView === 'ips' && (

            <IpManagementView
              blockedIps={blockedIps}
              userRole={userRole}
              onBlockIp={handleBlockIp}
              onUnblockIp={handleUnblockIp}
            />

          )}


          {/* ==================================
              ATTACKER BEHAVIORAL INTELLIGENCE
          ================================== */}

          {currentView === 'intelligence' && (

            <AttackerIntelligenceView
              userRole={userRole}
              onNavigateToIps={() =>
                setCurrentView('ips')
              }
              onNavigateToEvents={() =>
                setCurrentView('events')
              }
            />

          )}


          {/* ==================================
              EXPLAINABLE AI (XAI / SHAP)
          ================================== */}

          {currentView === 'xai' && (

            <ExplainableAiView
              userRole={userRole}
            />

          )}


          {/* ==================================
              ADAPTIVE THREAT RESPONSE
          ================================== */}

          {currentView === 'adaptive-response' && (

            <AdaptiveResponseView
              userRole={userRole}
            />

          )}


          {/* ==================================
              BEHAVIOURAL BASELINE LEARNING
          ================================== */}

          {currentView === 'behavioral-baseline' && (

            <BehavioralAnalyticsView
              userRole={userRole}
            />

          )}


          {/* ==================================
              TAMPER-EVIDENT FORENSIC LOGS
          ================================== */}

          {currentView === 'forensic-integrity' && (

            <ForensicIntegrityView
              userRole={userRole}
            />

          )}


          {/* ==================================
              ML MODEL DRIFT DETECTION
          ================================== */}

          {currentView === 'drift-monitor' && (

            <DriftMonitorView
              userRole={userRole}
            />

          )}


          {/* ==================================
              ATTACK RELATIONSHIP GRAPH
          ================================== */}

          {currentView === 'attack-graph' && (

            <AttackGraphView
              userRole={userRole}
            />

          )}

          {/* ==================================
              MULTI-STAGE ATTACK RECONSTRUCTION
          ================================== */}

          {currentView === 'attack-reconstruction' && (

            <MultiStageReconstructionView
              userRole={userRole}
            />

          )}


          {/* ==================================
              SECURITY EVALUATION LAB
          ================================== */}

          {currentView === 'evaluation-lab' && (

            <SecurityEvaluationLabView
              userRole={userRole}
            />

          )}

          {/* ==================================
              ML-TO-RULE DISTILLATION CENTRE
          ================================== */}

          {currentView === 'distillation' && (

            <MlRuleDistillationView
              userRole={userRole}
            />

          )}


          {/* ==================================
              DETECTION RULES
          ================================== */}

          {currentView === 'rules' && (

            <DetectionRulesView
              rules={rules}
              userRole={userRole}

              onAddRule={
                handleAddRule
              }

              onToggleRule={
                handleToggleRule
              }

              onDeleteRule={
                handleDeleteRule
              }
            />

          )}


          {/* ==================================
              USERS & ROLES
          ================================== */}

          {currentView === 'users' && (

            <UsersRolesView
              users={
                securityEngine.getUsers()
              }

              currentRole={
                userRole
              }

              onSelectRole={
                handleRoleChange
              }
            />

          )}


          {/* ==================================
              REPORTS
          ================================== */}

          {currentView === 'reports' && (

            <ReportsView
              events={events}
              blockedIps={blockedIps}
            />

          )}


          {/* ==================================
              AUDIT LOGS
          ================================== */}

          {currentView === 'audit' && (

            <AuditLogsView
              logs={auditLogs}
            />

          )}


          {/* ==================================
              SETTINGS
          ================================== */}

          {currentView === 'settings' && (

            <SettingsView
              userRole={userRole}
              onResetDemo={
                handleResetDemo
              }
            />

          )}


          {/* ==================================
              BACKEND CODE
          ================================== */}

          {currentView === 'code' && (

            <CodeExplorerView />

          )}

        </main>

      </div>


      {/* ======================================
          FORENSIC MODAL
      ====================================== */}

      {selectedEvent && (

        <AttackDetailsModal
          event={selectedEvent}
          userRole={userRole}

          onClose={() =>
            setSelectedEvent(null)
          }

          onUpdateStatus={
            handleUpdateStatus
          }
        />

      )}

    </div>

  );
}
