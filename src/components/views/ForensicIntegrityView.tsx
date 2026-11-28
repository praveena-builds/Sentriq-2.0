import React, { useState, useEffect } from 'react';
import {
  Link as LinkIcon,
  ShieldCheck,
  ShieldAlert,
  Lock,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  FileCheck2,
  Terminal,
  Copy,
  Check,
  Search,
  KeyRound,
  FileCode
} from 'lucide-react';
import { ForensicChainSummary, ForensicVerificationResult, UserRole } from '../../types/security';
import { fetchForensicChain, verifyForensicIntegrity, simulateForensicTamper } from '../../services/liveApi';

interface ForensicIntegrityViewProps {
  userRole: UserRole;
}

export const ForensicIntegrityView: React.FC<ForensicIntegrityViewProps> = ({ userRole }) => {
  const [chainData, setChainData] = useState<ForensicChainSummary | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isVerifying, setIsVerifying] = useState(false);
  const [verificationResult, setVerificationResult] = useState<ForensicVerificationResult | null>(null);
  const [tamperSimulation, setTamperSimulation] = useState<any | null>(null);
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [filterQuery, setFilterQuery] = useState('');

  const loadData = async () => {
    setIsLoading(true);
    try {
      const res = await fetchForensicChain();
      setChainData(res);
      setVerificationResult(res.verification_status);
    } catch (err) {
      console.error('Failed to load forensic chain:', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
    const interval = setInterval(loadData, 5000);
    return () => clearInterval(interval);
  }, []);

  const handleVerify = async () => {
    setIsVerifying(true);
    try {
      const res = await verifyForensicIntegrity();
      setVerificationResult(res.verification);
      void loadData();
    } catch (err) {
      console.error('Verification failed:', err);
    } finally {
      setIsVerifying(false);
    }
  };

  const handleRunTamperTest = async () => {
    try {
      const res = await simulateForensicTamper();
      setTamperSimulation(res);
    } catch (err) {
      console.error('Tamper test failed:', err);
    }
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedHash(text);
    setTimeout(() => setCopiedHash(null), 2000);
  };

  const filteredBlocks = (chainData?.blocks || []).filter(b =>
    b.record_hash.toLowerCase().includes(filterQuery.toLowerCase()) ||
    b.source_ip.toLowerCase().includes(filterQuery.toLowerCase()) ||
    b.attack_type.toLowerCase().includes(filterQuery.toLowerCase())
  );

  return (
    <div className="p-8 space-y-8 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-cyan-500/10 pb-6">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/20 text-cyan-400">
            <LinkIcon className="w-6 h-6 animate-pulse" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-3">
              Tamper-Evident Forensic Logs
              <span className="text-xs px-2.5 py-0.5 rounded-full border border-cyan-500/30 bg-cyan-950/50 text-cyan-300 font-mono">
                SHA-256 HASH CHAINING
              </span>
            </h1>
            <p className="text-sm text-slate-400 mt-1">
              Cryptographically anchors AES-256-GCM forensic packets into an unbroken Merkle-style sequential SHA-256 hash chain to guarantee evidence integrity.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={handleRunTamperTest}
            className="flex items-center gap-2 px-4 py-2 rounded-xl bg-red-950/60 hover:bg-red-900/60 border border-red-500/30 text-red-300 text-xs font-medium transition-all cursor-pointer"
          >
            <AlertTriangle className="w-3.5 h-3.5" />
            Sandbox Tamper Test
          </button>

          <button
            onClick={handleVerify}
            disabled={isVerifying}
            className="flex items-center gap-2 px-4 py-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white text-xs font-medium transition-all shadow-[0_0_15px_rgba(34,211,238,0.2)] cursor-pointer disabled:opacity-50"
          >
            <ShieldCheck className="w-4 h-4" />
            {isVerifying ? 'Verifying Chain...' : 'Verify Chain Integrity'}
          </button>

          <button
            onClick={loadData}
            className="p-2.5 rounded-xl bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-all cursor-pointer"
          >
            <RefreshCw className={`w-4 h-4 ${isLoading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Tamper Simulation Banner */}
      {tamperSimulation && (
        <div className="p-5 rounded-2xl bg-slate-900 border border-red-500/40 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-sm font-bold text-red-400 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4" />
              Controlled Sandbox Tamper Simulation Result
            </span>
            <button
              onClick={() => setTamperSimulation(null)}
              className="text-xs text-slate-500 hover:text-slate-300 cursor-pointer"
            >
              Dismiss
            </button>
          </div>
          <p className="text-xs text-slate-300">
            {tamperSimulation.message} <strong>Field Altered:</strong> {tamperSimulation.tampered_field} at Block #{tamperSimulation.tampered_index}.
          </p>
          <div className="text-xs font-mono text-red-300 bg-red-950/40 p-2.5 rounded-lg border border-red-500/20">
            {tamperSimulation.detection_result.message}
          </div>
        </div>
      )}

      {chainData && (
        <div className="space-y-6">
          {/* Status & Verification Metrics */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800">
              <span className="text-xs text-slate-400 font-mono uppercase">Chain Cryptographic State</span>
              <div className="flex items-center gap-2 mt-2">
                {verificationResult?.is_valid ? (
                  <>
                    <ShieldCheck className="w-6 h-6 text-emerald-400" />
                    <span className="text-xl font-bold text-emerald-400 font-mono">INTACT &amp; VALID</span>
                  </>
                ) : (
                  <>
                    <ShieldAlert className="w-6 h-6 text-red-400" />
                    <span className="text-xl font-bold text-red-400 font-mono">INTEGRITY BREACH</span>
                  </>
                )}
              </div>
              <span className="text-xs text-slate-500 mt-2 block font-mono">
                Verified: {verificationResult?.verified_at || 'Just now'}
              </span>
            </div>

            <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800">
              <span className="text-xs text-slate-400 font-mono uppercase">Total Chained Blocks</span>
              <div className="flex items-baseline gap-2 mt-2">
                <span className="text-3xl font-black text-cyan-400 font-mono">
                  {chainData.total_blocks}
                </span>
                <span className="text-xs text-slate-500">records</span>
              </div>
              <span className="text-xs text-slate-500 mt-2 block">
                Unbroken: {verificationResult?.unbroken_blocks} / {chainData.total_blocks}
              </span>
            </div>

            <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800">
              <span className="text-xs text-slate-400 font-mono uppercase">Payload Encryption</span>
              <div className="flex items-center gap-2 mt-2">
                <Lock className="w-5 h-5 text-purple-400" />
                <span className="text-base font-bold text-white font-mono">AES-256-GCM</span>
              </div>
              <span className="text-xs text-slate-500 mt-2 block">
                96-bit Nonce + 128-bit Poly Tag
              </span>
            </div>

            <div className="p-5 rounded-2xl bg-slate-900/60 border border-slate-800">
              <span className="text-xs text-slate-400 font-mono uppercase">Chaining Hash Standard</span>
              <div className="flex items-center gap-2 mt-2">
                <FileCode className="w-5 h-5 text-cyan-400" />
                <span className="text-base font-bold text-white font-mono">SHA-256 Digest</span>
              </div>
              <span className="text-xs text-slate-500 mt-2 block truncate font-mono" title={chainData.head_hash}>
                Head: {chainData.head_hash.substring(0, 16)}...
              </span>
            </div>
          </div>

          {/* Block-by-Block Hash Chain Visualizer */}
          <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <h2 className="text-base font-bold text-white flex items-center gap-2">
                  <Terminal className="w-5 h-5 text-cyan-400" />
                  Forensic Hash Chained Blocks ({filteredBlocks.length})
                </h2>
                <p className="text-xs text-slate-400 mt-1">
                  Each forensic block cryptographically references the preceding block's hash. Any modification breaks subsequent links.
                </p>
              </div>

              <div className="relative">
                <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
                <input
                  type="text"
                  placeholder="Search blocks by hash, IP..."
                  value={filterQuery}
                  onChange={e => setFilterQuery(e.target.value)}
                  className="pl-9 pr-4 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-400 w-64 font-mono"
                />
              </div>
            </div>

            <div className="space-y-3 max-h-[500px] overflow-y-auto pr-1">
              {filteredBlocks.map((block, idx) => (
                <div
                  key={block.index}
                  className="p-4 rounded-xl bg-slate-950 border border-slate-800/80 hover:border-cyan-500/30 transition-all space-y-3"
                >
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-900 pb-2">
                    <div className="flex items-center gap-3">
                      <span className="px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-cyan-950 text-cyan-400 border border-cyan-500/20">
                        BLOCK #{block.index}
                      </span>
                      <span className="text-xs font-semibold text-white">
                        Record ID: {block.record_id} ({block.attack_type})
                      </span>
                    </div>

                    <div className="flex items-center gap-3 text-xs">
                      <span className="font-mono text-slate-400">{block.source_ip}</span>
                      <span className="text-slate-500 font-mono text-[11px]">{block.timestamp}</span>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                        block.status === 'ANCHORED' ? 'bg-purple-950 text-purple-300' : 'bg-emerald-950 text-emerald-300'
                      }`}>
                        {block.status}
                      </span>
                    </div>
                  </div>

                  {/* Hash Linkage View */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px] font-mono">
                    <div className="p-2 rounded bg-slate-900/60 border border-slate-800/60 flex items-center justify-between">
                      <div className="truncate">
                        <span className="text-slate-500 block text-[9px] uppercase">Previous Block Hash (prev_hash)</span>
                        <span className="text-slate-400 truncate block">{block.prev_hash}</span>
                      </div>
                      <button
                        onClick={() => copyToClipboard(block.prev_hash)}
                        className="text-slate-500 hover:text-cyan-400 p-1 cursor-pointer"
                        title="Copy Previous Hash"
                      >
                        {copiedHash === block.prev_hash ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                      </button>
                    </div>

                    <div className="p-2 rounded bg-cyan-950/20 border border-cyan-500/20 flex items-center justify-between">
                      <div className="truncate">
                        <span className="text-cyan-500 block text-[9px] uppercase font-bold">Current Block Hash (record_hash)</span>
                        <span className="text-cyan-300 font-bold truncate block">{block.record_hash}</span>
                      </div>
                      <button
                        onClick={() => copyToClipboard(block.record_hash)}
                        className="text-slate-500 hover:text-cyan-400 p-1 cursor-pointer"
                        title="Copy Record Hash"
                      >
                        {copiedHash === block.record_hash ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
