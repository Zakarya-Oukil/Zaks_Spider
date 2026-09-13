import React, { useState } from 'react';
import { 
  KeyRound, ShieldAlert, ShieldCheck, AlertTriangle, Search, 
  Loader2, ExternalLink, Copy, Check, Eye, EyeOff, Lock, Hash, Shield, Terminal
} from 'lucide-react';

export const HibpCredentialAudit: React.FC = () => {
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [isChecking, setIsChecking] = useState(false);
  const [auditResult, setAuditResult] = useState<{
    sha1: string;
    prefix: string;
    suffix: string;
    pwnedCount: number | null;
    isCompromised: boolean;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [emailQuery, setEmailQuery] = useState('');

  // SHA-1 helper via Web Crypto API
  const computeSha1 = async (input: string): Promise<string> => {
    const encoder = new TextEncoder();
    const data = encoder.encode(input);
    const hashBuffer = await crypto.subtle.digest('SHA-1', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  };

  const checkPwnedPassword = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!password) return;

    setIsChecking(true);
    setError(null);
    setAuditResult(null);

    try {
      const fullHash = await computeSha1(password);
      const prefix = fullHash.slice(0, 5);
      const suffix = fullHash.slice(5);

      // Official k-Anonymity API (100% free, zero key required)
      const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
      if (!res.ok) throw new Error(`HIBP API responded with HTTP ${res.status}`);

      const bodyText = await res.text();
      const lines = bodyText.split('\n');
      let pwnedCount = 0;

      for (const line of lines) {
        const [hashSuffix, countStr] = line.trim().split(':');
        if (hashSuffix === suffix) {
          pwnedCount = parseInt(countStr, 10) || 0;
          break;
        }
      }

      setAuditResult({
        sha1: fullHash,
        prefix,
        suffix,
        pwnedCount,
        isCompromised: pwnedCount > 0
      });
    } catch (err: any) {
      setError(err?.message || 'Failed to query HIBP Pwned Passwords API');
    } finally {
      setIsChecking(false);
    }
  };

  return (
    <div className="flex flex-col h-full bg-[#000000] text-neutral-200 font-mono select-text overflow-hidden">
      {/* Header Banner */}
      <div className="p-4 bg-[#050505] border-b border-neutral-800 shrink-0 space-y-2">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="p-1.5 bg-neutral-900 border border-neutral-800 text-rose-400">
              <KeyRound className="w-4 h-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-bold text-white uppercase tracking-wider">
                  HAVE I BEEN PWNED (HIBP) CREDENTIAL AUDIT
                </span>
                <span className="text-[10px] px-1.5 py-0.2 bg-rose-950/60 border border-rose-800/60 text-rose-400 font-bold">
                  k-ANONYMITY ENGINE
                </span>
              </div>
              <span className="text-[10px] text-neutral-500">
                Mathematical k-Anonymity Hash Auditor & Breach Intelligence Lab
              </span>
            </div>
          </div>

          <a
            href="https://haveibeenpwned.com/"
            target="_blank"
            rel="noopener noreferrer"
            className="flex items-center gap-1 text-[11px] text-neutral-500 hover:text-rose-400"
          >
            <span>haveibeenpwned.com</span>
            <ExternalLink className="w-3 h-3" />
          </a>
        </div>
      </div>

      {/* Main Body */}
      <div className="flex-1 overflow-y-auto p-4 space-y-6">
        {/* Section 1: Pwned Passwords (k-Anonymity) */}
        <div className="p-4 bg-[#030303] border border-neutral-800 space-y-4">
          <div className="flex items-center justify-between border-b border-neutral-900 pb-2">
            <div className="flex items-center gap-2">
              <Lock className="w-3.5 h-3.5 text-rose-400" />
              <span className="text-xs font-bold text-white uppercase tracking-wider">
                1. PWNED PASSWORDS k-ANONYMITY AUDITOR
              </span>
            </div>
            <span className="text-[10px] text-emerald-400 font-bold">
              ZERO-KNOWLEDGE PRIVACY GUARANTEE
            </span>
          </div>

          <div className="text-[11px] text-neutral-400 leading-relaxed">
            Checks if a candidate password or hash exists in Troy Hunt’s 800M+ compromised passwords dataset.
            Using <strong>k-Anonymity</strong>, only the first 5 characters of the SHA-1 hash are queried.
            Your plaintext password and full hash <strong>never leave your local browser</strong>.
          </div>

          <form onSubmit={checkPwnedPassword} className="space-y-3">
            <div className="flex gap-2">
              <div className="relative flex-1">
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  placeholder="Enter test password to audit for breach exposure..."
                  className="w-full bg-[#000000] border border-neutral-800 px-3 py-2 text-xs text-neutral-200 placeholder:text-neutral-700 outline-none focus:border-rose-500 font-mono pr-10"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-neutral-500 hover:text-neutral-300"
                >
                  {showPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
              </div>
              <button
                type="submit"
                disabled={isChecking || !password}
                className="px-4 py-2 bg-neutral-900 border border-neutral-700 hover:border-rose-500 hover:text-white text-xs font-bold text-neutral-300 transition flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {isChecking ? <Loader2 className="w-3.5 h-3.5 animate-spin text-rose-400" /> : <Search className="w-3.5 h-3.5 text-rose-400" />}
                <span>CHECK EXPOSURE</span>
              </button>
            </div>
          </form>

          {error && (
            <div className="p-3 bg-red-950/20 border border-red-900/60 text-xs text-red-400 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {auditResult && (
            <div className={`p-4 border ${auditResult.isCompromised ? 'bg-red-950/20 border-red-800' : 'bg-emerald-950/20 border-emerald-800'} space-y-3`}>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  {auditResult.isCompromised ? (
                    <ShieldAlert className="w-5 h-5 text-red-400" />
                  ) : (
                    <ShieldCheck className="w-5 h-5 text-emerald-400" />
                  )}
                  <span className={`text-sm font-bold uppercase tracking-wider ${auditResult.isCompromised ? 'text-red-400' : 'text-emerald-400'}`}>
                    {auditResult.isCompromised
                      ? `PWNED! COMPROMISED IN ${auditResult.pwnedCount?.toLocaleString()} BREACHES`
                      : 'CLEAN: ZERO KNOWN BREACH OCCURRENCES'}
                  </span>
                </div>
                <span className="text-[10px] px-2 py-0.5 bg-neutral-900 border border-neutral-800 text-neutral-400">
                  k-Anonymity Verified
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-[11px] pt-1 border-t border-neutral-900">
                <div className="p-2 bg-[#000000] border border-neutral-800">
                  <span className="text-neutral-500 block text-[9px]">Calculated SHA-1 Hash:</span>
                  <span className="text-neutral-300 font-mono select-all break-all">{auditResult.sha1}</span>
                </div>
                <div className="p-2 bg-[#000000] border border-neutral-800">
                  <span className="text-neutral-500 block text-[9px]">Query Prefix (Sent to API):</span>
                  <span className="text-cyan-400 font-mono select-all">{auditResult.prefix}</span>
                </div>
                <div className="p-2 bg-[#000000] border border-neutral-800">
                  <span className="text-neutral-500 block text-[9px]">Private Suffix (Local Only):</span>
                  <span className="text-purple-400 font-mono select-all">{auditResult.suffix}</span>
                </div>
              </div>

              {auditResult.isCompromised && (
                <div className="text-xs text-red-300 space-y-1">
                  <div>⚠️ <strong>Defensive Action Required:</strong> This password has appeared in multiple publicly leaked credentials dumps and is subject to automated credential-stuffing and dictionary attacks.</div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Section 2: Account & Email Breach Investigation Hub */}
        <div className="p-4 bg-[#030303] border border-neutral-800 space-y-4">
          <div className="flex items-center justify-between border-b border-neutral-900 pb-2">
            <div className="flex items-center gap-2">
              <Search className="w-3.5 h-3.5 text-cyan-400" />
              <span className="text-xs font-bold text-white uppercase tracking-wider">
                2. BREACHED EMAIL & IDENTITY CORRELATION PIVOTS
              </span>
            </div>
            <span className="text-[10px] text-neutral-500">
              Multi-Source Threat Databases
            </span>
          </div>

          <div className="flex gap-2">
            <input
              type="text"
              value={emailQuery}
              onChange={e => setEmailQuery(e.target.value)}
              placeholder="Enter email address or username to pivot across breach oracles..."
              className="flex-1 bg-[#000000] border border-neutral-800 px-3 py-2 text-xs text-neutral-200 placeholder:text-neutral-700 outline-none focus:border-cyan-500 font-mono"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <a
              href={`https://haveibeenpwned.com/account/${encodeURIComponent(emailQuery || 'test@example.com')}`}
              target="_blank"
              rel="noopener noreferrer"
              className="p-3 bg-[#000000] border border-neutral-800 hover:border-rose-700 transition flex flex-col justify-between group"
            >
              <div>
                <div className="font-bold text-neutral-200 group-hover:text-rose-400 flex items-center justify-between">
                  <span>HIBP Official</span>
                  <ExternalLink className="w-3 h-3 text-neutral-500" />
                </div>
                <p className="text-[10px] text-neutral-500 mt-1">Official breach repository & pastes check</p>
              </div>
              <span className="text-[9px] text-rose-400 font-bold mt-2">Open HIBP →</span>
            </a>

            <a
              href={`https://dehashed.com/search?query=${encodeURIComponent(emailQuery || 'test@example.com')}`}
              target="_blank"
              rel="noopener noreferrer"
              className="p-3 bg-[#000000] border border-neutral-800 hover:border-cyan-700 transition flex flex-col justify-between group"
            >
              <div>
                <div className="font-bold text-neutral-200 group-hover:text-cyan-400 flex items-center justify-between">
                  <span>DeHashed</span>
                  <ExternalLink className="w-3 h-3 text-neutral-500" />
                </div>
                <p className="text-[10px] text-neutral-500 mt-1">Deep asset search for compromised passwords & salts</p>
              </div>
              <span className="text-[9px] text-cyan-400 font-bold mt-2">Open DeHashed →</span>
            </a>

            <a
              href={`https://intelx.io/?s=${encodeURIComponent(emailQuery || 'test@example.com')}`}
              target="_blank"
              rel="noopener noreferrer"
              className="p-3 bg-[#000000] border border-neutral-800 hover:border-purple-700 transition flex flex-col justify-between group"
            >
              <div>
                <div className="font-bold text-neutral-200 group-hover:text-purple-400 flex items-center justify-between">
                  <span>Intelligence X</span>
                  <ExternalLink className="w-3 h-3 text-neutral-500" />
                </div>
                <p className="text-[10px] text-neutral-500 mt-1">Darknet pastes, public dumps, and archived leaks</p>
              </div>
              <span className="text-[9px] text-purple-400 font-bold mt-2">Open IntelX →</span>
            </a>

            <a
              href={`https://leakcheck.io/search?query=${encodeURIComponent(emailQuery || 'test@example.com')}`}
              target="_blank"
              rel="noopener noreferrer"
              className="p-3 bg-[#000000] border border-neutral-800 hover:border-amber-700 transition flex flex-col justify-between group"
            >
              <div>
                <div className="font-bold text-neutral-200 group-hover:text-amber-400 flex items-center justify-between">
                  <span>LeakCheck</span>
                  <ExternalLink className="w-3 h-3 text-neutral-500" />
                </div>
                <p className="text-[10px] text-neutral-500 mt-1">Corporate leak lookup and breach alerts</p>
              </div>
              <span className="text-[9px] text-amber-400 font-bold mt-2">Open LeakCheck →</span>
            </a>
          </div>
        </div>
      </div>
    </div>
  );
};
