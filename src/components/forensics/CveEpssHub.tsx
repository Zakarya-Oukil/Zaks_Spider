import React, { useState, useMemo } from 'react';
import { 
  ShieldAlert, Bug, Search, Loader2, ExternalLink, AlertTriangle, 
  CheckCircle2, TrendingUp, Cpu, Copy, Check, Terminal, Layers
} from 'lucide-react';
import { CISA_KEV_CATALOG } from '../../data/cveIntelligence';

export const CveEpssHub: React.FC = () => {
  const [cveQuery, setCveQuery] = useState('CVE-2024-3400');
  const [isLoading, setIsLoading] = useState(false);
  const [cveData, setCveData] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copyText = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  // Local CISA KEV match
  const matchedKev = useMemo(() => {
    const q = cveQuery.trim().toUpperCase();
    return CISA_KEV_CATALOG.find(item => item.cveID === q);
  }, [cveQuery]);

  const queryCve = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const clean = cveQuery.trim().toUpperCase();
    if (!clean.startsWith('CVE-')) {
      setError('Please provide a valid CVE identifier (format: CVE-YYYY-NNNNN)');
      return;
    }

    setIsLoading(true);
    setError(null);

    try {
      const res = await fetch('/api/osint', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'cve_epss', cve: clean })
      });
      const json = await res.json();
      if (!json.success) throw new Error(json.error || 'Failed to query CVE / EPSS intelligence');
      setCveData(json.data);
    } catch (err: any) {
      setError(err?.message || 'CVE intelligence lookup failed');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="flex flex-col h-full bg-[#000000] text-neutral-200 font-mono select-text overflow-hidden">
      {/* Header & Search */}
      <div className="p-4 bg-[#050505] border-b border-neutral-800 shrink-0 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="p-1.5 bg-neutral-900 border border-neutral-800 text-purple-400">
              <Bug className="w-4 h-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-bold text-white uppercase tracking-wider">
                  CVE LIST & EPSS EXPLOIT PREDICTION ORACLE
                </span>
                <span className="text-[10px] px-1.5 py-0.2 bg-purple-950/60 border border-purple-800/60 text-purple-400 font-bold">
                  FIRST.org + MITRE
                </span>
              </div>
              <span className="text-[10px] text-neutral-500">
                Live Exploit Prediction Scoring System (EPSS) Probability & CISA KEV Cross-Referencing
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <a
              href={`https://cve.mitre.org/cgi-bin/cvename.cgi?name=${encodeURIComponent(cveQuery)}`}
              target="_blank"
              rel="noopener noreferrer"
              className="flex items-center gap-1 text-[11px] text-neutral-500 hover:text-purple-400"
            >
              <span>MITRE CVE</span>
              <ExternalLink className="w-3 h-3" />
            </a>
            <a
              href="https://www.first.org/epss/"
              target="_blank"
              rel="noopener noreferrer"
              className="flex items-center gap-1 text-[11px] text-neutral-500 hover:text-cyan-400"
            >
              <span>FIRST.org EPSS</span>
              <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        </div>

        <form onSubmit={queryCve} className="flex gap-2">
          <div className="relative flex-1">
            <Search className="w-3.5 h-3.5 text-neutral-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={cveQuery}
              onChange={e => setCveQuery(e.target.value.toUpperCase())}
              placeholder="Enter CVE ID (e.g. CVE-2024-3400, CVE-2023-46805, CVE-2021-44228)..."
              className="w-full bg-[#000000] border border-neutral-800 pl-8 pr-3 py-1.5 text-xs text-neutral-200 placeholder:text-neutral-700 outline-none focus:border-purple-500 font-mono"
            />
          </div>
          <button
            type="submit"
            disabled={isLoading}
            className="px-4 py-1.5 bg-neutral-900 border border-neutral-700 hover:border-purple-500 hover:text-white text-xs font-bold text-neutral-300 transition flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            {isLoading ? <Loader2 className="w-3.5 h-3.5 animate-spin text-purple-400" /> : <TrendingUp className="w-3.5 h-3.5 text-purple-400" />}
            <span>PREDICT EXPLOIT RISK</span>
          </button>
        </form>
      </div>

      {/* Main Body */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {error && (
          <div className="p-3 bg-red-950/20 border border-red-900/60 text-xs text-red-400 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {!cveData && !isLoading && !error && (
          <div className="p-8 border border-dashed border-neutral-800 text-center text-xs text-neutral-500 space-y-2">
            <p>Query any CVE identifier to retrieve its machine-learning EPSS probability (likelihood of weaponization in the next 30 days) and MITRE advisory.</p>
            <div className="flex justify-center gap-2 pt-2">
              {['CVE-2024-3400', 'CVE-2023-46805', 'CVE-2024-1709', 'CVE-2021-44228'].map(c => (
                <button
                  key={c}
                  onClick={() => { setCveQuery(c); }}
                  className="px-2 py-1 bg-neutral-900 border border-neutral-800 hover:border-neutral-700 text-neutral-400 text-[10px] cursor-pointer"
                >
                  {c}
                </button>
              ))}
            </div>
          </div>
        )}

        {cveData && (
          <>
            {/* Top Stat Gauges */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              {/* EPSS Score Gauge */}
              <div className="p-3 bg-[#050505] border border-neutral-800 space-y-1">
                <span className="text-[10px] uppercase tracking-wider text-neutral-500 font-bold">EPSS Probability</span>
                <div className="text-xl font-bold text-purple-400">
                  {cveData.epssScore !== null ? `${(cveData.epssScore * 100).toFixed(2)}%` : 'N/A'}
                </div>
                <div className="text-[10px] text-neutral-400">Next 30-day exploit likelihood</div>
              </div>

              {/* EPSS Percentile Gauge */}
              <div className="p-3 bg-[#050505] border border-neutral-800 space-y-1">
                <span className="text-[10px] uppercase tracking-wider text-neutral-500 font-bold">EPSS Percentile</span>
                <div className="text-xl font-bold text-cyan-400">
                  {cveData.epssPercentile !== null ? `Top ${((1 - cveData.epssPercentile) * 100).toFixed(2)}%` : 'N/A'}
                </div>
                <div className="text-[10px] text-neutral-400">Relative to all known CVEs</div>
              </div>

              {/* CVSS Severity */}
              <div className="p-3 bg-[#050505] border border-neutral-800 space-y-1">
                <span className="text-[10px] uppercase tracking-wider text-neutral-500 font-bold">CVSS Severity</span>
                <div className="text-xl font-bold text-rose-400">
                  {cveData.mitre?.cvss ? `${cveData.mitre.cvss} (${cveData.mitre.severity})` : 'N/A'}
                </div>
                <div className="text-[10px] text-neutral-400">Base Metric Score</div>
              </div>

              {/* CISA KEV Status */}
              <div className="p-3 bg-[#050505] border border-neutral-800 space-y-1">
                <span className="text-[10px] uppercase tracking-wider text-neutral-500 font-bold">CISA KEV Catalog</span>
                <div className={`text-sm font-bold ${matchedKev ? 'text-red-400' : 'text-neutral-400'}`}>
                  {matchedKev ? 'IN THE WILD (ACTIVE KEV)' : 'NOT LISTED IN KEV'}
                </div>
                <div className="text-[10px] text-neutral-400">Federal Directive Catalog</div>
              </div>
            </div>

            {/* CISA KEV Action Card if Matched */}
            {matchedKev && (
              <div className="p-4 bg-red-950/20 border border-red-800 space-y-2">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-red-400" />
                    <span className="text-xs font-bold text-red-400 uppercase tracking-wider">
                      CONFIRMED IN CISA KNOWN EXPLOITED VULNERABILITIES CATALOG
                    </span>
                  </div>
                  <span className="text-[10px] px-1.5 py-0.2 bg-red-900/60 border border-red-700 text-red-300">
                    Mandatory Due Date: {matchedKev.dueDate}
                  </span>
                </div>
                <div className="text-xs text-neutral-200">
                  <strong>Required Remediation:</strong> {matchedKev.requiredAction}
                </div>
                {matchedKev.knownRansomwareCampaignUse && (
                  <div className="text-[11px] text-amber-300">
                    ⚠️ <strong>Ransomware Association:</strong> Observed in active ransomware syndicate campaigns.
                  </div>
                )}
                {matchedKev.notes && (
                  <div className="text-[11px] text-neutral-400">
                    <strong>Threat Actor Telemetry:</strong> {matchedKev.notes}
                  </div>
                )}
              </div>
            )}

            {/* MITRE Official Advisory Record */}
            <div className="p-3 bg-[#050505] border border-neutral-800 space-y-3">
              <div className="flex items-center justify-between border-b border-neutral-900 pb-2">
                <div className="flex items-center gap-2">
                  <Cpu className="w-3.5 h-3.5 text-purple-400" />
                  <span className="text-xs font-bold text-white uppercase tracking-wider">
                    OFFICIAL MITRE CVE RECORD: {cveData.cve}
                  </span>
                </div>
                <span className="text-[10px] px-1.5 py-0.2 bg-neutral-900 border border-neutral-800 text-neutral-400">
                  State: {cveData.mitre?.state || 'PUBLISHED'}
                </span>
              </div>

              <div>
                <h4 className="text-xs font-bold text-neutral-200 mb-1">
                  {cveData.mitre?.title || 'Vulnerability Overview'}
                </h4>
                <p className="text-xs text-neutral-400 leading-relaxed bg-[#000000] p-3 border border-neutral-800 select-all">
                  {cveData.mitre?.description || 'No descriptive text provided in upstream MITRE record.'}
                </p>
              </div>

              <div className="flex flex-wrap gap-2 pt-2 border-t border-neutral-900">
                <a
                  href={`https://nvd.nist.gov/vuln/detail/${cveData.cve}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="px-2.5 py-1 bg-neutral-900 hover:bg-neutral-800 border border-neutral-800 text-neutral-300 text-xs flex items-center gap-1.5"
                >
                  <span>NIST NVD Advisory</span>
                  <ExternalLink className="w-3 h-3 text-neutral-500" />
                </a>

                <a
                  href={`https://www.cve.org/CVERecord?id=${cveData.cve}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="px-2.5 py-1 bg-neutral-900 hover:bg-neutral-800 border border-neutral-800 text-neutral-300 text-xs flex items-center gap-1.5"
                >
                  <span>CVE.org Official Record</span>
                  <ExternalLink className="w-3 h-3 text-neutral-500" />
                </a>

                <a
                  href={`https://github.com/advisories?query=${cveData.cve}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="px-2.5 py-1 bg-neutral-900 hover:bg-neutral-800 border border-neutral-800 text-neutral-300 text-xs flex items-center gap-1.5"
                >
                  <span>GitHub Security Advisory</span>
                  <ExternalLink className="w-3 h-3 text-neutral-500" />
                </a>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
