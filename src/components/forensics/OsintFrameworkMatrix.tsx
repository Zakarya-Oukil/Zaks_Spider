import React, { useState, useMemo } from 'react';
import { 
  Search, ExternalLink, Globe, User, Mail, Network, Phone, 
  MapPin, FileText, ShieldAlert, Database, Eye, Terminal, 
  ArrowRight, Copy, Check, Filter, Layers, Compass, Sparkles
} from 'lucide-react';

interface OsintTool {
  name: string;
  url: string;
  queryUrl?: string;
  desc: string;
  tags: string[];
  native?: boolean;
}

interface OsintCategory {
  id: string;
  label: string;
  icon: React.ReactNode;
  description: string;
  tools: OsintTool[];
}

const OSINT_FRAMEWORK_DATA: OsintCategory[] = [
  {
    id: 'username',
    label: 'Username',
    icon: <User className="w-4 h-4 text-cyan-400" />,
    description: 'Cross-platform alias search, account enumeration, and profile discovery',
    tools: [
      { name: 'WhatsMyName Web', url: 'https://whatsmyname.app/', queryUrl: 'https://whatsmyname.app/?q={target}', desc: 'Fast identification of usernames across 600+ web platforms', tags: ['Profiles', 'Global'] },
      { name: 'NameChk', url: 'https://namechk.com/', queryUrl: 'https://namechk.com/', desc: 'Check username availability and registered social network handles', tags: ['Social', 'Handles'] },
      { name: 'UserSearch', url: 'https://usersearch.com/', desc: 'Username, email and phone research using public and integrated premium data. Some username searches need no account; full access requires an account and premium data is paid.', tags: ['Freemium', 'Username', 'Email', 'Phone'] },
      { name: 'Instant Username Search', url: 'https://instantusername.com/', queryUrl: 'https://instantusername.com/#/?q={target}', desc: 'Real-time WebSocket handle availability across 100+ services', tags: ['Fast', 'Live'] },
      { name: 'GitHub User Search', url: 'https://github.com/search', queryUrl: 'https://github.com/search?q={target}&type=users', desc: 'Code commits, Gists, PGP public keys, and repository history', tags: ['Dev', 'Code'] },
      { name: 'Keybase Directory', url: 'https://keybase.io/', queryUrl: 'https://keybase.io/{target}', desc: 'Cryptographic identity proofs, PGP keys, and verified social ties', tags: ['Crypto', 'PGP'] },
      { name: 'CheckUsernames', url: 'https://checkusernames.com/', desc: 'Legacy username verification across 160+ niche forums', tags: ['Forums'] },
    ]
  },
  {
    id: 'email',
    label: 'Email Address',
    icon: <Mail className="w-4 h-4 text-emerald-400" />,
    description: 'Breach credential checks, MX deliverability, and corporate address harvesting',
    tools: [
      { name: 'Have I Been Pwned', url: 'https://haveibeenpwned.com/', queryUrl: 'https://haveibeenpwned.com/account/{target}', desc: 'Tens of billions of compromised records across public data breaches', tags: ['Breach', 'Official'] },
      { name: 'Hunter.io', url: 'https://hunter.io/', queryUrl: 'https://hunter.io/try/search/{target}', desc: 'Corporate email format discovery (e.g. first.last@domain.com)', tags: ['B2B', 'Corporate'] },
      { name: 'EmailHippo', url: 'https://tools.verifyemailaddress.io/', desc: 'Real-time SMTP handshake and mailbox existence tester', tags: ['SMTP', 'Verification'] },
      { name: 'DeHashed', url: 'https://dehashed.com/', queryUrl: 'https://dehashed.com/search?query={target}', desc: 'Deep breach asset search engine for emails, usernames, IPs, and hashes', tags: ['Threat Intel', 'Leaks'] },
      { name: 'IntelX (Intelligence X)', url: 'https://intelx.io/', queryUrl: 'https://intelx.io/?s={target}', desc: 'Darknet paste search, historical leaks, and document exposures', tags: ['Darknet', 'Pastes'] },
      { name: 'Epieos', url: 'https://epieos.com/', queryUrl: 'https://epieos.com/?q={target}', desc: 'Google account, calendar, and avatar lookup from email addresses', tags: ['Google', 'OSINT'] },
    ]
  },
  {
    id: 'domain',
    label: 'Domain Name',
    icon: <Globe className="w-4 h-4 text-blue-400" />,
    description: 'Passive DNS, Certificate Transparency, domain dossiers, and routing graphs',
    tools: [
      { name: 'CentralOps Domain Dossier', url: 'https://centralops.net/co/DomainDossier.aspx', queryUrl: 'https://centralops.net/co/DomainDossier.aspx?dom_whois=true&dom_dns=true&traceroute=true&net_whois=true&addr={target}', desc: 'Consolidated domain whois, DNS trace, and network allocation', tags: ['Dossier', 'DNS'], native: true },
      { name: 'crt.sh (Certificate Transparency)', url: 'https://crt.sh/', queryUrl: 'https://crt.sh/?q={target}', desc: 'Cryptographic CT ledger of all SSL certificates ever issued for a domain', tags: ['SSL', 'Subdomains'] },
      { name: 'DNSDumpster', url: 'https://dnsdumpster.com/', desc: 'DNS reconnaissance tool with interactive visual mapping of host records', tags: ['Graph', 'Recon'] },
      { name: 'urlscan.io', url: 'https://urlscan.io/', queryUrl: 'https://urlscan.io/search/#domain:{target}', desc: 'Automated browser sandbox, DOM screenshots, and redirect visualizer', tags: ['Sandbox', 'DOM'], native: true },
      { name: 'Wayback Machine (Archive.org)', url: 'https://web.archive.org/', queryUrl: 'https://web.archive.org/web/*/{target}', desc: 'Historical snapshots, legacy endpoints, and archived parameters', tags: ['Historical', 'Archive'] },
      { name: 'SecurityTrails', url: 'https://securitytrails.com/', queryUrl: 'https://securitytrails.com/domain/{target}/dns', desc: 'Historical DNS records, passive WHOIS changes, and subdomains', tags: ['Passive DNS'] },
      { name: 'CIRCL Lookyloo', url: 'https://lookyloo.circl.lu/', queryUrl: 'https://lookyloo.circl.lu/', desc: 'Visual tree of web page execution, third-party iframes, and redirect paths', tags: ['Tree', 'CIRCL'], native: true },
    ]
  },
  {
    id: 'ip',
    label: 'IP & ASN',
    icon: <Network className="w-4 h-4 text-rose-400" />,
    description: 'Threat reputation, open port scanners, autonomous systems, and blacklists',
    tools: [
      { name: 'AbuseIPDB', url: 'https://www.abuseipdb.com/', queryUrl: 'https://www.abuseipdb.com/check/{target}', desc: 'Crowdsourced IP abuse confidence scoring and malicious reporting', tags: ['Reputation', 'Blacklist'] },
      { name: 'Shodan InternetDB', url: 'https://shodan.io/', queryUrl: 'https://www.shodan.io/host/{target}', desc: 'Internet-wide open port banner enumeration and CVE tags', tags: ['Scada', 'Ports'], native: true },
      { name: 'Censys Search', url: 'https://search.censys.io/', queryUrl: 'https://search.censys.io/hosts/{target}', desc: 'Attack surface search engine with high-frequency TLS certificate maps', tags: ['TLS', 'Origin IP'] },
      { name: 'GreyNoise Visualizer', url: 'https://viz.greynoise.io/', queryUrl: 'https://viz.greynoise.io/ip/{target}', desc: 'Differentiates benign mass internet noise from targeted exploits', tags: ['Noise', 'Oracles'] },
      { name: 'ARIN RDAP Whois', url: 'https://www.arin.net/', queryUrl: 'https://search.arin.net/rdap/?query={target}', desc: 'Official IETF RFC 7480/7484 IP NetRange, CIDR, and POC registry', tags: ['RIR', 'IETF'], native: true },
      { name: 'BGPView', url: 'https://bgpview.io/', queryUrl: 'https://bgpview.io/ip/{target}', desc: 'Real-time BGP routing prefixes, ASN upstreams, and peering topology', tags: ['Routing', 'BGP'] },
      { name: 'VirusTotal IP Dossier', url: 'https://www.virustotal.com/', queryUrl: 'https://www.virustotal.com/gui/ip-address/{target}', desc: '70+ AV engine detection ratios, communicating files, and passive DNS', tags: ['CTI', 'Malware'] },
    ]
  },
  {
    id: 'telephone',
    label: 'Telephone',
    icon: <Phone className="w-4 h-4 text-amber-400" />,
    description: 'ITU-T validation, carrier routing, line type detection, and caller ID databases',
    tools: [
      { name: 'Numverify', url: 'https://numverify.com/', desc: 'Global phone number validation, carrier identification, and line type', tags: ['Carrier', 'Validation'] },
      { name: 'FreeCarrierLookup', url: 'https://freecarrierlookup.com/', desc: 'Look up wireless carrier and SMS/MMS gateway address for any US/CA number', tags: ['SMS', 'Wireless'] },
      { name: 'Truecaller Web', url: 'https://www.truecaller.com/', queryUrl: 'https://www.truecaller.com/search/none/{target}', desc: 'Crowdsourced caller identification and spam reputation index', tags: ['CallerID', 'Global'] },
      { name: 'Twilio Lookup Tool', url: 'https://www.twilio.com/lookup', desc: 'Authoritative telephony carrier, line type (VoIP/Mobile/Landline) and caller name', tags: ['Telco', 'VoIP'] },
    ]
  },
  {
    id: 'threat_intel',
    label: 'Threat Intel & CTI',
    icon: <ShieldAlert className="w-4 h-4 text-purple-400" />,
    description: 'Active pulse indicators, malware sandboxes, CISA KEV, and exploit prediction',
    tools: [
      { name: 'AlienVault OTX', url: 'https://otx.alienvault.com/', queryUrl: 'https://otx.alienvault.com/indicator/ip/{target}', desc: 'Crowdsourced community threat pulses, passive DNS, and associated malware', tags: ['Pulses', 'AT&T'] },
      { name: 'Hybrid Analysis', url: 'https://www.hybrid-analysis.com/', queryUrl: 'https://www.hybrid-analysis.com/search?query={target}', desc: 'Automated CrowdStrike Falcon sandbox detonation and ATT&CK mappings', tags: ['Sandbox', 'DFIR'] },
      { name: 'MITRE CVE List', url: 'https://cve.mitre.org/', queryUrl: 'https://www.cve.org/CVERecord?id={target}', desc: 'Standardized Common Vulnerabilities and Exposures dictionary', tags: ['Vulnerabilities', 'MITRE'], native: true },
      { name: 'FIRST.org EPSS', url: 'https://www.first.org/epss/', desc: 'Exploit Prediction Scoring System: machine learning probability of real-world exploitation', tags: ['EPSS', 'Predictor'], native: true },
      { name: 'CIRCL Hashlookup', url: 'https://hashlookup.circl.lu/', desc: 'NSRL authentic operating system file verification vs suspicious malware hashes', tags: ['NSRL', 'Forensics'], native: true },
    ]
  },
  {
    id: 'darkweb',
    label: 'Dark Web & Leaks',
    icon: <Eye className="w-4 h-4 text-neutral-400" />,
    description: 'Onion indexing, ransomware negotiation leak blogs, and credential archives',
    tools: [
      { name: 'Ahmia.fi (Tor Engine)', url: 'https://ahmia.fi/', queryUrl: 'https://ahmia.fi/search/?q={target}', desc: 'Public search index for Tor hidden services with strict abuse filtering', tags: ['Onion', 'Tor'] },
      { name: 'Ransomware.live', url: 'https://www.ransomware.live/', queryUrl: 'https://www.ransomware.live/#/victims?search={target}', desc: 'Live monitoring of active ransomware extortion groups and victim proof drops', tags: ['Extortion', 'Breach'] },
      { name: 'Tor2Web Gateway', url: 'https://onion.ly/', desc: 'HTTP proxy to inspect onion resources without a local Tor proxy daemon', tags: ['Proxy', 'Onion'] },
    ]
  },
  {
    id: 'geolocation',
    label: 'GEOINT & IMINT',
    icon: <MapPin className="w-4 h-4 text-teal-400" />,
    description: 'Satellite imagery, coordinate conversion, solar angle shadows, and flight radar',
    tools: [
      { name: 'SunCalc (Solar Shadows)', url: 'https://www.suncalc.org/', desc: 'Determine sun altitude and shadow direction at any point on Earth for timestamp verification', tags: ['Shadows', 'Chronolocation'] },
      { name: 'DualMaps', url: 'https://www.mapchannels.com/dualmaps.aspx', desc: 'Synchronized aerial satellite, Google Street View, and topographic terrain view', tags: ['Imagery', 'Sync'] },
      { name: 'FlightRadar24', url: 'https://www.flightradar24.com/', desc: 'Real-time global ADS-B transponder aircraft tracking and flight playback', tags: ['ADS-B', 'Aviation'] },
      { name: 'OpenStreetMap', url: 'https://www.openstreetmap.org/', desc: 'Open-access collaborative geographic database with deep infrastructure tags', tags: ['OpenData', 'Maps'] },
    ]
  }
];

interface OsintFrameworkMatrixProps {
  onPivotToTarget?: (target: string, type: 'IP' | 'DOMAIN' | 'EMAIL' | 'USERNAME') => void;
}

export const OsintFrameworkMatrix: React.FC<OsintFrameworkMatrixProps> = ({ onPivotToTarget }) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [activeCategory, setActiveCategory] = useState<string>('all');
  const [quickTarget, setQuickTarget] = useState('');
  const [copiedUrl, setCopiedUrl] = useState<string | null>(null);

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedUrl(id);
    setTimeout(() => setCopiedUrl(null), 1800);
  };

  const filteredCategories = useMemo(() => {
    const q = searchQuery.toLowerCase().trim();
    return OSINT_FRAMEWORK_DATA.map(cat => {
      if (activeCategory !== 'all' && cat.id !== activeCategory) {
        return { ...cat, tools: [] };
      }
      const matchingTools = cat.tools.filter(t => {
        if (!q) return true;
        return (
          t.name.toLowerCase().includes(q) ||
          t.desc.toLowerCase().includes(q) ||
          t.tags.some(tag => tag.toLowerCase().includes(q))
        );
      });
      return { ...cat, tools: matchingTools };
    }).filter(cat => cat.tools.length > 0);
  }, [searchQuery, activeCategory]);

  const totalToolsCount = useMemo(() => {
    return filteredCategories.reduce((acc, c) => acc + c.tools.length, 0);
  }, [filteredCategories]);

  return (
    <div className="flex flex-col h-full bg-[#000000] text-neutral-200 font-mono select-text overflow-hidden">
      {/* Top Banner & Search Control */}
      <div className="p-4 bg-[#050505] border-b border-neutral-800 shrink-0 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <div className="p-1.5 bg-neutral-900 border border-neutral-800 text-cyan-400">
              <Compass className="w-4 h-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-bold text-white uppercase tracking-wider">
                  OSINT FRAMEWORK MATRIX
                </span>
                <span className="text-[10px] px-1.5 py-0.2 bg-cyan-950/60 border border-cyan-800/60 text-cyan-400 font-bold">
                  {totalToolsCount} ORACLES AVAILABLE
                </span>
              </div>
              <span className="text-[10px] text-neutral-500">
                Interactive Hierarchical Intelligence Directory & Rapid Pivot Hub
              </span>
            </div>
          </div>

          {/* Quick Target Injector */}
          <div className="flex items-center gap-2">
            <div className="flex items-center bg-[#000000] border border-neutral-800 px-2.5 py-1 text-xs">
              <span className="text-[10px] uppercase text-neutral-500 font-bold mr-2">Target Seed:</span>
              <input
                type="text"
                value={quickTarget}
                onChange={e => setQuickTarget(e.target.value)}
                placeholder="e.g. 8.8.8.8, domain.com, username"
                className="bg-transparent border-none text-cyan-400 placeholder:text-neutral-700 outline-none w-48 text-xs font-mono"
              />
            </div>
            {quickTarget && (
              <button
                onClick={() => setQuickTarget('')}
                className="px-2 py-1 text-[10px] bg-neutral-900 border border-neutral-800 text-neutral-400 hover:text-white"
              >
                Clear
              </button>
            )}
          </div>
        </div>

        {/* Search & Category Filter Pills */}
        <div className="flex flex-wrap items-center gap-2 pt-1">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-neutral-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchQuery}
              onChange={e => setSearchQuery(e.target.value)}
              placeholder="Search tools, capabilities, keywords (e.g. breach, passive dns, sandbox, tor)..."
              className="w-full bg-[#000000] border border-neutral-800 pl-8 pr-3 py-1.5 text-xs text-neutral-200 placeholder:text-neutral-700 outline-none focus:border-cyan-500 transition-colors"
            />
          </div>

          <button
            onClick={() => setActiveCategory('all')}
            className={`px-2.5 py-1.5 text-[11px] border transition cursor-pointer ${
              activeCategory === 'all'
                ? 'bg-neutral-800 text-white border-neutral-700 font-bold'
                : 'bg-[#000000] text-neutral-500 border-neutral-800 hover:text-neutral-300'
            }`}
          >
            All Categories
          </button>

          {OSINT_FRAMEWORK_DATA.map(c => (
            <button
              key={c.id}
              onClick={() => setActiveCategory(c.id)}
              className={`flex items-center gap-1.5 px-2.5 py-1.5 text-[11px] border transition cursor-pointer ${
                activeCategory === c.id
                  ? 'bg-neutral-800 text-white border-neutral-700 font-bold'
                  : 'bg-[#000000] text-neutral-500 border-neutral-800 hover:text-neutral-300'
              }`}
            >
              {c.icon}
              <span>{c.label}</span>
            </button>
          ))}
        </div>
      </div>

      {/* Main Grid View */}
      <div className="flex-1 overflow-y-auto p-4 space-y-6">
        {filteredCategories.length === 0 ? (
          <div className="p-8 border border-dashed border-neutral-800 text-center text-xs text-neutral-500">
            No OSINT tools match your filter query "{searchQuery}".
          </div>
        ) : (
          filteredCategories.map(cat => (
            <div key={cat.id} className="space-y-2.5">
              <div className="flex items-center justify-between border-b border-neutral-900 pb-1.5">
                <div className="flex items-center gap-2">
                  {cat.icon}
                  <span className="text-xs font-bold text-white uppercase tracking-wider">
                    {cat.label}
                  </span>
                  <span className="text-[10px] text-neutral-500">
                    — {cat.description}
                  </span>
                </div>
                <span className="text-[10px] text-neutral-600 font-bold">
                  {cat.tools.length} TOOLS
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                {cat.tools.map((tool, idx) => {
                  const targetUrl = quickTarget && tool.queryUrl
                    ? tool.queryUrl.replace('{target}', encodeURIComponent(quickTarget.trim()))
                    : tool.url;

                  return (
                    <div
                      key={idx}
                      className="p-3 bg-[#030303] border border-neutral-800/80 hover:border-neutral-700 transition flex flex-col justify-between group"
                    >
                      <div className="space-y-1.5">
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex items-center gap-1.5">
                            <span className="text-xs font-bold text-neutral-200 group-hover:text-white transition-colors">
                              {tool.name}
                            </span>
                            {tool.native && (
                              <span className="text-[9px] px-1 py-0.2 bg-emerald-950/60 border border-emerald-800/60 text-emerald-400 font-bold">
                                NATIVE ENGINE
                              </span>
                            )}
                          </div>
                          <div className="flex items-center gap-1 shrink-0">
                            <button
                              onClick={() => copyToClipboard(targetUrl, `${cat.id}-${idx}`)}
                              className="p-1 hover:bg-neutral-900 text-neutral-500 hover:text-neutral-300 transition-colors"
                              title="Copy Target URL"
                            >
                              {copiedUrl === `${cat.id}-${idx}` ? (
                                <Check className="w-3 h-3 text-emerald-400" />
                              ) : (
                                <Copy className="w-3 h-3" />
                              )}
                            </button>
                            <a
                              href={targetUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="p-1 hover:bg-neutral-900 text-neutral-500 hover:text-cyan-400 transition-colors"
                              title="Open External Resource"
                            >
                              <ExternalLink className="w-3 h-3" />
                            </a>
                          </div>
                        </div>

                        <p className="text-[11px] text-neutral-400 leading-relaxed">
                          {tool.desc}
                        </p>
                      </div>

                      <div className="pt-3 flex items-center justify-between border-t border-neutral-900/80 mt-2">
                        <div className="flex flex-wrap gap-1">
                          {tool.tags.map((tag, tIdx) => (
                            <span
                              key={tIdx}
                              className="text-[9px] px-1.5 py-0.2 bg-neutral-900/80 border border-neutral-800 text-neutral-500"
                            >
                              {tag}
                            </span>
                          ))}
                        </div>

                        {quickTarget && tool.queryUrl && (
                          <a
                            href={targetUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-[10px] text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-bold group-hover:translate-x-0.5 transition-transform"
                          >
                            <span>Query "{quickTarget}"</span>
                            <ArrowRight className="w-2.5 h-2.5" />
                          </a>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
};
