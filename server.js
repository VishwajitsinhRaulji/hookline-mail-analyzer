const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const dns = require('node:dns').promises;
const net = require('node:net');

const ROOT = __dirname;
try {
  for (const line of fs.readFileSync(path.join(ROOT, '.env'), 'utf8').split(/\r?\n/)) {
    const match = line.match(/^\s*([A-Za-z_][A-Za-z\d_]*)\s*=\s*(.*?)\s*$/);
    if (match && !process.env[match[1]]) process.env[match[1]] = match[2].replace(/^['"]|['"]$/g, '');
  }
} catch {}

const PORT = Number(process.env.PORT) || 3000;
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8' };
let openPhishCache = { refreshedAt: 0, urls: new Set() };
let openPhishRefresh = null;

function sendJson(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
  res.end(JSON.stringify(body));
}

function isNonPublicIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b, c] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 192 && b === 0 && c === 0) || (a === 192 && b === 0 && c === 2) ||
      (a === 198 && (b === 18 || b === 19 || b === 51 && c === 100)) ||
      (a === 203 && b === 0 && c === 113);
  }
  if (net.isIPv6(ip)) {
    const value = ip.toLowerCase();
    return value === '::' || value === '::1' || value.startsWith('fc') || value.startsWith('fd') ||
      value.startsWith('fe80:') || value.startsWith('ff') || value.startsWith('2001:db8:');
  }
  return true;
}

function normalizeUrl(value) {
  try {
    const url = new URL(String(value).trim());
    if (!['http:', 'https:'].includes(url.protocol) || !url.hostname || url.username || url.password) return null;
    const host = url.hostname.toLowerCase().replace(/\.$/, '');
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || (net.isIP(host) && isNonPublicIp(host))) return null;
    url.hash = '';
    return { value: url.toString(), host };
  } catch { return null; }
}

function result(name, indicator, status, summary, malicious = false, extra = {}) {
  return { name, indicator, status, result: summary, malicious, ...extra };
}

async function fetchJson(url, options = {}) {
  const response = await fetch(url, { ...options, signal: AbortSignal.timeout(9000) });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}

async function vtLookup(kind, indicator) {
  if (!process.env.VIRUSTOTAL_API_KEY) return result('VirusTotal', indicator, 'not_configured', 'API key not configured');
  const collection = ({ url: 'urls', domain: 'domains', ip: 'ip_addresses', hash: 'files' })[kind];
  const id = kind === 'url' ? Buffer.from(indicator).toString('base64url') : indicator;
  try {
    const data = await fetchJson(`https://www.virustotal.com/api/v3/${collection}/${encodeURIComponent(id)}`, { headers: { 'x-apikey': process.env.VIRUSTOTAL_API_KEY } });
    const stats = data.data?.attributes?.last_analysis_stats || {};
    const detections = (stats.malicious || 0) + (stats.suspicious || 0);
    return result('VirusTotal', indicator, 'checked', detections ? `${detections} engines flagged` : `${stats.undetected || 0} engines did not flag`, detections > 0, { detections, totalEngines: Object.values(stats).reduce((sum, value) => sum + (Number(value) || 0), 0) });
  } catch (error) {
    if (error.message.includes('404')) return result('VirusTotal', indicator, 'no_data', 'No existing report for this indicator');
    return result('VirusTotal', indicator, 'error', 'Lookup failed', false, { detail: error.message });
  }
}

async function googleLookup(urls) {
  if (!urls.length) return [];
  if (!process.env.GOOGLE_SAFE_BROWSING_API_KEY) return urls.map(url => result('Google Safe Browsing', url, 'not_configured', 'API key not configured'));
  try {
    const response = await fetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(process.env.GOOGLE_SAFE_BROWSING_API_KEY)}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client: { clientId: 'hookline', clientVersion: '1.1' }, threatInfo: {
        threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
        platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'], threatEntries: urls.map(url => ({ url }))
      } }), signal: AbortSignal.timeout(9000)
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    const matched = new Set((data.matches || []).map(item => item.threat?.url));
    return urls.map(url => result('Google Safe Browsing', url, 'checked', matched.has(url) ? 'Known unsafe URL match' : 'No match found', matched.has(url)));
  } catch (error) {
    return urls.map(url => result('Google Safe Browsing', url, 'error', 'Lookup failed', false, { detail: error.message }));
  }
}

async function abuseIpLookup(ip) {
  if (!process.env.ABUSEIPDB_API_KEY) return result('AbuseIPDB', ip, 'not_configured', 'API key not configured');
  if (!net.isIPv4(ip) || isNonPublicIp(ip)) return result('AbuseIPDB', ip, 'skipped', 'Public IPv4 addresses only');
  try {
    const data = await fetchJson(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`, { headers: { Key: process.env.ABUSEIPDB_API_KEY, Accept: 'application/json' } });
    const confidence = data.data?.abuseConfidenceScore || 0;
    return result('AbuseIPDB', ip, 'checked', `Abuse confidence ${confidence}%`, confidence >= 50, { confidence, reports: data.data?.totalReports || 0 });
  } catch (error) {
    return result('AbuseIPDB', ip, 'error', 'Lookup failed', false, { detail: error.message });
  }
}

async function urlhausLookup(url) {
  if (!process.env.URLHAUS_AUTH_KEY) return result('URLhaus', url, 'not_configured', 'Auth key not configured');
  try {
    const body = new URLSearchParams({ url });
    const response = await fetch('https://urlhaus-api.abuse.ch/v1/url/', { method: 'POST', headers: { 'Auth-Key': process.env.URLHAUS_AUTH_KEY, 'Content-Type': 'application/x-www-form-urlencoded' }, body, signal: AbortSignal.timeout(9000) });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    const found = data.query_status === 'ok';
    return result('URLhaus', url, 'checked', found ? `Known malware URL (${data.url_status || 'status unknown'})` : 'No match found', found, found ? { reference: data.urlhaus_reference, threat: data.threat, urlStatus: data.url_status } : {});
  } catch (error) {
    return result('URLhaus', url, 'error', 'Lookup failed', false, { detail: error.message });
  }
}

async function urlhausHashLookup(hash) {
  if (!process.env.URLHAUS_AUTH_KEY) return result('URLhaus', hash, 'not_configured', 'Auth key not configured');
  try {
    const response = await fetch('https://urlhaus-api.abuse.ch/v1/payload/', { method: 'POST', headers: { 'Auth-Key': process.env.URLHAUS_AUTH_KEY, 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ sha256_hash: hash }), signal: AbortSignal.timeout(9000) });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    const found = data.query_status === 'ok';
    return result('URLhaus', hash, 'checked', found ? 'Known malware payload hash' : 'No match found', found);
  } catch (error) {
    return result('URLhaus', hash, 'error', 'Lookup failed', false, { detail: error.message });
  }
}

async function openPhishLookup(url) {
  try {
    const feedUrl = process.env.OPENPHISH_FEED_URL || 'https://openphish.com/feed.txt';
    if (Date.now() - openPhishCache.refreshedAt > 10 * 60 * 1000) {
      if (!openPhishRefresh) {
        openPhishRefresh = (async () => {
          const response = await fetch(feedUrl, { signal: AbortSignal.timeout(9000) });
          if (!response.ok) throw new Error(`HTTP ${response.status}`);
          openPhishCache.urls = new Set((await response.text()).split(/\r?\n/).map(line => line.trim()).filter(Boolean));
          openPhishCache.refreshedAt = Date.now();
        })().finally(() => { openPhishRefresh = null; });
      }
      await openPhishRefresh;
    }
    const matched = openPhishCache.urls.has(url);
    return result('OpenPhish', url, 'checked', matched ? 'Exact active phishing URL match' : 'No exact match found', matched);
  } catch (error) {
    return result('OpenPhish', url, 'error', 'Community feed unavailable', false, { detail: error.message });
  }
}

async function dnsLookup(domain, includeMail = false, selector = '') {
  const checks = [dns.lookup(domain, { all: true, verbatim: true }), dns.resolveNs(domain)];
  if (includeMail) checks.push(dns.resolveMx(domain), dns.resolveTxt(domain), dns.resolveTxt(`_dmarc.${domain}`));
  if (includeMail && selector) checks.push(dns.resolveTxt(`${selector}._domainkey.${domain}`));
  const values = await Promise.allSettled(checks);
  const answers = values.map(item => item.status === 'fulfilled' ? item.value : []);
  const txt = includeMail ? answers[3].flat().join(' ') : '';
  const dmarc = includeMail ? answers[4].flat().join(' ') : '';
  const dkim = includeMail && selector && answers[5] ? answers[5].flat().join(' ') : '';
  const found = [answers[0].length, answers[1].length, ...(includeMail ? [answers[2].length] : [])].some(Boolean);
  return result('Live DNS', domain, 'checked', includeMail
    ? `A/AAAA ${answers[0].length}; MX ${answers[2].length}; NS ${answers[1].length}; SPF ${txt.includes('v=spf1') ? 'found' : 'not found'}; DMARC ${dmarc ? 'found' : 'not found'}${selector ? `; DKIM selector ${dkim ? 'found' : 'not found'}` : ''}`
    : `A/AAAA ${answers[0].length}; NS ${answers[1].length}`, false,
    { records: { addresses: answers[0].map(item => item.address), nameservers: answers[1], mx: includeMail ? answers[2].map(item => item.exchange) : [], spf: txt, dmarc, dkim }, hasDns: found });
}

async function handleIndicators(req, res) {
  if (req.method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed' });
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 30000) return sendJson(res, 413, { error: 'Indicator list is too large' });
  }
  let body;
  try { body = JSON.parse(raw); } catch { return sendJson(res, 400, { error: 'Invalid JSON' }); }
  const list = value => Array.isArray(value) ? value : [];
  const urls = [...new Set(list(body.urls).filter(item => typeof item === 'string').map(normalizeUrl).filter(Boolean).map(item => item.value))].slice(0, 8);
  const domains = [...new Set(list(body.domains).filter(item => typeof item === 'string').map(item => item.toLowerCase().replace(/\.$/, '')).filter(item => /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(item) && !item.includes('..')))].slice(0, 8);
  const ips = [...new Set(list(body.ips).filter(item => typeof item === 'string' && net.isIP(item) && !isNonPublicIp(item)))].slice(0, 8);
  const hashes = [...new Set(list(body.hashes).filter(item => typeof item === 'string' && /^[a-f\d]{64}$/i.test(item)).map(item => item.toLowerCase()))].slice(0, 8);
  const mailDomains = new Set(list(body.mailDomains).filter(item => domains.includes(item)));
  const selector = typeof body.dkimSelector === 'string' && /^[a-z0-9._-]{1,100}$/i.test(body.dkimSelector) ? body.dkimSelector : '';
  const tasks = [
    ...urls.flatMap(url => [vtLookup('url', url), urlhausLookup(url), openPhishLookup(url)]),
    ...domains.flatMap(domain => [vtLookup('domain', domain), dnsLookup(domain, mailDomains.has(domain), selector)]),
    ...ips.flatMap(ip => [abuseIpLookup(ip), vtLookup('ip', ip)]),
    ...hashes.flatMap(hash => [vtLookup('hash', hash), urlhausHashLookup(hash)])
  ];
  const google = await googleLookup(urls);
  const responses = await Promise.all(tasks);
  sendJson(res, 200, { results: [...responses, ...google], checkedAt: new Date().toISOString(), indicators: { urls: urls.length, domains: domains.length, ips: ips.length, hashes: hashes.length } });
}

const server = http.createServer(async (req, res) => {
  if (req.url === '/api/check-indicators') return handleIndicators(req, res);
  if (req.url === '/api/status' && req.method === 'GET') {
    return sendJson(res, 200, { providers: {
      VirusTotal: Boolean(process.env.VIRUSTOTAL_API_KEY),
      'Google Safe Browsing': Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY),
      AbuseIPDB: Boolean(process.env.ABUSEIPDB_API_KEY),
      URLhaus: Boolean(process.env.URLHAUS_AUTH_KEY),
      OpenPhish: true,
      'Live DNS': true
    } });
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
  let pathname;
  try { pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname); } catch { res.writeHead(400); return res.end(); }
  if (pathname === '/') pathname = '/index.html';
  const file = path.resolve(ROOT, `.${pathname}`);
  if (!file.startsWith(ROOT + path.sep)) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (error, data) => {
    if (error) { res.writeHead(404); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; script-src 'self'; connect-src 'self'; img-src 'self' data:" });
    res.end(req.method === 'HEAD' ? undefined : data);
  });
});

server.listen(PORT, () => console.log(`Hookline running at http://localhost:${PORT}`));

