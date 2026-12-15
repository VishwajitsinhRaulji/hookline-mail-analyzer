const input = document.querySelector('#emailInput');
const count = document.querySelector('#charCount');
const tabs = [...document.querySelectorAll('.tab')];
const analyzeButton = document.querySelector('#analyzeBtn');
const extraInput = document.querySelector('#indicatorInput');
const externalConsent = document.querySelector('#externalConsent');
let mode = 'email';

function updateCount() {
  count.textContent = `${input.value.length.toLocaleString()} characters`;
}

input.addEventListener('input', updateCount);
input.addEventListener('change', updateCount);
updateCount();

fetch('/api/status').then(response => {
  if (!response.ok) throw new Error('Status endpoint unavailable');
  return response.json();
}).then(data => {
  const entries = Object.entries(data.providers || {});
  const enabled = entries.filter(([, configured]) => configured).map(([name]) => name);
  const missing = entries.filter(([, configured]) => !configured).map(([name]) => name);
  document.querySelector('#providerStatus').textContent = `Configured now: ${enabled.join(', ') || 'none'}. Missing keys: ${missing.join(', ') || 'none'}. No links are opened; attachments are never uploaded or executed.`;
}).catch(() => {
  document.querySelector('#providerStatus').textContent = 'Provider setup could not be read. Restart the current Node server to load this version.';
});

tabs.forEach(tab => tab.addEventListener('click', () => {
  tabs.forEach(item => {
    item.classList.toggle('active', item === tab);
    item.setAttribute('aria-selected', item === tab ? 'true' : 'false');
  });
  mode = tab.dataset.tab;
  document.querySelector('#inputLabel').textContent = mode === 'headers'
    ? 'Paste the full raw email headers'
    : 'Paste the email you’re unsure about';
  input.placeholder = mode === 'headers'
    ? 'Paste the original headers here — include Authentication-Results and Received lines…'
    : 'Paste the message here — include the sender, subject and links if you can…';
}));

const escapeHtml = value => String(value).replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));

function compactUrl(value) {
  try {
    const url = new URL(value.startsWith('www.') ? `https://${value}` : value);
    if (!['http:', 'https:'].includes(url.protocol)) return null;
    url.hash = '';
    return url.href;
  } catch { return null; }
}

function getIndicators(text, extra) {
  const urls = [...new Set((text.match(/(?:https?:\/\/|www\.)[^\s<>"')\]]+/gi) || [])
    .map(value => value.replace(/[.,!?;:]+$/g, ''))
    .map(compactUrl).filter(Boolean))];
  const domains = new Set();
  const addDomain = value => {
    const domain = String(value || '').toLowerCase().replace(/^.*@/, '').replace(/[>),;]+$/g, '').replace(/\.$/, '');
    if (/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(domain)) domains.add(domain);
  };
  urls.forEach(url => { try { addDomain(new URL(url).hostname); } catch {} });
  const headerAddresses = [...text.matchAll(/^(?:from|reply-to|return-path|sender|errors-to):[^\r\n]*?([A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,})/gim)].map(match => match[1]);
  headerAddresses.forEach(address => addDomain(address));
  const receivedLines = text.match(/^received:.*(?:\r?\n[ \t]+.*)*/gim) || [];
  const ips = [...new Set(receivedLines.flatMap(line => line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).filter(ip => {
    const octets = ip.split('.').map(Number);
    return octets.every(part => part <= 255) && octets[0] > 0 && octets[0] < 224 && octets[0] !== 10 && ip !== '127.0.0.1' && !(octets[0] === 192 && octets[1] === 168) && !(octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) && !(octets[0] === 169 && octets[1] === 254);
  }))];
  const dkimSelector = (text.match(/^dkim-signature:[^\r\n]*\bs=([^;\s]+)/im) || [])[1] || '';
  const hashes = /^[a-f\d]{64}$/i.test(extra.trim()) ? [extra.trim().toLowerCase()] : [];
  if (!hashes.length && extra.trim()) {
    const extraUrl = compactUrl(extra.trim());
    if (extraUrl && !urls.includes(extraUrl)) urls.push(extraUrl);
    else if (/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(extra.trim())) addDomain(extra.trim());
    else if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(extra.trim()) && !ips.includes(extra.trim())) ips.push(extra.trim());
  }
  const fromDomain = ((text.match(/^from:[^\r\n]*@([a-z0-9.-]+\.[a-z]{2,})/im) || [])[1] || '').toLowerCase();
  return { urls, domains: [...domains], ips, hashes, mailDomains: fromDomain ? [fromDomain] : [], dkimSelector };
}

function analyzeLocally(text, indicators) {
  const lower = text.toLowerCase();
  const findings = [];
  let score = 2;
  const add = (title, body, points, type = 'bad') => {
    findings.push({ title, body, type });
    score += points;
  };

  const authResults = [...text.matchAll(/^(?:authentication-results|arc-authentication-results):\s*(.*(?:\r?\n[ \t]+.*)*)/gim)]
    .map(match => match[1].replace(/\r?\n[ \t]+/g, ' ')).join(' ');
  if (authResults) {
    const failures = ['SPF', 'DKIM', 'DMARC'].filter(kind => new RegExp(`\\b${kind.toLowerCase()}=(?:softfail|fail|permerror|temperror)\\b`, 'i').test(authResults));
    if (failures.length) add('Email authentication failed', `${failures.join(', ')} ${failures.length === 1 ? 'check failed' : 'checks failed'} in the supplied receiving-server results. This can indicate sender spoofing.`, Math.min(48, failures.length * 25));
    else if (/\b(spf|dkim|dmarc)=pass\b/i.test(authResults)) findings.push({ title: 'Some email authentication checks passed', body: 'A pass helps, but does not prove that the message content or sender account is trustworthy.', type: 'good' });
  } else if (/^(?:from|received|return-path):/im.test(text)) {
    findings.push({ title: 'Authentication results were not included', body: 'No SPF, DKIM, or DMARC result was supplied in the pasted headers, so sender authenticity could not be confirmed.', type: 'info' });
  }

  const fromDomain = ((text.match(/^from:[^\r\n]*@([a-z0-9.-]+\.[a-z]{2,})/im) || [])[1] || '').toLowerCase();
  const replyDomain = ((text.match(/^reply-to:[^\r\n]*@([a-z0-9.-]+\.[a-z]{2,})/im) || [])[1] || '').toLowerCase();
  const returnDomain = ((text.match(/^return-path:[^\r\n]*@([a-z0-9.-]+\.[a-z]{2,})/im) || [])[1] || '').toLowerCase();
  if (fromDomain && replyDomain && fromDomain !== replyDomain) add('Reply address uses a different domain', `From uses ${fromDomain}, while Reply-To uses ${replyDomain}.`, 22);
  if (fromDomain && returnDomain && fromDomain !== returnDomain) add('Return path uses a different domain', `From uses ${fromDomain}, while Return-Path uses ${returnDomain}.`, 14);

  const urgencyTerms = ['urgent', 'immediately', 'within 24 hours', 'within 48 hours', 'act now', 'final warning', 'account will be closed', 'verify your account', 'suspended', 'suspension', 'disciplinary action', 'legal action', 'termination', 'avoid further action'];
  const urgency = urgencyTerms.filter(term => lower.includes(term));
  if (urgency.length) add('Pressure or threatened consequences', `Found wording such as “${urgency.slice(0, 4).join('”, “')}”. Scammers often use deadlines or threats to rush a decision.`, Math.min(16, urgency.length * 7));
  if (/\b(password|sign[ -]?in|log[ -]?in|credentials|one[ -]?time code|\botp\b|verify your identity|social security)\b/i.test(lower)) add('Sensitive information is requested or discussed', 'Confirm account or identity requests through a known official website or phone number.', 14);
  if (/\b(gift cards?|wire transfer|cryptocurrency|bitcoin|payment details|bank details|pay immediately)\b/i.test(lower)) add('Unexpected payment instructions', 'Money, gift-card, or bank-detail requests deserve extra care, especially when urgent.', 20);
  if (/\b(attachment|attached|invoice|document)\b/i.test(lower)) add('An attachment may be involved', 'Unexpected files can be dangerous. This analyzer does not open or execute attachments.', 6, 'info');

  for (const url of indicators.urls) {
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== 'https:') add('A link does not use HTTPS', `${parsed.hostname} is linked with ${parsed.protocol}. HTTPS alone is not proof of safety.`, 6);
      if (/^xn--/i.test(parsed.hostname) || parsed.hostname.split('.').some(label => label.startsWith('xn--'))) add('A link uses an internationalized domain', 'Punycode can be legitimate, but can also disguise lookalike domain names.', 11);
      if (/\b(bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|ow\.ly)\b/i.test(parsed.hostname)) add('A shortened link hides its destination', `The link uses ${parsed.hostname}; its destination was not opened automatically.`, 9);
      if (netIsIp(parsed.hostname)) add('A link points directly to an IP address', `The destination host is ${parsed.hostname}.`, 12);
    } catch {}
  }
  if (indicators.urls.length) findings.push({ title: `${indicators.urls.length} link${indicators.urls.length === 1 ? '' : 's'} extracted`, body: 'Links are checked by enabled reputation sources and are never opened by this analyzer.', type: 'info' });
  if (indicators.ips.length) findings.push({ title: `${indicators.ips.length} sending IP${indicators.ips.length === 1 ? '' : 's'} extracted`, body: 'Public IP addresses from Received headers can be checked against AbuseIPDB and VirusTotal.', type: 'info' });
  if (!findings.length) findings.push({ title: 'No local warning signals found', body: 'This is only a text and header review. Reputation lookups and sender verification still matter.', type: 'good' });
  return { score: Math.max(0, Math.min(100, score)), findings, indicators };
}

function netIsIp(value) { return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value) || value.includes(':'); }

function renderReport(local, remote, didExternalChecks) {
  const threatResults = remote.filter(item => item.name !== 'Live DNS');
  const confirmedMatch = threatResults.some(item => item.malicious);
  const checkedSources = threatResults.some(item => item.status === 'checked' || item.status === 'no_data');
  const unavailableSources = threatResults.some(item => item.status === 'not_configured' || item.status === 'error');
  const incomplete = didExternalChecks && (!checkedSources || unavailableSources) && !confirmedMatch;
  let score = local.score;
  if (confirmedMatch) score = Math.max(score, 88);
  const tier = confirmedMatch || score >= 55 ? 'high' : score >= 25 ? 'medium' : incomplete ? 'incomplete' : !didExternalChecks ? 'local' : 'low';
  const verdict = {
    high: ['HIGH RISK', 'Phishing indicators found', 'Avoid links, attachments, replies, and payment requests. Verify through a contact method you already trust.'],
    medium: ['SUSPICIOUS', 'Review carefully before acting', 'Some warning signs were found. Verify the sender through a separate, trusted channel.'],
    incomplete: ['INCOMPLETE CHECK', 'Couldn’t complete enough reputation checks', 'A missing API key, unavailable feed, or rate limit means this result does not establish whether the email is safe.'],
    local: ['LOCAL-ONLY REVIEW', 'Only local checks were used', 'No online reputation lookups ran, so this review cannot verify whether linked sites or senders are known threats.'],
    low: ['NO STRONG INDICATORS FOUND', 'No strong warning signals found', 'No match appeared in the checks that ran. New, targeted, or inactive phishing can still be missed.']
  }[tier];
  const card = document.querySelector('#verdictCard');
  card.className = `verdict-card ${tier}`;
  document.querySelector('#score').textContent = tier === 'incomplete' ? '—' : score;
  document.querySelector('#verdictLabel').textContent = verdict[0];
  document.querySelector('#verdictTitle').textContent = verdict[1];
  document.querySelector('#verdictSummary').textContent = verdict[2];
  document.querySelector('#confidence').textContent = confirmedMatch ? 'Threat match found' : checkedSources ? 'Indicator checks ran' : didExternalChecks ? 'Checks unavailable' : 'Local-only review';

  const explanationItems = [];
  for (const item of threatResults.filter(result => result.malicious)) {
    const matchText = item.indicator ? ' matched ' + item.indicator : ' reported a threat match';
    explanationItems.push(item.name + matchText + ': ' + item.result + '.');
  }
  for (const finding of local.findings.filter(item => item.type === 'bad')) {
    explanationItems.push(finding.title + ': ' + finding.body);
  }

  const unavailable = threatResults.filter(item => item.status === 'not_configured' || item.status === 'error');
  const completed = threatResults.filter(item => item.status === 'checked' || item.status === 'no_data');
  let explanationSummary;
  if (confirmedMatch) {
    explanationSummary = 'A threat intelligence source matched one of the indicators found in this email.';
  } else if (tier === 'high' || tier === 'medium') {
    explanationSummary = 'The rating is based on the warning signs listed below. Each clue adds context; none alone proves who sent the email.';
  } else if (tier === 'incomplete') {
    explanationSummary = 'Some reputation checks could not run, so the available results are not enough to clear this email.';
    if (unavailable.length) {
      const unavailableNames = unavailable.map(item => item.name + ' (' + (item.status === 'error' ? 'lookup failed' : 'not configured') + ')').join(', ');
      explanationItems.push('Unavailable checks: ' + unavailableNames + '.');
    }
  } else if (tier === 'local') {
    explanationSummary = 'Only the submitted text and headers were reviewed; online reputation sources were not checked.';
    explanationItems.push('No external threat intelligence checks ran for this analysis.');
  } else {
    explanationSummary = 'No strong phishing clues or known reputation matches were found in the checks that completed.';
    if (completed.length) {
      explanationItems.push('No threat match was returned by: ' + completed.map(item => item.name).join(', ') + '.');
    } else {
      explanationItems.push('No online reputation source returned a completed result for the indicators in this email.');
    }
    explanationItems.push('A clean result cannot rule out a new, targeted, or unreported phishing message.');
  }
  if (!explanationItems.length) explanationItems.push('No high-confidence phishing signal was identified in the submitted text or headers.');
  document.querySelector('#explanationSummary').textContent = explanationSummary;
  document.querySelector('#explanationList').innerHTML = explanationItems.map(item => '<li>' + escapeHtml(item) + '</li>').join('');

  const allFindings = [...local.findings];
  if (confirmedMatch) allFindings.unshift({ title: 'Threat intelligence match', body: 'At least one enabled reputation source matched an extracted indicator. See provider results for the source and indicator.', type: 'bad' });
  document.querySelector('#findingCount').textContent = `${allFindings.length} signals`;
  document.querySelector('#findingsList').innerHTML = allFindings.map(finding => `<div class="finding"><span class="finding-mark ${finding.type === 'good' ? 'good' : finding.type === 'info' ? 'info' : ''}">${finding.type === 'good' ? '✓' : finding.type === 'info' ? 'i' : '!'}</span><div><strong>${escapeHtml(finding.title)}</strong><p>${escapeHtml(finding.body)}</p></div></div>`).join('');

  document.querySelector('#providerCount').textContent = `${remote.filter(item => item.status === 'checked').length} live checks`;
  document.querySelector('#providersList').innerHTML = remote.length
    ? remote.map(item => `<div class="provider-row"><span>${escapeHtml(item.name)}<small>${item.indicator ? ` · ${escapeHtml(item.indicator)}` : ''}</small></span><span class="provider-result ${item.malicious ? 'bad' : item.status === 'checked' || item.status === 'no_data' ? 'good' : ''}">${escapeHtml(item.result)}</span></div>`).join('')
    : '<div class="finding"><span class="finding-mark info">i</span><div><strong>Online checks not run</strong><p>Choose online checks or continue with the local-only review.</p></div></div>';

  const steps = tier === 'high'
    ? 'Do not click links or open attachments. Report the email as phishing. If you entered a password, change it on the official site and enable multi-factor authentication.'
    : tier === 'medium'
      ? 'Do not reply or use email links. Contact the claimed sender through a known phone number or official website.'
      : tier === 'incomplete'
        ? 'Treat the email as unverified. Configure the API keys in .env and run the check again, or verify the sender directly.'
        : tier === 'local'
          ? 'This review did not contact threat feeds. Turn online checks on for the next analysis, or verify the sender directly.'
        : 'Check the sender address and confirm unexpected requests through a separate trusted channel. Never share a one-time code.';
  document.querySelector('#stepsText').textContent = steps;
  document.querySelector('#results').classList.remove('hidden');
  document.querySelector('#results').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

analyzeButton.addEventListener('click', async () => {
  const text = input.value.trim();
  const extra = extraInput.value.trim();
  if (!text && !extra) { input.focus(); input.style.borderColor = '#db784d'; return; }
  input.style.borderColor = '';
  const indicators = getIndicators(text, extra);
  const local = analyzeLocally(text, indicators);
  let remote = [];
  const didExternalChecks = externalConsent.checked;
  if (didExternalChecks && (indicators.urls.length || indicators.domains.length || indicators.ips.length || indicators.hashes.length)) {
    analyzeButton.disabled = true;
    analyzeButton.querySelector('span').textContent = 'Checking threat intelligence…';
    try {
      const response = await fetch('/api/check-indicators', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(indicators)
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      remote = (await response.json()).results || [];
    } catch (error) {
      remote = [{ name: 'Threat intelligence', status: 'error', result: 'Lookup service unavailable', indicator: '', malicious: false, detail: error.message }];
    } finally {
      analyzeButton.disabled = false;
      analyzeButton.querySelector('span').textContent = 'Check this email';
    }
  } else if (didExternalChecks) {
    remote = [{ name: 'Threat intelligence', status: 'skipped', result: 'No URLs, sender domains, public IPs, or SHA-256 hashes were found', indicator: '', malicious: false }];
  }
  renderReport(local, remote, didExternalChecks);
});

document.querySelector('#newCheck').addEventListener('click', () => {
  input.value = '';
  extraInput.value = '';
  updateCount();
  document.querySelector('#results').classList.add('hidden');
  document.querySelector('#analyzer').scrollIntoView({ behavior: 'smooth' });
});

