'use strict';

const shorteners = new Set(['bit.ly', 'buff.ly', 'cutt.ly', 'is.gd', 'rb.gy', 't.co', 'tinyurl.com']);
const dnsTypes = [{ type: 1, label: 'IPv4' }, { type: 28, label: 'IPv6' }];
const scanLimit = 5;
const phishingFeedUrl = 'https://malware-filter.gitlab.io/malware-filter/phishing-filter-splunk.csv';
const phishingFeedMaxAge = 48 * 60 * 60 * 1000;
const phishingFeedCacheTime = 15 * 60 * 1000;
let cachedPhishingFeed;
const qrImageTypes = new Set(['image/png', 'image/jpeg', 'image/webp']);
const maxQrFileSize = 10 * 1000 * 1000;
const maxQrScanSide = 2048;

function parseTarget(input) {
  const address = input.trim();
  if (!address || /[\s\p{Cc}\p{Cf}\\]/u.test(address)) {
    throw new Error('Enter a website address without spaces or hidden characters.');
  }

  const explicitProtocol = /^https?:\/\//i.test(address);
  const looksLikeHostAndPort = /^(?:\[[^\]]+\]|[^:/?#]+):\d+(?:[/?#]|$)/.test(address);
  if (address.startsWith('/') || (!explicitProtocol && /^[a-z][a-z\d+.-]*:/i.test(address) && !looksLikeHostAndPort)) {
    throw new Error('Enter a website address using HTTP or HTTPS.');
  }

  const authority = (explicitProtocol ? address.replace(/^https?:\/\//i, '') : address).split(/[/?#]/, 1)[0];
  if (!authority || authority.endsWith(':')) {
    throw new Error('Enter a complete website address, such as https://example.com.');
  }

  let url;
  try {
    url = new URL(explicitProtocol ? address : 'https://' + address);
  } catch {
    throw new Error('Enter a valid website address, such as https://example.com.');
  }

  const host = url.hostname;
  const domain = host.replace(/\.$/, '');
  const ipAddress = domain.startsWith('[') || /^(?:\d+\.){3}\d+$/.test(domain);
  if (!ipAddress && (domain.length > 253 || !domain.split('.').every(label => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i.test(label)))) {
    throw new Error('Enter a valid domain name or IP address.');
  }

  const lookup = !ipAddress && domain.includes('.') && !/(?:^|\.)(?:localhost|local|internal|home\.arpa)$/.test(domain);
  if (!lookup && !ipAddress && !explicitProtocol) {
    throw new Error('Enter a full website address, such as https://example.com.');
  }
  return { url, host, domain, authority, explicitProtocol, ipAddress, lookup };
}

function parseOfficialDomain(input) {
  const address = input.trim();
  if (!address) return '';

  const message = 'Enter just the official domain, such as example.com.';
  if (/[\\/:?#@%]/.test(address)) throw new Error(message);
  try {
    const domain = parseTarget(address);
    if (domain.lookup) return domain.domain;
  } catch {
    // Use a domain-specific error for this field.
  }
  throw new Error(message);
}

function compareOfficialDomain(target, officialDomain) {
  const title = 'Official domain comparison';
  if (target.domain === officialDomain) {
    return { title, tone: 'clear', state: 'Exact match', detail: 'The actual hostname matches ' + officialDomain + ', the domain you entered.' };
  }
  if (target.domain.endsWith('.' + officialDomain)) {
    return { title, tone: 'caution', state: 'Subdomain', detail: target.host + ' is a subdomain of ' + officialDomain + '. Check whether you expect this exact hostname.' };
  }
  return { title, tone: 'caution', state: 'Different domain', detail: 'The link points to ' + target.host + '. You entered ' + officialDomain + '.' };
}

function embeddedHosts(url, domain) {
  const hosts = new Set();
  for (const value of url.searchParams.values()) {
    const address = value.trim();
    if (!/^(?:https?:)?\/\//i.test(address)) continue;
    try {
      const host = new URL(address, url).hostname.replace(/\.$/, '');
      if (host !== domain) hosts.add(host);
    } catch {
      // An invalid nested address has no usable destination.
    }
  }
  return [...hosts];
}

function inspectLink(target) {
  const { url, host, domain, authority, explicitProtocol, ipAddress, lookup } = target;
  const hasHttps = url.protocol === 'https:';
  const transport = hasHttps
    ? { tone: 'clear', state: 'HTTPS', detail: explicitProtocol ? 'The address uses HTTPS. This scan does not verify its certificate.' : 'No scheme was entered. The checker interpreted the address as HTTPS.' }
    : { tone: 'caution', state: 'HTTP', detail: 'The link uses unencrypted HTTP. Avoid sending passwords or payment information.' };

  const flags = [];
  if (authority.includes('@')) flags.push('The address contains an @ sign in its host section. The actual host is ' + host + '.');
  if (ipAddress) flags.push('The link uses a numeric IP address in place of a domain name.');
  if (/(?:^|\.)xn--/.test(host)) flags.push('The domain uses internationalized characters. Check its spelling for lookalikes.');
  if (authority.split('@').at(-1).includes('%')) flags.push('The host section contains percent-encoded characters that can hide its spelling.');
  if (shorteners.has(domain.replace(/^www\./, ''))) flags.push('A known link shortener can hide the final destination.');
  if (url.port) flags.push('The address requests a nonstandard web port (' + url.port + ').');
  if (!lookup && !ipAddress) flags.push('The address uses a local or single-label hostname.');

  const otherHosts = embeddedHosts(url, domain);
  const listedHosts = otherHosts.slice(0, 3).join(', ');
  const extraHosts = otherHosts.length > 3 ? ' and ' + (otherHosts.length - 3) + ' more' : '';
  return [
    { title: 'HTTPS in the URL', ...transport },
    { title: 'URL warning signs', tone: flags.length ? 'caution' : 'clear', state: flags.length ? 'Review' : 'Clear', detail: flags.length ? flags.join(' ') : 'No common host obfuscation or unusual address format detected.' },
    otherHosts.length
      ? { title: 'Embedded destinations', tone: 'caution', state: 'Review', detail: 'The link contains another website address in its query: ' + listedHosts + extraHosts + '. The site may use it to send you elsewhere.' }
      : { title: 'Embedded destinations', tone: 'clear', state: 'Clear', detail: 'No other hostname found in query values that contain web addresses.' }
  ];
}

async function inspectDns(target, fetcher = fetch) {
  const title = 'Domain lookup';
  if (!target.lookup) {
    return { title, tone: 'unknown', state: 'Skipped', detail: 'Public DNS lookup is available for domain names. Local names and IP literals stay in the browser.' };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5500);
  try {
    const outcomes = await Promise.allSettled(dnsTypes.map(async ({ type }) => {
      const endpoint = new URL('https://dns.google/resolve');
      endpoint.search = new URLSearchParams({ name: target.domain, type: String(type) });
      const response = await fetcher(endpoint, { signal: controller.signal, credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer' });
      if (!response.ok) throw new Error('DNS resolver is unavailable.');
      const data = await response.json();
      if (data.Status !== 0 && data.Status !== 3) throw new Error('DNS could not be verified.');
      return data.Status === 0 && Array.isArray(data.Answer) && data.Answer.some(record => record.type === type && typeof record.data === 'string');
    }));
    const detail = outcomes.map((result, index) => {
      const { label } = dnsTypes[index];
      if (result.status === 'rejected') return label + ' lookup unavailable.';
      return label + (result.value ? ' address record found.' : ' address record absent.');
    }).join(' ');
    if (outcomes.some(result => result.status === 'fulfilled' && result.value)) {
      return { title, tone: 'clear', state: 'Resolves', detail };
    }
    if (outcomes.every(result => result.status === 'fulfilled')) {
      return { title, tone: 'unknown', state: 'No address found', detail };
    }
    return { title, tone: 'unknown', state: 'Unavailable', detail };
  } finally {
    clearTimeout(timer);
  }
}

function phishingPageKey(hostname, url) {
  return hostname + (url.pathname + url.search).replace(/%[\da-f]{2}/gi, escape => escape.toUpperCase());
}

function parsePhishingFeed(text) {
  if (!/^"host","path","message","updated"\r?$/m.test(text)) throw new Error('Phishing feed format changed.');
  const hostnames = new Set();
  const pages = new Set();
  for (const line of text.split(/\r?\n/)) {
    // The published CSV starts each data row with quoted host and path columns.
    const row = line.match(/^"([a-z0-9.-]+)","((?:[^"]|"")*)",/i);
    if (!row) continue;
    const hostname = row[1].toLowerCase().replace(/\.$/, '');
    const path = row[2].replace(/""/g, '"');
    if (!path) {
      hostnames.add(hostname);
    } else if (path.startsWith('/')) {
      const url = new URL('https://example.invalid' + path);
      pages.add(phishingPageKey(hostname, url));
    }
  }
  if (!hostnames.size || !pages.size) throw new Error('Phishing feed is missing hostname or page entries.');
  return { hostnames, pages };
}

async function loadPhishingFeed(fetcher) {
  if (cachedPhishingFeed?.expiresAt > Date.now()) return cachedPhishingFeed;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const response = await fetcher(phishingFeedUrl, { signal: controller.signal, credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer' });
    if (!response.ok) throw new Error('Phishing feed unavailable.');
    const text = await response.text();
    const generatedAt = Date.parse(text.match(/^# Updated: (.+)$/m)?.[1]);
    const now = Date.now();
    if (!Number.isFinite(generatedAt) || generatedAt > now + 5 * 60 * 1000 || now - generatedAt >= phishingFeedMaxAge) {
      throw new Error('Phishing feed timestamp is missing or out of date.');
    }

    const expiresAt = Math.min(now + phishingFeedCacheTime, generatedAt + phishingFeedMaxAge);
    cachedPhishingFeed = { ...parsePhishingFeed(text), expiresAt };
    return cachedPhishingFeed;
  } finally {
    clearTimeout(timer);
  }
}

async function inspectPhishingReports(target, fetcher = fetch) {
  const title = 'Known phishing reports';
  if (!target.lookup) {
    return { title, tone: 'unknown', state: 'Skipped', detail: 'This blocklist check applies to public domain names.' };
  }

  let feed;
  try {
    feed = await loadPhishingFeed(fetcher);
  } catch {
    return { title, tone: 'unknown', state: 'Unavailable', detail: 'LinkLens could not load a current copy of the phishing blocklist.' };
  }
  if (feed.pages.has(phishingPageKey(target.domain, target.url))) {
    return { title, tone: 'danger', state: 'Listed page', detail: 'The Phishing URL Blocklist contains this hostname and the same path and query.' };
  }
  if (feed.hostnames.has(target.domain)) {
    return { title, tone: 'danger', state: 'Listed hostname', detail: 'The Phishing URL Blocklist lists this exact hostname.' };
  }
  return { title, tone: 'clear', state: 'No match', detail: 'The Phishing URL Blocklist had no matching page or hostname. New or unreported phishing sites may be missing.' };
}

function summarize(checks) {
  if (checks.some(check => check.tone === 'danger')) {
    return { tone: 'danger', label: 'Reported phishing', title: 'Phishing report found', detail: 'A phishing blocklist lists this page or hostname. Avoid opening the link or entering information.' };
  }
  if (checks.some(check => check.tone === 'caution')) {
    return { tone: 'caution', label: 'Use caution', title: 'Warning signs found', detail: 'Review the findings before opening the link or entering any information.' };
  }
  if (checks.some(check => check.tone === 'unknown')) {
    return { tone: 'unknown', label: 'Unverified', title: 'Could not verify this link', detail: 'Some checks could not be completed. See the results below for details.' };
  }
  return { tone: 'clear', label: 'Checks passed', title: 'No obvious red flags', detail: 'The link passed the checks below. These checks cannot confirm that the page is safe.' };
}

function makeReport(target, checks) {
  const protocol = target.url.protocol === 'https:' ? 'HTTPS' : 'HTTP';
  const port = target.url.port || (protocol === 'HTTPS' ? '443' : '80');
  return {
    host: target.host,
    domain: target.domain,
    lookup: target.lookup,
    protocol,
    port,
    checks,
    summary: summarize(checks)
  };
}

function reportText(report) {
  return [
    'LinkLens — ' + report.summary.title,
    'Host: ' + report.host,
    'Connection: ' + report.protocol + ' on port ' + report.port,
    '',
    ...report.checks.map(check => check.title + ' — ' + check.state + '. ' + check.detail),
    '',
    'These checks cannot confirm that the page is safe.'
  ].join('\n');
}

function defangedAddress(report) {
  const https = report.protocol === 'HTTPS';
  const scheme = https ? 'hxxps' : 'hxxp';
  const host = report.host.replaceAll('.', '[.]').replaceAll(':', '[:]');
  const port = report.port === (https ? '443' : '80') ? '' : '[:]' + report.port;
  return scheme + '[:]//' + host + port;
}

async function readQrImage(file) {
  if (!qrImageTypes.has(file.type)) throw new Error('Choose a PNG, JPEG, or WebP image.');
  if (file.size > maxQrFileSize) throw new Error('Choose a QR image that is 10 MB or smaller.');
  if (typeof jsQR !== 'function') throw new Error('The QR reader could not load. Refresh LinkLens and try again.');

  const objectUrl = URL.createObjectURL(file);
  const image = new Image();
  try {
    image.src = objectUrl;
    try {
      await image.decode();
    } catch {
      throw new Error('This image could not be opened. Try a different file.');
    }

    const scale = Math.min(1, maxQrScanSide / Math.max(image.naturalWidth, image.naturalHeight));
    const canvas = document.createElement('canvas');
    canvas.width = Math.max(1, Math.round(image.naturalWidth * scale));
    canvas.height = Math.max(1, Math.round(image.naturalHeight * scale));
    const context = canvas.getContext('2d');
    if (!context) throw new Error('This browser could not read the image.');
    context.fillStyle = '#fff';
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.drawImage(image, 0, 0, canvas.width, canvas.height);
    const { data } = context.getImageData(0, 0, canvas.width, canvas.height);
    const code = jsQR(data, canvas.width, canvas.height);
    if (!code) throw new Error('No QR code found. Try a sharper image cropped around the code.');
    return code.data.trim();
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

function setup() {
  const get = id => document.getElementById(id);
  const form = get('scan-form');
  const input = get('target');
  const officialInput = get('official-domain');
  const button = get('submit');
  const error = get('scan-error');
  const results = get('results');
  const progress = get('progress');
  const chooseQr = get('choose-qr');
  const qrFile = get('qr-file');
  const qrStatus = get('qr-status');
  const examples = [...document.querySelectorAll('[data-example]')];
  const history = get('history');
  const historyList = get('history-list');
  const historyControls = get('history-controls');
  const copyStatus = get('copy-status');
  const fallback = get('copy-fallback');
  const copyText = get('copy-text');
  const recentScans = [];
  let currentReport;

  function clearError() {
    input.removeAttribute('aria-invalid');
    officialInput.removeAttribute('aria-invalid');
    error.hidden = true;
    error.textContent = '';
  }

  function setBusy(busy) {
    button.disabled = busy;
    input.readOnly = busy;
    officialInput.readOnly = busy;
    chooseQr.disabled = busy;
    qrFile.disabled = busy;
    historyControls.disabled = busy;
    examples.forEach(example => { example.disabled = busy; });
  }

  function render(report) {
    const { summary } = report;
    currentReport = report;
    copyStatus.textContent = '';
    fallback.hidden = true;
    copyText.value = '';
    const title = get('result-title');
    const verdict = get('verdict');
    verdict.dataset.tone = summary.tone;
    verdict.textContent = summary.label;
    title.textContent = summary.title;
    get('result-host').textContent = report.host;
    get('result-protocol').textContent = report.protocol;
    get('result-port').textContent = report.port;
    get('result-description').textContent = summary.detail;

    const items = report.checks.map(check => {
      const item = document.createElement('li');
      const label = document.createElement('strong');
      const state = document.createElement('span');
      const detail = document.createElement('small');
      label.textContent = check.title;
      state.className = 'check-state';
      state.dataset.tone = check.tone;
      state.textContent = check.state;
      detail.textContent = check.detail;
      item.append(label, state, detail);
      return item;
    });
    get('checks').replaceChildren(...items);

    const reputation = get('reputation');
    reputation.hidden = !report.lookup;
    if (report.lookup) {
      const url = new URL('https://transparencyreport.google.com/safe-browsing/search');
      url.searchParams.set('url', report.domain);
      reputation.href = url.href;
    } else {
      reputation.removeAttribute('href');
    }

    results.hidden = false;
    title.focus();
  }

  function renderHistory() {
    history.hidden = recentScans.length === 0;
    historyList.replaceChildren(...recentScans.map(report => {
      const item = document.createElement('li');
      const view = document.createElement('button');
      view.type = 'button';
      view.className = 'history-entry';
      const host = document.createElement('span');
      host.className = 'history-host';
      host.textContent = report.host + ' · ' + report.protocol;
      const verdict = document.createElement('span');
      verdict.className = 'check-state';
      verdict.dataset.tone = report.summary.tone;
      verdict.textContent = report.summary.label;
      view.append(host, verdict);
      view.addEventListener('click', () => {
        clearError();
        render(report);
      });
      item.append(view);
      return item;
    }));
  }

  get('clear-history').addEventListener('click', () => {
    recentScans.length = 0;
    renderHistory();
    input.focus();
  });

  async function copyResult(value, successMessage) {
    const report = currentReport;
    try {
      await navigator.clipboard.writeText(value);
      if (report === currentReport && !results.hidden) {
        fallback.hidden = true;
        copyStatus.textContent = successMessage;
      }
    } catch {
      if (report === currentReport && !results.hidden) {
        copyStatus.textContent = 'Copy the text below.';
        copyText.value = value;
        fallback.hidden = false;
        copyText.focus();
        copyText.select();
      }
    }
  }

  get('copy-report').addEventListener('click', () => {
    return copyResult(reportText(currentReport), 'Report copied.');
  });

  get('copy-defanged').addEventListener('click', () => {
    return copyResult(defangedAddress(currentReport), 'Defanged address copied.');
  });

  get('download-report').addEventListener('click', () => {
    const file = new Blob([reportText(currentReport)], { type: 'text/plain;charset=utf-8' });
    const objectUrl = URL.createObjectURL(file);
    const link = document.createElement('a');
    link.href = objectUrl;
    link.download = 'linklens-report.txt';
    link.hidden = true;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  });

  chooseQr.addEventListener('click', () => qrFile.click());
  qrFile.addEventListener('change', async () => {
    const file = qrFile.files[0];
    qrFile.value = '';
    if (!file || button.disabled) return;

    setBusy(true);
    qrStatus.dataset.tone = '';
    qrStatus.textContent = 'Reading QR image…';
    try {
      const address = await readQrImage(file);
      try {
        if (address.length > input.maxLength) throw new Error();
        parseTarget(address);
      } catch {
        throw new Error('This QR code does not contain a supported website address.');
      }
      clearError();
      results.hidden = true;
      input.value = address;
      qrStatus.textContent = 'Link found. Review it above, then select Scan link.';
      input.focus();
    } catch (problem) {
      qrStatus.dataset.tone = 'caution';
      qrStatus.textContent = problem.message;
    } finally {
      setBusy(false);
      if (qrStatus.dataset.tone === 'caution') chooseQr.focus();
    }
  });

  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (button.disabled) return;
    clearError();
    results.hidden = true;
    let target;
    let officialDomain;
    let field = input;
    try {
      target = parseTarget(input.value);
      field = officialInput;
      officialDomain = parseOfficialDomain(officialInput.value);
    } catch (problem) {
      error.textContent = problem.message;
      error.hidden = false;
      field.setAttribute('aria-invalid', 'true');
      field.focus();
      return;
    }

    setBusy(true);
    qrStatus.textContent = '';
    button.textContent = 'Scanning…';
    progress.textContent = 'Checking ' + target.host + '.';
    try {
      const checks = inspectLink(target);
      if (officialDomain) checks.unshift(compareOfficialDomain(target, officialDomain));
      const [dns, phishing] = await Promise.all([inspectDns(target), inspectPhishingReports(target)]);
      checks.push(phishing, dns);
      const report = makeReport(target, checks);
      recentScans.unshift(report);
      if (recentScans.length > scanLimit) recentScans.pop();
      renderHistory();
      render(report);
    } finally {
      setBusy(false);
      button.textContent = 'Scan link';
      progress.textContent = '';
    }
  });
  input.addEventListener('input', () => {
    qrStatus.textContent = '';
    clearError();
  });
  officialInput.addEventListener('input', clearError);
  examples.forEach(example => {
    example.addEventListener('click', () => {
      input.value = example.dataset.example;
      officialInput.value = example.dataset.officialDomain || '';
      form.requestSubmit();
    });
  });
}

if (typeof document !== 'undefined') setup();
