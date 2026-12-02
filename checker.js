'use strict';

const shorteners = new Set(['bit.ly', 'buff.ly', 'cutt.ly', 'is.gd', 'rb.gy', 't.co', 'tinyurl.com']);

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

  const host = url.hostname.replace(/\.$/, '');
  const ipAddress = host.startsWith('[') || /^(?:\d+\.){3}\d+$/.test(host);
  if (!ipAddress && (host.length > 253 || !host.split('.').every(label => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i.test(label)))) {
    throw new Error('Enter a valid domain name or IP address.');
  }

  const lookup = !ipAddress && host.includes('.') && !/(?:^|\.)(?:localhost|local|internal|home\.arpa)$/.test(host);
  if (!lookup && !ipAddress && !explicitProtocol) {
    throw new Error('Enter a full website address, such as https://example.com.');
  }
  return { url, host, authority, explicitProtocol, ipAddress, lookup };
}

function inspectLink(target) {
  const { url, host, authority, explicitProtocol, ipAddress, lookup } = target;
  const hasHttps = url.protocol === 'https:';
  const transport = hasHttps
    ? { tone: 'clear', state: 'HTTPS', detail: explicitProtocol ? 'The address uses HTTPS. This scan does not verify its certificate.' : 'No scheme was entered. The checker interpreted the address as HTTPS.' }
    : { tone: 'caution', state: 'HTTP', detail: 'The link uses unencrypted HTTP. Avoid sending passwords or payment information.' };

  const flags = [];
  if (authority.includes('@')) flags.push('The address contains an @ sign in its host section. The actual host is ' + host + '.');
  if (ipAddress) flags.push('The link uses a numeric IP address in place of a domain name.');
  if (/(?:^|\.)xn--/.test(host)) flags.push('The domain uses internationalized characters. Check its spelling for lookalikes.');
  if (authority.split('@').at(-1).includes('%')) flags.push('The host section contains percent-encoded characters that can hide its spelling.');
  if (shorteners.has(host.replace(/^www\./, ''))) flags.push('A known link shortener can hide the final destination.');
  if (url.port) flags.push('The address requests a nonstandard web port (' + url.port + ').');
  if (!lookup && !ipAddress) flags.push('The address uses a local or single-label hostname.');

  return [
    { title: 'HTTPS in the URL', ...transport },
    { title: 'URL warning signs', tone: flags.length ? 'caution' : 'clear', state: flags.length ? 'Review' : 'Clear', detail: flags.length ? flags.join(' ') : 'No common host obfuscation or unusual address format detected.' }
  ];
}

async function inspectDns(target, fetcher = fetch) {
  const title = 'Domain lookup';
  if (!target.lookup) {
    return { title, tone: 'unknown', state: 'Skipped', detail: 'Public DNS lookup is available for domain names. Local names and IP literals stay in the browser.' };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5500);
  const kinds = [1, 28];
  try {
    const outcomes = await Promise.allSettled(kinds.map(async type => {
      const endpoint = new URL('https://dns.google/resolve');
      endpoint.search = new URLSearchParams({ name: target.host, type: String(type) });
      const response = await fetcher(endpoint, { signal: controller.signal, credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer' });
      if (!response.ok) throw new Error('DNS resolver is unavailable.');
      const data = await response.json();
      if (data.Status !== 0 && data.Status !== 3) throw new Error('DNS could not be verified.');
      return data.Status === 0 && Array.isArray(data.Answer) && data.Answer.some(record => record.type === type && typeof record.data === 'string');
    }));
    if (outcomes.some(result => result.status === 'fulfilled' && result.value)) {
      return { title, tone: 'clear', state: 'Resolves', detail: 'Google Public DNS returned an IPv4 or IPv6 address record.' };
    }
    if (outcomes.every(result => result.status === 'fulfilled')) {
      return { title, tone: 'unknown', state: 'No address found', detail: 'Google Public DNS returned no IPv4 or IPv6 address record for this hostname.' };
    }
    return { title, tone: 'unknown', state: 'Unavailable', detail: 'The public DNS lookup could not be completed. Try the scan again.' };
  } finally {
    clearTimeout(timer);
  }
}

function summarize(checks) {
  if (checks.some(check => check.tone === 'caution')) {
    return { tone: 'caution', label: 'Use caution', title: 'Warning signs found', detail: 'Review the findings before opening the link or entering any information.' };
  }
  if (checks.some(check => check.tone === 'unknown')) {
    return { tone: 'unknown', label: 'Unverified', title: 'Could not verify this link', detail: 'The address passed the URL checks, but its public DNS could not be confirmed.' };
  }
  return { tone: 'clear', label: 'Checks passed', title: 'No obvious red flags', detail: 'The link passed the checks below. These checks cannot confirm that the page is safe.' };
}

function setup() {
  const get = id => document.getElementById(id);
  const form = get('scan-form');
  const input = get('target');
  const button = get('submit');
  const error = get('scan-error');
  const results = get('results');
  const progress = get('progress');
  const examples = [...document.querySelectorAll('[data-example]')];

  function clearError() {
    input.removeAttribute('aria-invalid');
    error.hidden = true;
    error.textContent = '';
  }

  function render(target, checks) {
    const summary = summarize(checks);
    const title = get('result-title');
    const verdict = get('verdict');
    verdict.dataset.tone = summary.tone;
    verdict.textContent = summary.label;
    title.textContent = summary.title;
    get('result-host').textContent = target.host;
    get('result-description').textContent = summary.detail;

    const items = checks.map(check => {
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
    reputation.hidden = !target.lookup;
    if (target.lookup) {
      const report = new URL('https://transparencyreport.google.com/safe-browsing/search');
      report.searchParams.set('url', target.host);
      reputation.href = report.href;
    } else {
      reputation.removeAttribute('href');
    }

    results.hidden = false;
    title.focus();
  }

  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (button.disabled) return;
    clearError();
    results.hidden = true;
    let target;
    try {
      target = parseTarget(input.value);
    } catch (problem) {
      error.textContent = problem.message;
      error.hidden = false;
      input.setAttribute('aria-invalid', 'true');
      input.focus();
      return;
    }

    button.disabled = true;
    input.readOnly = true;
    examples.forEach(example => { example.disabled = true; });
    button.textContent = 'Scanning…';
    progress.textContent = 'Checking ' + target.host + '.';
    try {
      render(target, [...inspectLink(target), await inspectDns(target)]);
    } finally {
      button.disabled = false;
      input.readOnly = false;
      examples.forEach(example => { example.disabled = false; });
      button.textContent = 'Scan link';
      progress.textContent = '';
    }
  });
  input.addEventListener('input', clearError);
  examples.forEach(example => {
    example.addEventListener('click', () => {
      input.value = example.dataset.example;
      form.requestSubmit();
    });
  });
}

if (typeof document !== 'undefined') setup();
