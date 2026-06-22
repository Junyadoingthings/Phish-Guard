/* =================================================================
   PHISHGUARD — by Junya Mazibuko
   Client-side Email Phishing Analyzer
   All logic runs locally. No data leaves the browser.
   ================================================================= */

(() => {
  'use strict';

  // ---------- Constants & rule data ---------------------------------

  /* Urgency / social-engineering phrases (case-insensitive). */
  const URGENCY_PHRASES = [
    'urgent', 'immediately', 'account suspended', 'verify now',
    'click here', 'limited time', 'your account will be closed',
    'confirm your identity', 'unusual activity', 'security alert',
    'act now', 'you have been selected', 'congratulations',
    'prize', 'winner', 'claim', 'expire', 'suspended',
    'verify your', 'update your', 'login attempt'
  ];

  /* Known URL shorteners often abused in phishing campaigns. */
  const URL_SHORTENERS = [
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly',
    'rb.gy', 'cutt.ly', 'shorturl.at', 'is.gd', 'buff.ly'
  ];

  /* Free email provider domains (used in display-name spoofing checks). */
  const FREE_EMAIL_PROVIDERS = [
    'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com',
    'aol.com', 'icloud.com', 'protonmail.com', 'mail.com', 'gmx.com'
  ];

  /* Known brands targeted by typosquats. */
  const BRAND_DOMAINS = [
    'paypal.com', 'amazon.com', 'google.com', 'microsoft.com',
    'apple.com', 'facebook.com', 'instagram.com', 'netflix.com',
    'dhl.com', 'fedex.com', 'ups.com', 'linkedin.com',
    'dropbox.com', 'adobe.com', 'bankofamerica.com', 'chase.com',
    'wellsfargo.com', 'capitalone.com', 'hsbc.com', 'standardbank.co.za',
    'fnb.co.za', 'absa.co.za', 'nedbank.co.za', 'github.com'
  ];

  /* Words frequently spoofed as "official". */
  const AUTHORITY_KEYWORDS = [
    'bank', 'security', 'support', 'service', 'admin',
    'paypal', 'amazon', 'apple', 'microsoft', 'google',
    'government', 'irs', 'sars', 'tax', 'revenue'
  ];

  /* Dangerous file extensions. */
  const DANGEROUS_EXT = [
    'exe', 'bat', 'cmd', 'vbs', 'js', 'jar', 'scr',
    'ps1', 'hta', 'zip', 'rar', 'iso', 'img', 'docm', 'xlsm'
  ];

  /* Suspicious attachment name fragments. */
  const SUSPICIOUS_NAMES = [
    'invoice', 'payment', 'receipt', 'document',
    'scan', 'report', 'statement', 'shipment', 'tracking'
  ];

  /* Mass-mailer / suspicious mailer fingerprints. */
  const SUSPICIOUS_MAILERS = [
    'PHPMailer', 'X-PHP', 'sendmail', 'bulk',
    'mass', 'eXtreme Mail', 'Atomic Mail', 'turbo-smtp'
  ];

  /* Threat-level thresholds (max score 100). */
  const LEVELS = {
    safe:    { max: 20,  label: 'LIKELY SAFE',        cls: 'safe',   color: '#16a34a' },
    warn:    { max: 45,  label: 'SUSPICIOUS',         cls: 'warn',   color: '#d97706' },
    high:    { max: 70,  label: 'HIGH RISK',          cls: 'high',   color: '#ea580c' },
    danger:  { max: 100, label: 'PHISHING DETECTED',  cls: 'danger', color: '#dc2626' }
  };

  const HISTORY_KEY  = 'phishguard.history.v1';
  const HOWTO_KEY    = 'phishguard.howto.dismissed.v1';
  const THEME_KEY    = 'phishguard.theme.v1';
  const HISTORY_CAP  = 10;

  // ---------- DOM shortcuts ----------------------------------------
  const $  = (id) => document.getElementById(id);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  // ---------- State -------------------------------------------------
  let currentAnalysis = null;   // last analysis result (used for export)
  let bodyView = 'highlighted'; // 'highlighted' | 'raw'

  // =================================================================
  //  HEADER PARSING
  // =================================================================
  /**
   * Parses raw RFC822 header text into an array of {field, value} pairs.
   * Handles multi-line ("folded") header values.
   */
  function parseHeaders(raw) {
    if (!raw || !raw.trim()) return [];
    const lines = raw.replace(/\r\n/g, '\n').split('\n');
    const headers = [];
    let current = null;
    for (const line of lines) {
      // continuation line: starts with space or tab
      if (/^[ \t]/.test(line) && current) {
        current.value += ' ' + line.trim();
        continue;
      }
      const m = line.match(/^([A-Za-z0-9\-]+):\s*(.*)$/);
      if (m) {
        if (current) headers.push(current);
        current = { field: m[1], value: m[2] };
      } else if (line.trim() === '' && current) {
        headers.push(current);
        current = null;
        break; // blank line = end of headers
      }
    }
    if (current) headers.push(current);
    return headers;
  }

  /** Returns the first matching header value (case-insensitive). */
  function getHeader(headers, name) {
    const h = headers.find((x) => x.field.toLowerCase() === name.toLowerCase());
    return h ? h.value : '';
  }

  /** Returns all matching header values for repeating fields (e.g. Received). */
  function getAllHeaders(headers, name) {
    return headers
      .filter((x) => x.field.toLowerCase() === name.toLowerCase())
      .map((x) => x.value);
  }

  /** Extracts the email address from a "Name <addr@x>" style string. */
  function extractEmail(str) {
    if (!str) return '';
    const m = str.match(/<\s*([^>]+)\s*>/);
    return (m ? m[1] : str).trim().replace(/^"|"$/g, '');
  }

  /** Extracts the display name from a "Name <addr>" string, if present. */
  function extractDisplayName(str) {
    if (!str) return '';
    const m = str.match(/^\s*"?([^"<]+?)"?\s*<[^>]+>\s*$/);
    return m ? m[1].trim() : '';
  }

  /** Returns the domain portion of an email address. */
  function emailDomain(addr) {
    const at = (addr || '').lastIndexOf('@');
    return at >= 0 ? addr.slice(at + 1).toLowerCase().trim() : '';
  }

  // =================================================================
  //  AUTH RESULTS (SPF / DKIM / DMARC)
  // =================================================================
  function authResult(headers, mech) {
    // Some providers split Auth-Results across multiple headers
    const all = getAllHeaders(headers, 'Authentication-Results').join(' ; ')
                + ' ' + getHeader(headers, 'Received-SPF');
    if (!all) return 'unknown';
    const rx = new RegExp(`${mech}\\s*=\\s*([a-zA-Z]+)`, 'i');
    const m = all.match(rx);
    return m ? m[1].toLowerCase() : 'unknown';
  }

  // =================================================================
  //  URL EXTRACTION + ANALYSIS
  // =================================================================
  /** Extracts URLs from raw text (and hrefs from any HTML present). */
  function extractURLs(text) {
    if (!text) return [];
    const found = new Map(); // dedupe by URL string
    // Anchor tags first — we capture both displayed text and href.
    const anchorRx = /<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
    let m;
    while ((m = anchorRx.exec(text)) !== null) {
      const href = m[1].trim();
      const displayed = m[2].replace(/<[^>]+>/g, '').trim();
      if (!found.has(href)) found.set(href, { url: href, displayed });
    }
    // Bare URLs
    const urlRx = /\b((?:https?:\/\/|www\.)[^\s<>"'`()]+)/gi;
    while ((m = urlRx.exec(text)) !== null) {
      let u = m[1].replace(/[.,);!?]+$/, '');
      if (!u.startsWith('http')) u = 'http://' + u;
      if (!found.has(u)) found.set(u, { url: u, displayed: u });
    }
    return Array.from(found.values());
  }

  /** Returns the hostname of a URL or '' if it can't be parsed. */
  function urlHost(url) {
    try { return new URL(url).hostname.toLowerCase(); }
    catch { return ''; }
  }

  /** Returns the registrable domain (best-effort: last two labels). */
  function registrable(host) {
    if (!host) return '';
    const parts = host.split('.');
    if (parts.length <= 2) return host;
    // crude TLD handling for .co.uk / .co.za-style suffixes
    const last2 = parts.slice(-2).join('.');
    const last3 = parts.slice(-3).join('.');
    if (/^(co|com|org|gov|ac|net)\.[a-z]{2}$/.test(last2)) return last3;
    return last2;
  }

  /** Levenshtein distance between two strings (for typosquat detection). */
  function levenshtein(a, b) {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;
    const v0 = new Array(b.length + 1);
    const v1 = new Array(b.length + 1);
    for (let i = 0; i <= b.length; i++) v0[i] = i;
    for (let i = 0; i < a.length; i++) {
      v1[0] = i + 1;
      for (let j = 0; j < b.length; j++) {
        const cost = a[i] === b[j] ? 0 : 1;
        v1[j + 1] = Math.min(v1[j] + 1, v0[j + 1] + 1, v0[j] + cost);
      }
      for (let j = 0; j <= b.length; j++) v0[j] = v1[j];
    }
    return v1[b.length];
  }

  /** Checks if a domain is a likely typosquat of a known brand. */
  function detectTyposquat(domain) {
    if (!domain) return null;
    const reg = registrable(domain);
    for (const brand of BRAND_DOMAINS) {
      if (reg === brand) return null; // exact match — fine
      const d = levenshtein(reg, brand);
      // 1–2 char diff and similar length → likely lookalike
      if (d > 0 && d <= 2 && Math.abs(reg.length - brand.length) <= 2) {
        return brand;
      }
    }
    return null;
  }

  /** Detects unicode/emoji lookalike chars in a host string. */
  function hasUnicodeLookalikes(host) {
    // anything outside basic ASCII letters/digits/.- is suspicious
    return /[^\x00-\x7F]/.test(host) || /xn--/.test(host);
  }

  /** Builds a VirusTotal manual-check link for a given URL. */
  function vtLink(url) {
    return `https://www.virustotal.com/gui/search/${encodeURIComponent(url)}`;
  }

  /**
   * Analyzes a single URL and returns risk + reasons.
   */
  function analyzeURL(entry) {
    const url = entry.url;
    const host = urlHost(url);
    const domain = registrable(host);
    const reasons = [];
    let risk = 'low';

    // IP-based URL
    if (/^https?:\/\/(\d{1,3}\.){3}\d{1,3}/i.test(url)) {
      reasons.push('IP-based URL'); risk = 'critical';
    }
    // non-HTTPS
    if (/^http:\/\//i.test(url)) {
      reasons.push('Insecure HTTP'); risk = bumpRisk(risk, 'medium');
    }
    // shortener
    if (URL_SHORTENERS.includes(domain)) {
      reasons.push('URL shortener'); risk = bumpRisk(risk, 'high');
    }
    // typosquat
    const typo = detectTyposquat(domain);
    if (typo) {
      reasons.push(`Lookalike of ${typo}`); risk = bumpRisk(risk, 'critical');
    }
    // unicode/punycode
    if (hasUnicodeLookalikes(host)) {
      reasons.push('Unicode/punycode in host'); risk = bumpRisk(risk, 'high');
    }
    // mismatched display vs href — only flag when the visible text *looks*
    // like a URL/domain, otherwise plain anchor text (e.g. "click here") is fine
    if (entry.displayed && entry.displayed !== url) {
      const looksLikeUrl = /^(https?:\/\/|www\.)/i.test(entry.displayed) ||
        /^[a-z0-9.-]+\.[a-z]{2,}(\/|$)/i.test(entry.displayed.trim());
      if (looksLikeUrl) {
        const dispHost = urlHost(
          entry.displayed.startsWith('http') ? entry.displayed : 'http://' + entry.displayed.trim()
        );
        if (dispHost && dispHost !== host) {
          reasons.push(`Anchor mismatch (shown: ${dispHost})`);
          risk = bumpRisk(risk, 'high');
        }
      }
    }
    // suspicious "redirect" / "url=" patterns
    if (/[?&](url|redirect|goto|next)=/i.test(url)) {
      reasons.push('Open-redirect parameter'); risk = bumpRisk(risk, 'high');
    }

    return { url, host, domain, risk, reasons, displayed: entry.displayed };
  }

  /** Returns the higher of two risk levels. */
  function bumpRisk(a, b) {
    const order = ['low', 'medium', 'high', 'critical'];
    return order[Math.max(order.indexOf(a), order.indexOf(b))];
  }

  // =================================================================
  //  BODY ANALYSIS
  // =================================================================
  /**
   * Analyzes the body content for urgency, hidden text, obfuscation,
   * dangerous HTML, etc. Returns a structured report.
   */
  function analyzeBody(body) {
    const report = {
      urgencyHits: [], hiddenText: false, base64: false,
      obfuscatedJS: false, hasIframe: false, externalForm: false,
      passwordField: false, htmlOnly: false, plainText: ''
    };
    if (!body) return report;

    const lower = body.toLowerCase();

    // urgency phrases
    for (const phrase of URGENCY_PHRASES) {
      // simple multi-occurrence count
      let idx = 0;
      while ((idx = lower.indexOf(phrase, idx)) !== -1) {
        report.urgencyHits.push(phrase);
        idx += phrase.length;
      }
    }

    // hidden text patterns: white-on-white
    if (/color\s*:\s*(#fff(fff)?|white)\b[^;]*;\s*background[^;]*:\s*(#fff(fff)?|white)/i.test(body) ||
        /background[^;]*:\s*(#fff(fff)?|white)[^;]*;\s*color\s*:\s*(#fff(fff)?|white)/i.test(body) ||
        /display\s*:\s*none/i.test(body) ||
        /visibility\s*:\s*hidden/i.test(body) ||
        /font-size\s*:\s*0/i.test(body)) {
      report.hiddenText = true;
    }

    // base64 / obfuscated content
    if (/base64,/i.test(body) || /\b[A-Za-z0-9+\/]{120,}={0,2}\b/.test(body)) {
      report.base64 = true;
    }
    if (/eval\s*\(|fromCharCode\s*\(|unescape\s*\(|atob\s*\(/i.test(body)) {
      report.obfuscatedJS = true;
    }

    // dangerous HTML constructs
    if (/<iframe\b/i.test(body))                report.hasIframe = true;
    if (/<form[^>]+action\s*=\s*["']https?:\/\//i.test(body)) report.externalForm = true;
    if (/<input[^>]+type\s*=\s*["']password["']/i.test(body)) report.passwordField = true;

    // html-only test — has tags but no big plain block
    const stripped = body.replace(/<[^>]+>/g, '').trim();
    if (/<html|<body|<div|<table/i.test(body) && stripped.length < body.length * 0.4) {
      report.htmlOnly = true;
    }
    report.plainText = stripped;
    return report;
  }

  // =================================================================
  //  ATTACHMENT PARSING (.eml)
  // =================================================================
  /**
   * Walks a raw .eml string and returns attachment metadata
   * (filename, MIME, content-disposition).
   */
  function extractAttachments(raw) {
    if (!raw) return [];
    const atts = [];
    const partRx = /Content-Type:\s*([^;\n]+)[^]*?(?:name\s*=\s*"?([^";\n]+)"?)?[^]*?Content-Disposition:\s*([^;\n]+)(?:[^]*?filename\s*=\s*"?([^";\n]+)"?)?/gi;
    let m;
    while ((m = partRx.exec(raw)) !== null) {
      const disp = (m[3] || '').toLowerCase().trim();
      if (disp.includes('attachment') || m[4]) {
        const filename = (m[4] || m[2] || 'unnamed').trim();
        const mime = (m[1] || 'application/octet-stream').trim();
        atts.push({ filename, mime, disposition: disp || 'attachment' });
      }
    }
    return atts;
  }

  /** Risk-scores a single attachment. */
  function analyzeAttachment(att) {
    const reasons = [];
    const name = att.filename.toLowerCase();
    const dotCount = (name.match(/\./g) || []).length;
    const finalExt = name.split('.').pop();

    if (DANGEROUS_EXT.includes(finalExt)) {
      reasons.push(`Dangerous extension .${finalExt}`);
    }
    if (dotCount >= 2) {
      const beforeFinal = name.split('.').slice(-2, -1)[0];
      if (['pdf','doc','docx','xls','xlsx','txt','jpg','png'].includes(beforeFinal)) {
        reasons.push('Double extension');
      }
    }
    for (const sus of SUSPICIOUS_NAMES) {
      if (name.includes(sus)) { reasons.push(`Lure name: "${sus}"`); break; }
    }
    return { ...att, reasons, danger: reasons.length > 0 };
  }

  // =================================================================
  //  THREAT SCORING
  // =================================================================
  /**
   * Builds the threat score from all analysis findings.
   * Returns { score, level, indicators[], breakdown[] }.
   */
  function calculateThreatScore(ctx) {
    const indicators = [];
    const breakdown = [];
    let score = 0;

    const add = (pts, rule, sev, explain) => {
      score += pts;
      breakdown.push({ rule, points: pts, severity: sev });
      indicators.push({ name: rule, severity: sev, explain, icon: indicatorIcon(sev) });
    };

    // SPF / DMARC / DKIM
    if (ctx.spf === 'fail' || ctx.spf === 'softfail') {
      add(30, `SPF ${ctx.spf}`, 'critical',
        'Sender IP is not authorized by the From domain — strong forgery indicator.');
    }
    if (ctx.dmarc === 'fail') {
      add(30, 'DMARC fail', 'critical',
        'Domain owner has policy that this mail violates — high spoof risk.');
    }
    if (ctx.dkim === 'fail') {
      add(20, 'DKIM fail', 'high',
        'Cryptographic signature is invalid — content may have been tampered with.');
    }

    // Header mismatches
    if (ctx.replyMismatch) {
      add(15, 'Reply-To mismatch', 'high',
        `Replies route to "${ctx.replyTo}" instead of "${ctx.fromAddr}".`);
    }
    if (ctx.returnPathMismatch) {
      add(10, 'Return-Path mismatch', 'warning',
        `Bounces route to "${ctx.returnPath}" — different from the From domain.`);
    }
    if (ctx.freeProviderSpoof) {
      add(10, 'Free-provider spoofing', 'high',
        `Display name claims to be a brand/authority but the address is on ${emailDomain(ctx.fromAddr)}.`);
    }
    if (ctx.displayNameMismatch) {
      add(5, 'Display-name mismatch', 'warning',
        `Display name "${ctx.displayName}" doesn't match domain ${emailDomain(ctx.fromAddr)}.`);
    }
    if (ctx.missingHeaders.length) {
      add(5, 'Missing standard headers', 'warning',
        `Missing: ${ctx.missingHeaders.join(', ')}.`);
    }
    if (ctx.suspiciousMailer) {
      add(5, 'Suspicious mailer', 'warning',
        `X-Mailer/User-Agent contains "${ctx.suspiciousMailer}".`);
    }

    // URL findings
    if (ctx.hasShortener) {
      add(15, 'URL shortener detected', 'high',
        'Phishers use shorteners to hide the real destination.');
    }
    if (ctx.hasIpURL) {
      add(15, 'IP-based URL', 'critical',
        'Links pointing at raw IP addresses bypass domain reputation systems.');
    }
    if (ctx.hasTyposquat) {
      add(10, 'Typosquat / lookalike domain', 'critical',
        'Domain visually resembles a trusted brand.');
    }
    if (ctx.hasHTTP) {
      add(10, 'Insecure HTTP link', 'warning',
        'Login flows over plain HTTP are easily intercepted.');
    }
    if (ctx.hasAnchorMismatch) {
      add(10, 'Anchor text mismatch', 'high',
        'The visible link text does not match the actual destination.');
    }
    if (ctx.hasOpenRedirect) {
      add(5, 'Open-redirect parameter', 'warning',
        'URL contains redirect/goto params often abused in phishing.');
    }

    // Body
    if (ctx.urgencyCount >= 3) {
      add(10, `Urgency language (${ctx.urgencyCount} hits)`, 'high',
        'Multiple pressure phrases were detected — classic social-engineering tactic.');
    } else if (ctx.urgencyCount > 0) {
      indicators.push({
        name: `Urgency language (${ctx.urgencyCount} hits)`, severity: 'warning',
        explain: 'Pressure phrases detected, but below the scoring threshold.',
        icon: 'alert-triangle'
      });
    }
    if (ctx.hiddenText) {
      add(5, 'Hidden text', 'warning',
        'Content is hidden via CSS (white-on-white, display:none, etc.).');
    }
    if (ctx.obfuscated) {
      add(5, 'Obfuscated content', 'warning',
        'Base64 blobs or JS obfuscators (eval/atob/unescape) present.');
    }
    if (ctx.htmlOnly) {
      indicators.push({
        name: 'HTML-only body', severity: 'info',
        explain: 'No plain-text alternative — common in mass-mail phishing.',
        icon: 'info'
      });
    }
    if (ctx.passwordField || ctx.externalForm) {
      add(5, 'Credential-stealing HTML', 'high',
        `${ctx.passwordField ? 'Password input ' : ''}${ctx.externalForm ? 'External form action ' : ''}detected in body.`.trim());
    }

    // Attachments
    if (ctx.dangerousAttachments) {
      add(10, 'Dangerous attachment(s)', 'critical',
        'One or more attachments use risky extensions or double extensions.');
    }

    // Cap and pick level
    score = Math.min(100, score);
    const level = pickLevel(score);
    return { score, level, indicators, breakdown };
  }

  function indicatorIcon(sev) {
    return ({
      critical: 'alert-octagon',
      high:     'alert-triangle',
      warning:  'alert-circle',
      info:     'info'
    })[sev] || 'alert-circle';
  }

  function pickLevel(score) {
    if (score <= LEVELS.safe.max)  return LEVELS.safe;
    if (score <= LEVELS.warn.max)  return LEVELS.warn;
    if (score <= LEVELS.high.max)  return LEVELS.high;
    return LEVELS.danger;
  }

  // =================================================================
  //  ORCHESTRATOR — combines all modules
  // =================================================================
  function runAnalysis() {
    const activeTab = $$('.tab.active')[0]?.dataset.tab || 'headers';

    let rawHeaders = '', rawBody = '', urlOnly = '';
    if (activeTab === 'url') {
      urlOnly = $('urlInput').value;
    } else {
      // For headers/body/file tabs, take whatever the user has put in either
      // textarea — they're both visible and may contain content.
      rawHeaders = $('headersInput').value;
      rawBody    = $('bodyInput').value;
    }

    // URL-only path: synthesize a tiny analysis
    if (activeTab === 'url') {
      if (!urlOnly.trim()) { toast('Paste a URL to analyze.', 'error'); return; }
      analyzeFromURLOnly(urlOnly.trim());
      return;
    }

    // If neither headers nor body were provided
    if (!rawHeaders.trim() && !rawBody.trim()) {
      toast('Paste some headers or body content first.', 'error');
      return;
    }

    // .eml-style combined: split headers from body if user pasted both
    if (rawHeaders && !rawBody) {
      const split = splitHeadersAndBody(rawHeaders);
      if (split.body) { rawHeaders = split.headers; rawBody = split.body; }
    }

    showScanner(true);
    setTimeout(() => {
      const result = buildAnalysis({ rawHeaders, rawBody, source: activeTab });
      currentAnalysis = result;
      renderResults(result);
      saveToHistory(result);
      showScanner(false);
      $('results').classList.remove('hidden');
      $('results').scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 700);
  }

  /** Splits a paste that contains both headers and a body. */
  function splitHeadersAndBody(text) {
    const idx = text.search(/\r?\n\r?\n/);
    if (idx === -1) return { headers: text, body: '' };
    return { headers: text.slice(0, idx), body: text.slice(idx).trim() };
  }

  /** Lightweight pipeline for URL-only inputs. */
  function analyzeFromURLOnly(url) {
    showScanner(true);
    setTimeout(() => {
      const u = analyzeURL({ url, displayed: url });
      const ctx = emptyCtx();
      ctx.hasShortener      = URL_SHORTENERS.includes(u.domain);
      ctx.hasIpURL          = /^https?:\/\/(\d{1,3}\.){3}\d{1,3}/i.test(url);
      ctx.hasTyposquat      = !!detectTyposquat(u.domain);
      ctx.hasHTTP           = /^http:\/\//i.test(url);
      ctx.hasOpenRedirect   = /[?&](url|redirect|goto|next)=/i.test(url);
      const score = calculateThreatScore(ctx);
      const result = {
        meta: { fromAddr: '(URL-only analysis)', subject: url, date: new Date().toISOString() },
        headers: [], urls: [u], attachments: [], body: { plainText: '', urgencyHits: [] },
        auth: { spf: 'unknown', dkim: 'unknown', dmarc: 'unknown' },
        mismatches: [], ips: [], score: score.score, level: score.level,
        indicators: score.indicators, breakdown: score.breakdown,
        recommendations: buildRecommendations(score, ctx),
        rawBody: '', source: 'url'
      };
      currentAnalysis = result;
      renderResults(result);
      saveToHistory(result);
      showScanner(false);
      $('results').classList.remove('hidden');
      $('results').scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 600);
  }

  function emptyCtx() {
    return {
      spf: 'unknown', dkim: 'unknown', dmarc: 'unknown',
      replyMismatch: false, returnPathMismatch: false,
      freeProviderSpoof: false, displayNameMismatch: false,
      missingHeaders: [], suspiciousMailer: '',
      hasShortener: false, hasIpURL: false, hasTyposquat: false,
      hasHTTP: false, hasAnchorMismatch: false, hasOpenRedirect: false,
      urgencyCount: 0, hiddenText: false, obfuscated: false, htmlOnly: false,
      passwordField: false, externalForm: false, dangerousAttachments: false,
      fromAddr: '', replyTo: '', returnPath: '', displayName: ''
    };
  }

  /** Master pipeline — assembles the full analysis result. */
  function buildAnalysis({ rawHeaders, rawBody, source }) {
    const headers = parseHeaders(rawHeaders);

    // Pull core sender fields
    const fromRaw    = getHeader(headers, 'From');
    const fromAddr   = extractEmail(fromRaw);
    const displayName = extractDisplayName(fromRaw);
    const replyTo    = extractEmail(getHeader(headers, 'Reply-To'));
    const returnPath = extractEmail(getHeader(headers, 'Return-Path'));
    const subject    = getHeader(headers, 'Subject') || '(no subject)';
    const date       = getHeader(headers, 'Date');
    const messageID  = getHeader(headers, 'Message-ID');
    const mailer     = getHeader(headers, 'X-Mailer') + ' ' + getHeader(headers, 'User-Agent');

    // Auth results
    const auth = {
      spf:   authResult(headers, 'spf'),
      dkim:  authResult(headers, 'dkim'),
      dmarc: authResult(headers, 'dmarc')
    };

    // Mismatch detection
    const mismatches = [];
    const fromDomain = emailDomain(fromAddr);
    const replyDomain = emailDomain(replyTo);
    const returnDomain = emailDomain(returnPath);
    const replyMismatch = replyTo && replyDomain && replyDomain !== fromDomain;
    const returnPathMismatch = returnPath && returnDomain && fromDomain && returnDomain !== fromDomain;
    if (replyMismatch)       mismatches.push(`Reply-To domain (${replyDomain}) differs from From (${fromDomain}).`);
    if (returnPathMismatch)  mismatches.push(`Return-Path domain (${returnDomain}) differs from From (${fromDomain}).`);

    // Free-provider spoofing (claims to be brand but uses gmail/yahoo)
    let freeProviderSpoof = false;
    if (FREE_EMAIL_PROVIDERS.includes(fromDomain)) {
      const text = (displayName + ' ' + subject).toLowerCase();
      if (AUTHORITY_KEYWORDS.some((k) => text.includes(k))) {
        freeProviderSpoof = true;
        mismatches.push(`Display name suggests a brand/authority but address is on ${fromDomain}.`);
      }
    }

    // Display-name mismatch (display says "PayPal" but domain isn't paypal.com)
    let displayNameMismatch = false;
    if (displayName && fromDomain && !FREE_EMAIL_PROVIDERS.includes(fromDomain)) {
      const dnLower = displayName.toLowerCase();
      for (const brand of BRAND_DOMAINS) {
        const root = brand.split('.')[0];
        if (dnLower.includes(root) && !fromDomain.includes(root)) {
          displayNameMismatch = true;
          mismatches.push(`Display name mentions "${root}" but domain is ${fromDomain}.`);
          break;
        }
      }
    }

    // Received-IP extraction
    const ips = [];
    const ipRx = /\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]/g;
    for (const r of getAllHeaders(headers, 'Received')) {
      let im;
      while ((im = ipRx.exec(r)) !== null) {
        if (!ips.includes(im[1])) ips.push(im[1]);
      }
    }
    const xoip = getHeader(headers, 'X-Originating-IP').match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
    if (xoip && !ips.includes(xoip[1])) ips.push(xoip[1]);

    // Missing standard headers
    const missingHeaders = [];
    if (!messageID) missingHeaders.push('Message-ID');
    if (!date)      missingHeaders.push('Date');
    if (auth.dkim === 'unknown') missingHeaders.push('DKIM-Signature');

    // Suspicious mailer
    let suspiciousMailer = '';
    for (const s of SUSPICIOUS_MAILERS) {
      if (mailer.toLowerCase().includes(s.toLowerCase())) { suspiciousMailer = s; break; }
    }
    // Long/encoded Message-ID
    if (messageID && (messageID.length > 120 || /[A-Za-z0-9+\/=]{60,}/.test(messageID))) {
      mismatches.push('Message-ID is unusually long or encoded.');
    }

    // Body
    const body = analyzeBody(rawBody);

    // URL extraction (search both body and any URLs that appear in headers)
    const urlEntries = extractURLs(rawBody + '\n' + rawHeaders);
    const urls = urlEntries.map(analyzeURL);

    // Attachments
    const attachments = extractAttachments(rawHeaders + '\n\n' + rawBody).map(analyzeAttachment);

    // Aggregate flags for scoring
    const ctx = emptyCtx();
    ctx.spf = auth.spf; ctx.dkim = auth.dkim; ctx.dmarc = auth.dmarc;
    ctx.replyMismatch = !!replyMismatch;
    ctx.returnPathMismatch = !!returnPathMismatch;
    ctx.freeProviderSpoof = freeProviderSpoof;
    ctx.displayNameMismatch = displayNameMismatch;
    ctx.missingHeaders = missingHeaders;
    ctx.suspiciousMailer = suspiciousMailer;
    ctx.fromAddr = fromAddr; ctx.replyTo = replyTo;
    ctx.returnPath = returnPath; ctx.displayName = displayName;

    ctx.hasShortener     = urls.some((u) => URL_SHORTENERS.includes(u.domain));
    ctx.hasIpURL         = urls.some((u) => /^https?:\/\/(\d{1,3}\.){3}\d{1,3}/i.test(u.url));
    ctx.hasTyposquat     = urls.some((u) => !!detectTyposquat(u.domain));
    ctx.hasHTTP          = urls.some((u) => /^http:\/\//i.test(u.url));
    ctx.hasAnchorMismatch = urls.some((u) => u.reasons.some((r) => r.startsWith('Anchor mismatch')));
    ctx.hasOpenRedirect  = urls.some((u) => u.reasons.includes('Open-redirect parameter'));

    ctx.urgencyCount     = body.urgencyHits.length;
    ctx.hiddenText       = body.hiddenText;
    ctx.obfuscated       = body.base64 || body.obfuscatedJS;
    ctx.htmlOnly         = body.htmlOnly;
    ctx.passwordField    = body.passwordField;
    ctx.externalForm     = body.externalForm;
    ctx.dangerousAttachments = attachments.some((a) => a.danger);

    const scored = calculateThreatScore(ctx);

    return {
      meta: { fromAddr, displayName, replyTo, returnPath, subject, date, messageID },
      headers, urls, attachments, body,
      auth, mismatches, ips,
      score: scored.score, level: scored.level,
      indicators: scored.indicators, breakdown: scored.breakdown,
      recommendations: buildRecommendations(scored, ctx),
      rawBody, source
    };
  }

  // =================================================================
  //  RECOMMENDATIONS
  // =================================================================
  function buildRecommendations(scored, ctx) {
    const recs = new Set();
    if (scored.score >= 21) {
      recs.add('Do not click any links in this email.');
      recs.add('Report this to your IT security team.');
    }
    if (scored.score >= 46) {
      recs.add('Do not open any attachments.');
      recs.add('Verify the sender via a separate, trusted channel.');
    }
    if (scored.score >= 71) {
      recs.add('Mark as phishing and delete after reporting.');
      recs.add('If you already clicked or entered credentials, change passwords and enable MFA immediately.');
    }
    if (ctx.hasTyposquat)      recs.add('The link domain mimics a known brand — always type the official URL directly.');
    if (ctx.hasShortener)      recs.add('Expand shortened URLs (e.g. unshorten.it) before deciding to visit.');
    if (ctx.dangerousAttachments) recs.add('Scan any unexpected attachment with an EDR/AV product before opening.');
    if (ctx.passwordField || ctx.externalForm) {
      recs.add('This email contains a credential form — never enter passwords from inside an email.');
    }
    if (scored.score <= 20) {
      recs.add('No major red flags detected — still verify the sender if anything feels off.');
    }
    return Array.from(recs);
  }

  // =================================================================
  //  RENDERING
  // =================================================================
  function renderResults(r) {
    renderScore(r);
    renderHeaderSection(r);
    renderIndicators(r);
    renderURLs(r);
    renderAttachments(r);
    renderBodyPreview(r);
    renderBreakdown(r);
    renderRecommendations(r);
    // re-init lucide for newly added icons
    if (window.lucide) lucide.createIcons();
  }

  function renderScore(r) {
    const dial = $('dialFill');
    const dialScore = $('dialScore');
    const summary = $('summaryLine');
    const badge = $('levelBadge');

    const circumference = 2 * Math.PI * 86;
    const pct = r.score / 100;
    // Use inline style — CSS rules outrank SVG presentation attributes,
    // so setAttribute() alone won't trigger the transition.
    dial.style.strokeDasharray  = String(circumference);
    dial.style.strokeDashoffset = String(circumference * (1 - pct));
    dial.style.stroke           = r.level.color;

    // animated count-up
    animateNumber(0, r.score, 900, (n) => { dialScore.textContent = Math.round(n); });

    badge.textContent = r.level.label;
    badge.className = 'level-badge ' + r.level.cls;

    const critCount = r.indicators.filter((i) => i.severity === 'critical').length;
    const warnCount = r.indicators.filter((i) => i.severity === 'warning' || i.severity === 'high').length;
    const okCount = (r.auth.spf === 'pass' ? 1 : 0)
                  + (r.auth.dkim === 'pass' ? 1 : 0)
                  + (r.auth.dmarc === 'pass' ? 1 : 0);

    $('countCritical').textContent = critCount;
    $('countWarn').textContent     = warnCount;
    $('countOk').textContent       = okCount;

    summary.textContent =
      `${critCount} critical issue${critCount===1?'':'s'}, ${warnCount} warning${warnCount===1?'':'s'} detected.`;
  }

  function renderHeaderSection(r) {
    // SPF/DKIM/DMARC badges
    const setBadge = (id, state) => {
      const el = $(id);
      const state2 = state || 'unknown';
      let cls = 'none';
      if (state2 === 'pass') cls = 'pass';
      else if (state2 === 'fail' || state2 === 'softfail') cls = 'fail';
      el.className = 'auth-badge ' + cls;
      el.querySelector('.auth-state').textContent = state2.toUpperCase();
    };
    setBadge('spfBadge',   r.auth.spf);
    setBadge('dkimBadge',  r.auth.dkim);
    setBadge('dmarcBadge', r.auth.dmarc);

    // Mismatch list
    const ml = $('mismatchList');
    ml.innerHTML = '';
    for (const m of r.mismatches) {
      const li = document.createElement('div');
      li.className = 'mismatch';
      li.innerHTML = `<i data-lucide="alert-triangle"></i><span>${escapeHTML(m)}</span>`;
      ml.appendChild(li);
    }

    // IP list
    const ipList = $('ipList');
    ipList.innerHTML = '';
    if (!r.ips.length) {
      ipList.innerHTML = '<li class="muted">No IPs found in Received headers.</li>';
    } else {
      for (const ip of r.ips) {
        const li = document.createElement('li');
        li.innerHTML = `
          <span>${escapeHTML(ip)}</span>
          <button class="copy-ip" data-ip="${escapeHTML(ip)}" title="Copy"><i data-lucide="copy"></i></button>`;
        ipList.appendChild(li);
      }
      ipList.querySelectorAll('.copy-ip').forEach((b) => {
        b.addEventListener('click', () => copyToClipboard(b.dataset.ip, 'IP copied'));
      });
    }

    // Header table
    const tbody = $('headerTable').querySelector('tbody');
    tbody.innerHTML = '';
    const importantOrder = [
      'From', 'Reply-To', 'Return-Path', 'To', 'Subject', 'Date',
      'Message-ID', 'MIME-Version', 'X-Originating-IP', 'X-Mailer',
      'User-Agent', 'Authentication-Results', 'Received-SPF', 'Received'
    ];
    const sorted = [
      ...importantOrder.flatMap((name) => r.headers.filter((h) => h.field.toLowerCase() === name.toLowerCase())),
      ...r.headers.filter((h) => !importantOrder.some((n) => n.toLowerCase() === h.field.toLowerCase()))
    ];
    if (!sorted.length) {
      tbody.innerHTML = '<tr><td colspan="2" class="muted">No headers provided.</td></tr>';
    }
    for (const h of sorted) {
      const tr = document.createElement('tr');
      tr.innerHTML = `<td class="field-name">${escapeHTML(h.field)}</td><td class="field-value">${escapeHTML(h.value)}</td>`;
      tbody.appendChild(tr);
    }
  }

  function renderIndicators(r) {
    const ul = $('indicatorList');
    ul.innerHTML = '';
    if (!r.indicators.length) {
      ul.innerHTML = '<li class="muted">No suspicious indicators detected.</li>';
      return;
    }
    for (const ind of r.indicators) {
      const li = document.createElement('li');
      li.className = `indicator ${ind.severity}`;
      li.innerHTML = `
        <div class="ind-icon"><i data-lucide="${ind.icon}"></i></div>
        <div class="ind-body">
          <div class="ind-title">
            <span class="ind-name">${escapeHTML(ind.name)}</span>
            <span class="ind-sev">${ind.severity.toUpperCase()}</span>
          </div>
          <div class="ind-explain">${escapeHTML(ind.explain)}</div>
        </div>`;
      ul.appendChild(li);
    }
  }

  function renderURLs(r) {
    const tbody = $('urlTable').querySelector('tbody');
    tbody.innerHTML = '';
    if (!r.urls.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="muted">No URLs found.</td></tr>';
      return;
    }
    for (const u of r.urls) {
      const rowClass =
        u.risk === 'critical' ? 'row-danger' :
        u.risk === 'high'     ? 'row-danger' :
        u.risk === 'medium'   ? 'row-warn'   : '';
      const reasons = u.reasons.length ? u.reasons.join(', ') : 'Clean';
      const tr = document.createElement('tr');
      if (rowClass) tr.className = rowClass;
      tr.innerHTML = `
        <td class="field-value">${escapeHTML(u.url)}</td>
        <td class="field-value">${escapeHTML(u.domain || u.host || '—')}</td>
        <td>${escapeHTML(reasons)}</td>
        <td><span class="risk-pill risk-${u.risk}">${u.risk.toUpperCase()}</span></td>
        <td><a href="${vtLink(u.url)}" target="_blank" rel="noopener">Check ↗</a></td>`;
      tbody.appendChild(tr);
    }
  }

  function renderAttachments(r) {
    const ul = $('attachmentList');
    ul.innerHTML = '';
    if (!r.attachments.length) {
      ul.innerHTML = '<li class="muted">No attachments found.</li>';
      $('sec-attachments').classList.remove('open');
      return;
    }
    for (const a of r.attachments) {
      const li = document.createElement('li');
      li.className = 'attachment' + (a.danger ? ' danger' : '');
      li.innerHTML = `
        <div>
          <strong>${escapeHTML(a.filename)}</strong>
          <div class="att-meta">${escapeHTML(a.mime)} · ${escapeHTML(a.disposition)}</div>
          ${a.reasons.length ? `<div class="att-meta" style="color:#fca5a5;margin-top:4px;">⚠ ${escapeHTML(a.reasons.join(', '))}</div>` : ''}
        </div>
        <span class="risk-pill ${a.danger ? 'risk-critical' : 'risk-low'}">${a.danger ? 'DANGER' : 'OK'}</span>`;
      ul.appendChild(li);
    }
    $('sec-attachments').classList.add('open');
  }

  function renderBodyPreview(r) {
    const wrap = $('bodyPreview');
    if (!r.rawBody) {
      wrap.innerHTML = '<p class="muted">No body content.</p>';
      return;
    }
    if (bodyView === 'raw') {
      wrap.textContent = r.rawBody;
    } else {
      const plain = r.rawBody.replace(/<[^>]+>/g, '');
      wrap.innerHTML = highlightUrgency(escapeHTML(plain));
    }
  }

  function highlightUrgency(text) {
    let out = text;
    // sort longer first so substrings don't get re-matched
    const phrases = [...new Set(URGENCY_PHRASES)].sort((a, b) => b.length - a.length);
    for (const p of phrases) {
      const rx = new RegExp(`(${escapeRegex(p)})`, 'gi');
      out = out.replace(rx, '<span class="hl">$1</span>');
    }
    return out;
  }

  function renderBreakdown(r) {
    const tbody = $('breakdownTable').querySelector('tbody');
    tbody.innerHTML = '';
    if (!r.breakdown.length) {
      tbody.innerHTML = '<tr><td colspan="3" class="muted">No scoring rules triggered.</td></tr>';
      return;
    }
    for (const b of r.breakdown) {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${escapeHTML(b.rule)}</td>
        <td><span class="risk-pill risk-${sevToRisk(b.severity)}">${b.severity.toUpperCase()}</span></td>
        <td><strong>+${b.points}</strong></td>`;
      tbody.appendChild(tr);
    }
  }

  function sevToRisk(sev) {
    return { critical: 'critical', high: 'high', warning: 'medium', info: 'low' }[sev] || 'low';
  }

  function renderRecommendations(r) {
    const ul = $('recList');
    ul.innerHTML = '';
    if (!r.recommendations.length) {
      ul.innerHTML = '<li class="muted">No specific recommendations.</li>';
      return;
    }
    for (const rec of r.recommendations) {
      const li = document.createElement('li');
      li.innerHTML = `<i data-lucide="shield"></i><span>${escapeHTML(rec)}</span>`;
      ul.appendChild(li);
    }
  }

  // =================================================================
  //  REPORT EXPORTS
  // =================================================================
  function buildPlainReport(r) {
    const lines = [];
    lines.push('PHISHGUARD — Email Threat Report');
    lines.push('Generated: ' + new Date().toLocaleString());
    lines.push('-----------------------------------------');
    lines.push(`Sender:   ${r.meta.fromAddr || '(unknown)'}`);
    if (r.meta.displayName) lines.push(`Display:  ${r.meta.displayName}`);
    if (r.meta.replyTo)    lines.push(`Reply-To: ${r.meta.replyTo}`);
    if (r.meta.returnPath) lines.push(`Return-Path: ${r.meta.returnPath}`);
    lines.push(`Subject:  ${r.meta.subject || '(none)'}`);
    lines.push('');
    lines.push(`THREAT SCORE: ${r.score}/100 — ${r.level.label}`);
    lines.push('');
    lines.push(`SPF:   ${r.auth.spf.toUpperCase()}`);
    lines.push(`DKIM:  ${r.auth.dkim.toUpperCase()}`);
    lines.push(`DMARC: ${r.auth.dmarc.toUpperCase()}`);
    lines.push('');
    if (r.indicators.length) {
      lines.push('INDICATORS:');
      for (const i of r.indicators) {
        lines.push(`  [${i.severity.toUpperCase()}] ${i.name} — ${i.explain}`);
      }
      lines.push('');
    }
    if (r.urls.length) {
      lines.push('URLS:');
      for (const u of r.urls) {
        lines.push(`  - ${u.url}  [${u.risk.toUpperCase()}]  ${u.reasons.join('; ') || 'Clean'}`);
      }
      lines.push('');
    }
    if (r.recommendations.length) {
      lines.push('RECOMMENDATIONS:');
      for (const rec of r.recommendations) lines.push(`  • ${rec}`);
    }
    return lines.join('\n');
  }

  function downloadPDF(r) {
    if (!window.jspdf) { toast('PDF library failed to load.', 'error'); return; }
    const { jsPDF } = window.jspdf;
    const doc = new jsPDF({ unit: 'pt', format: 'a4' });
    const W = doc.internal.pageSize.getWidth();
    const margin = 40;
    let y = margin;

    // Header bar
    doc.setFillColor(220, 38, 38);
    doc.rect(0, 0, W, 60, 'F');
    doc.setTextColor(255, 255, 255);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(20);
    doc.text('PHISHGUARD', margin, 38);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(10);
    doc.text('Email Phishing Threat Report  ·  by Junya Mazibuko', margin, 52);
    y = 90;

    doc.setTextColor(40, 40, 40);
    doc.setFontSize(10);
    doc.text(`Generated: ${new Date().toLocaleString()}`, margin, y); y += 18;

    // Score panel
    doc.setDrawColor(220, 38, 38);
    doc.setFillColor(252, 245, 245);
    doc.roundedRect(margin, y, W - margin * 2, 70, 6, 6, 'FD');
    doc.setFont('helvetica', 'bold'); doc.setFontSize(14);
    doc.setTextColor(220, 38, 38);
    doc.text(`THREAT SCORE: ${r.score}/100`, margin + 14, y + 28);
    doc.setFontSize(11); doc.setTextColor(60, 60, 60);
    doc.text(`Level: ${r.level.label}`, margin + 14, y + 48);
    doc.text(`Indicators: ${r.indicators.length}`, margin + 220, y + 48);
    y += 90;

    // Sender block
    doc.setFontSize(12); doc.setFont('helvetica','bold'); doc.setTextColor(20, 20, 20);
    doc.text('Sender details', margin, y); y += 16;
    doc.setFont('helvetica','normal'); doc.setFontSize(10);
    const senderLines = [
      `From:     ${r.meta.fromAddr || '(unknown)'}`,
      r.meta.displayName ? `Display:  ${r.meta.displayName}` : '',
      r.meta.replyTo     ? `Reply-To: ${r.meta.replyTo}` : '',
      r.meta.returnPath  ? `Return-Path: ${r.meta.returnPath}` : '',
      `Subject:  ${r.meta.subject}`,
      r.meta.date ? `Date:     ${r.meta.date}` : ''
    ].filter(Boolean);
    for (const l of senderLines) { doc.text(l, margin, y); y += 14; }
    y += 6;

    // Auth
    doc.setFont('helvetica','bold'); doc.text('Authentication', margin, y); y += 16;
    doc.setFont('helvetica','normal');
    doc.text(`SPF: ${r.auth.spf.toUpperCase()}    DKIM: ${r.auth.dkim.toUpperCase()}    DMARC: ${r.auth.dmarc.toUpperCase()}`, margin, y);
    y += 22;

    // Indicators
    doc.setFont('helvetica','bold'); doc.text('Suspicious indicators', margin, y); y += 14;
    doc.setFont('helvetica','normal');
    if (!r.indicators.length) { doc.text('— none —', margin, y); y += 14; }
    for (const i of r.indicators) {
      y = ensurePageSpace(doc, y, 40, margin);
      doc.setFont('helvetica','bold');
      doc.text(`[${i.severity.toUpperCase()}] ${i.name}`, margin, y); y += 12;
      doc.setFont('helvetica','normal');
      const wrapped = doc.splitTextToSize(i.explain, W - margin * 2);
      doc.text(wrapped, margin, y); y += wrapped.length * 12 + 4;
    }
    y += 6;

    // URLs
    doc.setFont('helvetica','bold'); doc.text('URLs found', margin, y); y += 14;
    doc.setFont('helvetica','normal');
    if (!r.urls.length) { doc.text('— none —', margin, y); y += 14; }
    for (const u of r.urls) {
      y = ensurePageSpace(doc, y, 30, margin);
      const wrapped = doc.splitTextToSize(`• [${u.risk.toUpperCase()}] ${u.url}`, W - margin * 2);
      doc.text(wrapped, margin, y); y += wrapped.length * 12;
      if (u.reasons.length) {
        const rw = doc.splitTextToSize(`    ${u.reasons.join('; ')}`, W - margin * 2);
        doc.setTextColor(120, 60, 60);
        doc.text(rw, margin, y); y += rw.length * 12;
        doc.setTextColor(40, 40, 40);
      }
    }
    y += 6;

    // Recommendations
    doc.setFont('helvetica','bold'); doc.text('Recommendations', margin, y); y += 14;
    doc.setFont('helvetica','normal');
    for (const rec of r.recommendations) {
      y = ensurePageSpace(doc, y, 24, margin);
      const wr = doc.splitTextToSize(`• ${rec}`, W - margin * 2);
      doc.text(wr, margin, y); y += wr.length * 12;
    }

    // Footer
    const pageCount = doc.internal.getNumberOfPages();
    for (let p = 1; p <= pageCount; p++) {
      doc.setPage(p);
      doc.setFontSize(8); doc.setTextColor(120, 120, 120);
      doc.text('PHISHGUARD · Junya Mazibuko · Cybersecurity Portfolio',
        margin, doc.internal.pageSize.getHeight() - 20);
      doc.text(`Page ${p} / ${pageCount}`,
        W - margin - 40, doc.internal.pageSize.getHeight() - 20);
    }

    doc.save(`phishguard-report-${Date.now()}.pdf`);
    toast('PDF report downloaded.', 'ok');
  }

  function ensurePageSpace(doc, y, needed, margin) {
    const H = doc.internal.pageSize.getHeight();
    if (y + needed > H - margin) {
      doc.addPage();
      return margin;
    }
    return y;
  }

  // =================================================================
  //  HISTORY
  // =================================================================
  function loadHistory() {
    try { return JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]'); }
    catch { return []; }
  }
  function persistHistory(items) {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, HISTORY_CAP)));
  }
  function saveToHistory(r) {
    const items = loadHistory();
    items.unshift({
      ts: Date.now(),
      score: r.score,
      level: r.level.label,
      cls: r.level.cls,
      color: r.level.color,
      sender: r.meta.fromAddr || '(URL-only)',
      subject: r.meta.subject || '',
      snapshot: serializeForHistory(r)
    });
    persistHistory(items);
    renderHistory();
  }
  function serializeForHistory(r) {
    // Store enough to fully re-render the analysis later.
    return JSON.parse(JSON.stringify(r));
  }
  function renderHistory() {
    const ul = $('historyList');
    const items = loadHistory();
    ul.innerHTML = '';
    if (!items.length) {
      ul.innerHTML = '<li class="muted">No saved analyses yet.</li>';
      return;
    }
    items.forEach((it, idx) => {
      const li = document.createElement('li');
      li.className = 'history-item';
      li.innerHTML = `
        <div class="history-score" style="background:${withAlpha(it.color, 0.15)};color:${it.color};">${it.score}</div>
        <div class="history-meta">
          <span class="history-sender">${escapeHTML(it.sender)} — ${escapeHTML(it.subject || '(no subject)')}</span>
          <span class="history-date">${new Date(it.ts).toLocaleString()}</span>
        </div>
        <span class="history-level" style="background:${withAlpha(it.color, 0.15)};color:${it.color};">${escapeHTML(it.level)}</span>
        <i data-lucide="chevron-right" style="color:#666;"></i>`;
      li.addEventListener('click', () => {
        currentAnalysis = it.snapshot;
        currentAnalysis.level = pickLevel(currentAnalysis.score); // refresh level obj
        renderResults(currentAnalysis);
        $('results').classList.remove('hidden');
        $('results').scrollIntoView({ behavior: 'smooth' });
        toast('Loaded analysis from history.', 'info');
      });
      ul.appendChild(li);
    });
    if (window.lucide) lucide.createIcons();
  }
  function withAlpha(hex, a) {
    const m = /^#?([0-9a-f]{6})$/i.exec(hex);
    if (!m) return hex;
    const n = parseInt(m[1], 16);
    return `rgba(${(n>>16)&255}, ${(n>>8)&255}, ${n&255}, ${a})`;
  }

  // =================================================================
  //  SAMPLE PHISHING EMAIL
  // =================================================================
  const SAMPLE_HEADERS = `Return-Path: <bounce@evil-host.ru>
Received: from suspicious.evil-host.ru (suspicious.evil-host.ru [185.220.101.42])
        by mx.victim.com with ESMTP id ABCDEF
        for <victim@victim.com>; ${new Date().toUTCString()}
Received: from [192.168.99.99] (helo=mailer)
        by suspicious.evil-host.ru
Authentication-Results: mx.victim.com; spf=fail (sender IP is 185.220.101.42) smtp.mailfrom=evil-host.ru;
        dkim=fail (signature invalid) header.d=paypa1.com;
        dmarc=fail (p=reject) header.from=paypa1.com
Received-SPF: fail (mx.victim.com: domain of evil-host.ru does not designate 185.220.101.42 as permitted sender)
From: "PayPal Security Team" <security-update@paypa1.com>
Reply-To: paypal-help-desk@gmail.com
To: victim@victim.com
Subject: URGENT: Your account has been suspended - verify now!
Date: ${new Date().toUTCString()}
Message-ID: <RANDOM9f8a7b6c5d4e3f2a1b0987654321abcdef@paypa1.com>
MIME-Version: 1.0
X-Mailer: PHPMailer 6.5.0 (bulk)
Content-Type: text/html; charset=UTF-8`;

  const SAMPLE_BODY = `<html><body style="font-family:Arial,sans-serif;">
<h2>Security Alert — Unusual activity detected</h2>
<p>Dear Customer,</p>
<p>We have detected an <strong>unusual activity</strong> on your account. Your account has been
<strong>suspended</strong> for your protection. You must <strong>verify your</strong> identity
<strong>immediately</strong> to avoid permanent closure.</p>
<p>This is a <strong>limited time</strong> action — <strong>act now</strong>.</p>
<p>Please <a href="http://192.168.99.45/paypal-login.php">click here to confirm your identity</a>.</p>
<p>Or use our secure short link: <a href="https://bit.ly/3pHi5h1ng">https://paypal.com/secure</a></p>
<p>Need help? <a href="http://paypa1-support.com/login">Contact support</a></p>
<form action="http://evil-host.ru/steal.php" method="POST">
  <label>Email: <input type="text" name="email" /></label>
  <label>Password: <input type="password" name="password" /></label>
  <button type="submit">Verify Now</button>
</form>
<p style="color:white;background:white;font-size:0;">honeypot text invisible</p>
<p>Congratulations — you have been selected for our security upgrade program.</p>
<p>Sincerely,<br/>PayPal Security</p>
</body></html>`;

  function loadSample() {
    // Activate headers tab and fill both inputs
    switchTab('headers');
    $('headersInput').value = SAMPLE_HEADERS;
    $('bodyInput').value = SAMPLE_BODY;
    toast('Sample phishing email loaded. Press Analyze.', 'info');
  }

  // =================================================================
  //  FILE UPLOAD (.eml / .txt)
  // =================================================================
  function handleFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result || '');
      const split = splitHeadersAndBody(text);
      $('headersInput').dataset.fileHeaders = split.headers;
      $('bodyInput').dataset.fileBody = split.body;
      // Also fill the visible inputs so the user can edit if they want.
      $('headersInput').value = split.headers;
      $('bodyInput').value = split.body;
      $('fileName').textContent = `Loaded: ${file.name} (${(file.size/1024).toFixed(1)} KB)`;
      toast(`File loaded: ${file.name}`, 'ok');
    };
    reader.onerror = () => toast('Could not read the file.', 'error');
    reader.readAsText(file);
  }

  // =================================================================
  //  HELPERS
  // =================================================================
  function escapeHTML(s) {
    return String(s ?? '')
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#039;');
  }
  function escapeRegex(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

  function copyToClipboard(text, okMsg) {
    if (!navigator.clipboard) {
      const ta = document.createElement('textarea');
      ta.value = text; document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); toast(okMsg || 'Copied', 'ok'); }
      catch { toast('Copy failed', 'error'); }
      finally { ta.remove(); }
      return;
    }
    navigator.clipboard.writeText(text)
      .then(() => toast(okMsg || 'Copied', 'ok'))
      .catch(() => toast('Copy failed', 'error'));
  }

  function toast(msg, kind = 'info') {
    const host = $('toastHost');
    const icon = ({ ok: 'check-circle-2', error: 'x-circle', info: 'info' })[kind] || 'info';
    const t = document.createElement('div');
    t.className = `toast ${kind}`;
    t.innerHTML = `<i data-lucide="${icon}"></i><span>${escapeHTML(msg)}</span>`;
    host.appendChild(t);
    if (window.lucide) lucide.createIcons();
    setTimeout(() => {
      t.classList.add('leaving');
      setTimeout(() => t.remove(), 200);
    }, 2400);
  }

  function animateNumber(from, to, dur, cb) {
    const start = performance.now();
    function step(now) {
      const t = Math.min(1, (now - start) / dur);
      const eased = 1 - Math.pow(1 - t, 3);
      cb(from + (to - from) * eased);
      if (t < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
  }

  function showScanner(on) {
    $('scanner').classList.toggle('hidden', !on);
    $('analyzeBtn').disabled = !!on;
  }

  function switchTab(name) {
    $$('.tab').forEach((t) => t.classList.toggle('active', t.dataset.tab === name));
    $$('.tab-panel').forEach((p) => p.classList.toggle('active', p.dataset.panel === name));
  }

  // =================================================================
  //  EVENT WIRING
  // =================================================================
  function wire() {
    // Tabs
    $$('.tab').forEach((t) => t.addEventListener('click', () => switchTab(t.dataset.tab)));

    // Analyze
    $('analyzeBtn').addEventListener('click', runAnalysis);

    // Clear input
    $('clearInputBtn').addEventListener('click', () => {
      $('headersInput').value = '';
      $('bodyInput').value = '';
      $('urlInput').value = '';
      delete $('headersInput').dataset.fileHeaders;
      delete $('bodyInput').dataset.fileBody;
      $('fileName').textContent = '';
      $('fileInput').value = '';
      toast('Inputs cleared', 'info');
    });

    // Reset everything
    $('resetBtn').addEventListener('click', () => {
      $('clearInputBtn').click();
      $('results').classList.add('hidden');
      currentAnalysis = null;
      toast('Analyzer reset', 'info');
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });

    // Sample
    $('sampleBtn').addEventListener('click', loadSample);

    // How-to
    const howTo = $('howToModal');
    $('howToBtn').addEventListener('click', () => howTo.classList.remove('hidden'));
    $('closeHowTo').addEventListener('click', () => {
      howTo.classList.add('hidden');
      if ($('dontShowHowTo').checked) localStorage.setItem(HOWTO_KEY, '1');
    });
    howTo.addEventListener('click', (e) => { if (e.target === howTo) howTo.classList.add('hidden'); });
    if (!localStorage.getItem(HOWTO_KEY)) howTo.classList.remove('hidden');

    // File picker + drag/drop
    $('fileInput').addEventListener('change', (e) => handleFile(e.target.files[0]));
    const dz = $('dropzone');
    ['dragenter', 'dragover'].forEach((ev) =>
      dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add('drag'); })
    );
    ['dragleave', 'drop'].forEach((ev) =>
      dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove('drag'); })
    );
    dz.addEventListener('drop', (e) => {
      const f = e.dataTransfer?.files?.[0];
      if (f) handleFile(f);
    });

    // Section collapse
    $$('.collapse-toggle').forEach((h) => {
      h.addEventListener('click', () => {
        h.parentElement.classList.toggle('open');
      });
    });

    // Body view toggle
    $$('.view-toggle .pill').forEach((p) => {
      p.addEventListener('click', () => {
        $$('.view-toggle .pill').forEach((x) => x.classList.remove('active'));
        p.classList.add('active');
        bodyView = p.dataset.view;
        if (currentAnalysis) renderBodyPreview(currentAnalysis);
      });
    });

    // Copy report
    $('copyReportBtn').addEventListener('click', () => {
      if (!currentAnalysis) return toast('Nothing to copy yet.', 'error');
      copyToClipboard(buildPlainReport(currentAnalysis), 'Report copied to clipboard');
    });

    // PDF report
    $('downloadPdfBtn').addEventListener('click', () => {
      if (!currentAnalysis) return toast('Nothing to export yet.', 'error');
      downloadPDF(currentAnalysis);
    });

    // History clear
    $('clearHistoryBtn').addEventListener('click', () => {
      localStorage.removeItem(HISTORY_KEY);
      renderHistory();
      toast('History cleared', 'info');
    });

    // Ctrl+Enter shortcut
    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        e.preventDefault();
        runAnalysis();
      }
    });

    // Theme toggle
    $('themeToggle').addEventListener('click', () => {
      const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
      applyTheme(next);
      localStorage.setItem(THEME_KEY, next);
    });
  }

  /** Sets the theme on <html> and updates dial colors so transitions stay smooth. */
  function applyTheme(theme) {
    if (theme === 'light') document.documentElement.dataset.theme = 'light';
    else delete document.documentElement.dataset.theme;
  }

  // =================================================================
  //  BINARY-RAIN BACKGROUND
  //  Matrix-style cascading 0/1 columns in brand indigo, with the
  //  occasional red "hot" character flashing through — like the
  //  scanner is finding something suspicious in the data stream.
  // =================================================================
  function initBinaryRain() {
    const canvas = $('bgBinary');
    if (!canvas || !canvas.getContext) return;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

    const ctx = canvas.getContext('2d', { alpha: true });
    const FONT_SIZE = 14;
    let cols = [];
    let cssW = 0, cssH = 0;

    function resize() {
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      cssW = window.innerWidth;
      cssH = window.innerHeight;
      canvas.width  = Math.floor(cssW * dpr);
      canvas.height = Math.floor(cssH * dpr);
      canvas.style.width  = cssW + 'px';
      canvas.style.height = cssH + 'px';
      ctx.scale(dpr, dpr);

      const colCount = Math.ceil(cssW / FONT_SIZE);
      cols = new Array(colCount).fill(0).map((_, i) => ({
        x: i * FONT_SIZE,
        y: Math.random() * -cssH,
        speed: 0.5 + Math.random() * 1.4,
        hot: 0,            // remaining "hot" (red) chars in this column
        flicker: 0.85 + Math.random() * 0.15
      }));
    }
    resize();
    window.addEventListener('resize', resize);

    // setInterval (vs requestAnimationFrame) keeps ticking even when the
    // page is in a background tab — and ~18 fps is plenty for a backdrop.

    function draw() {
      const isLight = document.documentElement.dataset.theme === 'light';

      // Trail fade — erases a small % of existing pixels each tick
      ctx.globalCompositeOperation = 'destination-out';
      ctx.fillStyle = 'rgba(0,0,0,0.07)';
      ctx.fillRect(0, 0, cssW, cssH);
      ctx.globalCompositeOperation = 'source-over';

      ctx.font = `${FONT_SIZE}px "JetBrains Mono", ui-monospace, monospace`;
      ctx.textBaseline = 'top';

      // Color palette adapts to theme
      const headRGB = isLight ? '79, 70, 229'   : '165, 180, 252';
      const tailRGB = isLight ? '79, 70, 229'   : '99, 102, 241';
      const hotRGB  = '220, 38, 38';

      for (const c of cols) {
        const ch = Math.random() < 0.5 ? '0' : '1';

        // randomly turn a column "hot" for a short burst — the scanner alert
        if (c.hot === 0 && Math.random() < 0.00045) {
          c.hot = 4 + Math.floor(Math.random() * 8);
        }

        let color;
        if (c.hot > 0) {
          color = `rgba(${hotRGB}, ${0.85 * c.flicker})`;
          c.hot--;
        } else {
          // head of the column is brighter, columns slightly flicker
          const a = (isLight ? 0.55 : 0.82) * c.flicker;
          color = `rgba(${headRGB}, ${a})`;
        }
        ctx.fillStyle = color;
        ctx.fillText(ch, c.x, c.y);

        // leave a dimmer second char immediately behind the head — gives depth
        if (c.hot === 0 && Math.random() < 0.4) {
          ctx.fillStyle = `rgba(${tailRGB}, ${isLight ? 0.18 : 0.30})`;
          ctx.fillText(Math.random() < 0.5 ? '0' : '1', c.x, c.y - FONT_SIZE);
        }

        c.y += FONT_SIZE * c.speed * 0.65;
        if (c.y > cssH + 40) {
          // recycle to top with some randomness so columns desync
          if (Math.random() > 0.5) {
            c.y = -Math.random() * 220;
            c.speed = 0.5 + Math.random() * 1.4;
            c.flicker = 0.85 + Math.random() * 0.15;
          }
        }
      }
    }

    setInterval(draw, 55);
  }

  // =================================================================
  //  BOOT
  // =================================================================
  document.addEventListener('DOMContentLoaded', () => {
    // Apply saved theme before any rendering to avoid flicker
    const savedTheme = localStorage.getItem(THEME_KEY);
    if (savedTheme) applyTheme(savedTheme);

    wire();
    renderHistory();
    initBinaryRain();
    if (window.lucide) lucide.createIcons();
  });
})();
