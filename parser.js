/**
 * Security Log Analyzer — Core Parser Engine
 * Supports Linux auth.log / secure (SSH, PAM, sudo) and Apache/Nginx access logs.
 * Designed for large log files using chunked asynchronous processing.
 */
(function (global) {
  'use strict';

  const MONTHS = {
    Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
    Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11
  };

  // Pre-compiled regular expressions for high-throughput line parsing
  const SYSLOG_PREFIX_RE = /^(?:(\d{4}-\d{2}-\d{2}T(\d{2}):\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)|([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2}))\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s+(.*)$/;
  const APACHE_COMBINED_RE = /^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s"]+)\s*([^"]*)"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?/;

  // Auth log patterns
  const SSH_FAILED_PW_RE = /Failed (?:password|none) for (invalid user )?(\S+) from ([0-9a-fA-F:.]+) port \d+/;
  const SSH_INVALID_USER_RE = /Invalid user (\S+) from ([0-9a-fA-F:.]+)/;
  const SSH_AUTH_USER_DISC_RE = /(?:Connection closed|Disconnected) (?:by|from) (?:authenticating|invalid) user (\S+) ([0-9a-fA-F:.]+)/;
  const SSH_MAX_ATTEMPTS_RE = /maximum authentication attempts exceeded for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+)/;
  const PAM_AUTH_FAIL_RE = /authentication failure;.*?\brhost=([0-9a-fA-F:.]+)(?:.*?\buser=(\S+))?/;
  const PAM_AUTH_FAIL_NO_RHOST_RE = /authentication failure;.*?\buser=(\S+)/;
  const SSH_ACCEPTED_RE = /Accepted (?:password|publickey|keyboard-interactive\/\S+) for (\S+) from ([0-9a-fA-F:.]+) port \d+/;
  const SUDO_FAIL_RE = /(\S+)\s*:\s*\d+\s+incorrect password attempts?/;
  const GENERIC_IP_RE = /\b((?:\d{1,3}\.){3}\d{1,3})\b/;

  // Apache security heuristics
  const LOGIN_ENDPOINT_RE = /\/(login|signin|auth|wp-login\.php|xmlrpc\.php|admin|administrator|user\/login|api\/auth|oauth\/token|session)/i;
  const EXPLOIT_PROBE_RE = /(\.\.\/|\.\.\\|union\s+select|<script|javascript:|onerror=|\/\.env|\/\.git|phpmyadmin|wp-config|etc\/passwd|cmd=|exec\(|wget\s|curl\s|nikto|sqlmap|shell\.php)/i;
  const SCANNER_UA_RE = /(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei|hydra|python-requests|curl\/)/i;

  /**
   * Detect whether a log sample is Linux auth/syslog or Apache/Nginx access log.
   */
  function detectLogFormat(sampleText) {
    const lines = sampleText.split(/\r?\n/).slice(0, 80);
    let apacheHits = 0;
    let authHits = 0;

    for (const raw of lines) {
      const line = raw.trim();
      if (!line) continue;
      if (APACHE_COMBINED_RE.test(line)) {
        apacheHits++;
      } else if (SYSLOG_PREFIX_RE.test(line)) {
        authHits++;
      }
    }

    if (apacheHits === 0 && authHits === 0) {
      return 'unknown';
    }
    return apacheHits >= authHits ? 'apache' : 'auth';
  }

  /**
   * Parse Apache timestamp: e.g. "10/Dec/2026:14:23:01 +0000"
   */
  function parseApacheTimestamp(tsStr) {
    const m = /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})/.exec(tsStr);
    if (!m) return null;
    const day = parseInt(m[1], 10);
    const mon = MONTHS[m[2]];
    const year = parseInt(m[3], 10);
    const hour = parseInt(m[4], 10);
    const min = parseInt(m[5], 10);
    const sec = parseInt(m[6], 10);
    if (mon === undefined) return null;
    const label = `${m[4]}:00`;
    const dateKey = `${year}-${String(mon + 1).padStart(2, '0')}-${String(day).padStart(2, '0')} ${m[4]}:00`;
    const displayTime = `${year}-${String(mon + 1).padStart(2, '0')}-${String(day).padStart(2, '0')} ${m[4]}:${m[5]}:${m[6]}`;
    return { hour, label, dateKey, displayTime, sortValue: Date.UTC(year, mon, day, hour, min, sec) };
  }

  /**
   * Parse syslog or ISO-8601 timestamp from auth.log
   */
  function parseAuthTimestamp(match) {
    if (match[1]) {
      // ISO-8601
      const iso = match[1];
      const hour = parseInt(match[2], 10);
      const d = new Date(iso);
      const y = iso.slice(0, 10);
      const hStr = String(hour).padStart(2, '0');
      const timePart = iso.slice(11, 19);
      return {
        hour,
        label: `${hStr}:00`,
        dateKey: `${y} ${hStr}:00`,
        displayTime: `${y} ${timePart}`,
        sortValue: Number.isNaN(d.getTime()) ? 0 : d.getTime()
      };
    }

    const monName = match[3];
    const day = parseInt(match[4], 10);
    const hour = parseInt(match[5], 10);
    const min = parseInt(match[6], 10);
    const sec = parseInt(match[7], 10);
    const mon = MONTHS[monName] ?? 0;
    const year = new Date().getFullYear();
    const hStr = String(hour).padStart(2, '0');
    const dStr = String(day).padStart(2, '0');
    const mStr = String(mon + 1).padStart(2, '0');
    return {
      hour,
      label: `${hStr}:00`,
      dateKey: `${monName} ${dStr} ${hStr}:00`,
      displayTime: `${monName} ${dStr} ${match[5]}:${match[6]}:${match[7]}`,
      sortValue: Date.UTC(year, mon, day, hour, min, sec)
    };
  }

  function parseAuthLine(line) {
    const m = SYSLOG_PREFIX_RE.exec(line);
    if (!m) return null;

    const ts = parseAuthTimestamp(m);
    const service = m[9];
    const message = m[11];

    let category = 'info'; // 'failed' | 'suspicious' | 'success' | 'info'
    let eventType = 'System Event';
    let ip = null;
    let target = null;

    let sub;
    if ((sub = SSH_FAILED_PW_RE.exec(message))) {
      category = 'failed';
      eventType = sub[1] ? 'Failed Login (Invalid User)' : 'Failed Password';
      target = sub[2];
      ip = sub[3];
    } else if ((sub = SSH_MAX_ATTEMPTS_RE.exec(message))) {
      category = 'failed';
      eventType = 'Max Auth Attempts';
      target = sub[1];
      ip = sub[2];
    } else if ((sub = SSH_INVALID_USER_RE.exec(message))) {
      category = 'suspicious';
      eventType = 'Invalid User Probe';
      target = sub[1];
      ip = sub[2];
    } else if ((sub = SSH_AUTH_USER_DISC_RE.exec(message))) {
      category = 'failed';
      eventType = 'Auth Pre-Disconnect';
      target = sub[1];
      ip = sub[2];
    } else if ((sub = PAM_AUTH_FAIL_RE.exec(message))) {
      category = 'failed';
      eventType = 'PAM Auth Failure';
      ip = sub[1];
      target = sub[2] || 'unknown';
    } else if ((sub = PAM_AUTH_FAIL_NO_RHOST_RE.exec(message))) {
      category = 'failed';
      eventType = 'Local Auth Failure';
      target = sub[1];
    } else if ((sub = SSH_ACCEPTED_RE.exec(message))) {
      category = 'success';
      eventType = 'Accepted Login';
      target = sub[1];
      ip = sub[2];
    } else if ((sub = SUDO_FAIL_RE.exec(message))) {
      category = 'failed';
      eventType = 'Sudo Auth Failure';
      target = sub[1];
    } else {
      const ipMatch = GENERIC_IP_RE.exec(message);
      if (ipMatch) ip = ipMatch[1];
      if (/break-in attempt|POSSIBLE BREAK-IN/i.test(message)) {
        category = 'suspicious';
        eventType = 'Break-in Attempt';
      }
    }

    return {
      format: 'auth',
      ts,
      service,
      category,
      eventType,
      ip,
      target,
      detail: message,
      raw: line
    };
  }

  function parseApacheLine(line) {
    const m = APACHE_COMBINED_RE.exec(line);
    if (!m) return null;

    const ip = m[1];
    const authUser = m[2] !== '-' ? m[2] : null;
    const ts = parseApacheTimestamp(m[3]);
    if (!ts) return null;

    const method = m[4];
    const path = m[5];
    const status = parseInt(m[7], 10);
    const bytes = m[8] === '-' ? 0 : parseInt(m[8], 10) || 0;
    const userAgent = m[10] || '';

    let category = 'info';
    let eventType = `HTTP ${status}`;

    let decodedPath = path;
    try {
      decodedPath = decodeURIComponent(path);
    } catch (_) {
      // Keep raw path if malformed percent-encoding
    }

    const isLoginEndpoint = LOGIN_ENDPOINT_RE.test(decodedPath);
    const isExploitProbe = EXPLOIT_PROBE_RE.test(decodedPath) || EXPLOIT_PROBE_RE.test(path);
    const isScannerUA = SCANNER_UA_RE.test(userAgent);

    if (status === 401 || status === 403 || (isLoginEndpoint && (status === 400 || status === 429 || status === 404))) {
      category = 'failed';
      eventType = status === 401 ? 'Failed Auth (401)' :
                  status === 403 ? 'Forbidden Access (403)' :
                  `Auth Endpoint ${status}`;
    } else if (isExploitProbe || isScannerUA || status === 400 || (status === 404 && /php|env|git|admin|wp-|cgi|backup|sql/i.test(path))) {
      category = 'suspicious';
      eventType = isExploitProbe ? 'Exploit / Injection Probe' :
                  isScannerUA ? 'Automated Scanner' :
                  `Suspicious Probe (${status})`;
    } else if (status >= 500) {
      category = 'suspicious';
      eventType = `Server Error (${status})`;
    } else if (status >= 200 && status < 300) {
      category = 'success';
      eventType = isLoginEndpoint ? 'Login / Auth 2xx' : `HTTP ${status}`;
    } else if (status >= 300 && status < 400) {
      category = 'info';
      eventType = `Redirect (${status})`;
    } else if (status === 404) {
      category = 'info';
      eventType = 'Not Found (404)';
    }

    return {
      format: 'apache',
      ts,
      service: method,
      category,
      eventType,
      ip,
      target: path,
      authUser,
      status,
      bytes,
      userAgent,
      detail: `${method} ${path} -> ${status}`,
      raw: line
    };
  }

  function computeSeverity(failedCount, suspiciousCount) {
    const score = failedCount * 2 + suspiciousCount;
    if (score >= 40) return 'critical';
    if (score >= 15) return 'high';
    if (score >= 5) return 'medium';
    return 'low';
  }

  /**
   * Analyze a log string asynchronously in chunks so large files never lock the UI.
   * @param {string} text
   * @param {object} options { format: 'auto'|'auth'|'apache', onProgress?: (pct)=>void, maxStoredEvents?: number }
   * @returns {Promise<object>}
   */
  async function analyzeLogAsync(text, options = {}) {
    const startTime = performance.now();
    const requestedFormat = options.format || 'auto';
    const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;
    const maxStoredEvents = options.maxStoredEvents || 15000;

    const detectedFormat = requestedFormat === 'auto' ? detectLogFormat(text) : requestedFormat;
    const activeFormat = detectedFormat === 'unknown' ? 'auth' : detectedFormat;

    const hourly = Array.from({ length: 24 }, (_, hour) => ({
      hour,
      label: `${String(hour).padStart(2, '0')}:00`,
      total: 0,
      failed: 0,
      suspicious: 0,
      success: 0
    }));

    const timelineMap = new Map();
    const ipMap = new Map();
    const targetMap = new Map();
    const eventTypeMap = new Map();
    const statusMap = new Map();

    const securityEvents = [];
    const allSampleEvents = [];

    let totalLines = 0;
    let parsedLines = 0;
    let unparsedLines = 0;
    let failedLogins = 0;
    let suspiciousEvents = 0;
    let successfulEvents = 0;

    const len = text.length;
    let pos = 0;
    let chunkLineBudget = 0;
    const YIELD_EVERY_LINES = 4000;

    while (pos < len) {
      let nextNl = text.indexOf('\n', pos);
      if (nextNl === -1) nextNl = len;

      let line = text.slice(pos, nextNl);
      if (line.endsWith('\r')) line = line.slice(0, -1);
      pos = nextNl + 1;

      if (!line.trim()) continue;
      totalLines++;

      const evt = activeFormat === 'apache' ? parseApacheLine(line) : parseAuthLine(line);
      if (!evt) {
        unparsedLines++;
        continue;
      }

      parsedLines++;
      const h = evt.ts.hour;
      const bucket = hourly[h];
      if (bucket) {
        bucket.total++;
        if (evt.category === 'failed') bucket.failed++;
        else if (evt.category === 'suspicious') bucket.suspicious++;
        else if (evt.category === 'success') bucket.success++;
      }

      // Chronological timeline bucket
      let tBucket = timelineMap.get(evt.ts.dateKey);
      if (!tBucket) {
        tBucket = {
          key: evt.ts.dateKey,
          sortValue: evt.ts.sortValue,
          total: 0,
          failed: 0,
          suspicious: 0,
          success: 0
        };
        timelineMap.set(evt.ts.dateKey, tBucket);
      }
      tBucket.total++;
      if (evt.category === 'failed') tBucket.failed++;
      else if (evt.category === 'suspicious') tBucket.suspicious++;
      else if (evt.category === 'success') tBucket.success++;

      if (evt.category === 'failed') failedLogins++;
      else if (evt.category === 'suspicious') suspiciousEvents++;
      else if (evt.category === 'success') successfulEvents++;

      // Track event types
      eventTypeMap.set(evt.eventType, (eventTypeMap.get(evt.eventType) || 0) + 1);
      if (evt.status) {
        const statusGroup = `${Math.floor(evt.status / 100)}xx (${evt.status})`;
        statusMap.set(statusGroup, (statusMap.get(statusGroup) || 0) + 1);
      }

      // Track targets (usernames or endpoints) for failed/suspicious hits
      if (evt.target && (evt.category === 'failed' || evt.category === 'suspicious')) {
        let tEntry = targetMap.get(evt.target);
        if (!tEntry) {
          tEntry = { target: evt.target, failed: 0, suspicious: 0, total: 0, ips: new Set() };
          targetMap.set(evt.target, tEntry);
        }
        tEntry.total++;
        if (evt.category === 'failed') tEntry.failed++;
        if (evt.category === 'suspicious') tEntry.suspicious++;
        if (evt.ip && tEntry.ips.size < 200) tEntry.ips.add(evt.ip);
      }

      // Track IPs
      if (evt.ip) {
        let ipEntry = ipMap.get(evt.ip);
        if (!ipEntry) {
          ipEntry = {
            ip: evt.ip,
            totalCount: 0,
            failedCount: 0,
            suspiciousCount: 0,
            successCount: 0,
            targets: new Map(),
            eventTypes: new Set(),
            firstSeen: evt.ts.displayTime,
            lastSeen: evt.ts.displayTime,
            firstSort: evt.ts.sortValue,
            lastSort: evt.ts.sortValue
          };
          ipMap.set(evt.ip, ipEntry);
        }
        ipEntry.totalCount++;
        if (evt.category === 'failed') ipEntry.failedCount++;
        else if (evt.category === 'suspicious') ipEntry.suspiciousCount++;
        else if (evt.category === 'success') ipEntry.successCount++;

        if (evt.target && (evt.category === 'failed' || evt.category === 'suspicious')) {
          ipEntry.targets.set(evt.target, (ipEntry.targets.get(evt.target) || 0) + 1);
        }
        if (evt.category === 'failed' || evt.category === 'suspicious') {
          ipEntry.eventTypes.add(evt.eventType);
        }
        if (evt.ts.sortValue < ipEntry.firstSort) {
          ipEntry.firstSort = evt.ts.sortValue;
          ipEntry.firstSeen = evt.ts.displayTime;
        }
        if (evt.ts.sortValue > ipEntry.lastSort) {
          ipEntry.lastSort = evt.ts.sortValue;
          ipEntry.lastSeen = evt.ts.displayTime;
        }
      }

      // Store security events first, plus capped sample of info/success events
      const compactEvt = {
        id: parsedLines,
        time: evt.ts.displayTime,
        hour: evt.ts.hour,
        category: evt.category,
        eventType: evt.eventType,
        ip: evt.ip || '-',
        target: evt.target || '-',
        service: evt.service,
        detail: evt.detail,
        raw: evt.raw
      };

      if (evt.category === 'failed' || evt.category === 'suspicious') {
        if (securityEvents.length < maxStoredEvents) {
          securityEvents.push(compactEvt);
        }
      } else if (allSampleEvents.length < 3000) {
        allSampleEvents.push(compactEvt);
      }

      chunkLineBudget++;
      if (chunkLineBudget >= YIELD_EVERY_LINES) {
        chunkLineBudget = 0;
        if (onProgress) onProgress(Math.min(99, Math.round((pos / len) * 100)));
        await new Promise((resolve) => setTimeout(resolve, 0));
      }
    }

    if (onProgress) onProgress(100);

    // Process Attacker IPs (those with >= 1 failed or suspicious event, sorted by threat score)
    const allIps = Array.from(ipMap.values()).map((entry) => {
      const topTargets = Array.from(entry.targets.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 4)
        .map(([name, count]) => ({ name, count }));

      const threatHits = entry.failedCount + entry.suspiciousCount;
      return {
        ip: entry.ip,
        totalCount: entry.totalCount,
        failedCount: entry.failedCount,
        suspiciousCount: entry.suspiciousCount,
        successCount: entry.successCount,
        threatHits,
        threatScore: entry.failedCount * 2 + entry.suspiciousCount,
        severity: computeSeverity(entry.failedCount, entry.suspiciousCount),
        topTargets,
        eventTypes: Array.from(entry.eventTypes),
        firstSeen: entry.firstSeen,
        lastSeen: entry.lastSeen
      };
    });

    const attackerIps = allIps
      .filter((ip) => ip.threatHits > 0)
      .sort((a, b) => b.threatScore - a.threatScore || b.totalCount - a.totalCount);

    const topTargets = Array.from(targetMap.values())
      .map((t) => ({
        target: t.target,
        failed: t.failed,
        suspicious: t.suspicious,
        total: t.total,
        uniqueIps: t.ips.size
      }))
      .sort((a, b) => b.total - a.total)
      .slice(0, 20);

    const timeline = Array.from(timelineMap.values())
      .sort((a, b) => a.sortValue - b.sortValue);

    const eventTypes = Array.from(eventTypeMap.entries())
      .map(([type, count]) => ({ type, count }))
      .sort((a, b) => b.count - a.count);

    // Peak hour by threats (failed + suspicious), fallback to total
    let peakHour = hourly[0];
    for (const h of hourly) {
      const hThreat = h.failed + h.suspicious;
      const peakThreat = peakHour.failed + peakHour.suspicious;
      if (hThreat > peakThreat || (hThreat === peakThreat && h.total > peakHour.total)) {
        peakHour = h;
      }
    }

    const combinedEvents = securityEvents.length > 0
      ? securityEvents.concat(allSampleEvents.slice(0, Math.max(0, maxStoredEvents - securityEvents.length)))
      : allSampleEvents;

    const elapsedMs = Math.round(performance.now() - startTime);

    return {
      format: activeFormat,
      detectedFormat,
      elapsedMs,
      totalLines,
      parsedLines,
      unparsedLines,
      failedLogins,
      suspiciousEvents,
      successfulEvents,
      uniqueIpCount: ipMap.size,
      attackerIpCount: attackerIps.length,
      peakHour,
      hourly,
      timeline,
      attackerIps,
      allIps: allIps.sort((a, b) => b.totalCount - a.totalCount),
      topTargets,
      eventTypes,
      events: combinedEvents,
      eventsTruncated: securityEvents.length >= maxStoredEvents
    };
  }

  global.SecurityLogParser = {
    detectLogFormat,
    parseAuthLine,
    parseApacheLine,
    analyzeLogAsync
  };
})(typeof window !== 'undefined' ? window : globalThis);
