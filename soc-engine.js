/**
 * SENTINEX — AI-Powered SOC Automation Engine
 * Correlates parsed log telemetry into MITRE ATT&CK detections, behavioral threat profiles,
 * natural-language SOC Q&A, containment playbooks, and automated incident reports.
 */
(function (global) {
  'use strict';

  function buildDetectionId(idx) {
    return `DET-${String(idx + 1).padStart(3, '0')}`;
  }

  function classifyIpBehavior(ipRow, format) {
    if (format === 'apache') {
      if (ipRow.suspiciousCount > ipRow.failedCount && ipRow.suspiciousCount >= 5) {
        return 'Vulnerability / Exploit Scanner';
      }
      if (ipRow.failedCount >= 10) {
        return 'Web Credential Stuffer';
      }
      return 'Suspicious HTTP Client';
    }
    if (ipRow.failedCount >= 20) return 'Automated SSH Brute-Forcer';
    if (ipRow.topTargets.length >= 4) return 'Account Enumeration Bot';
    return 'Auth Probe Source';
  }

  function computeRiskScore(analysis, detections) {
    if (!analysis || analysis.parsedLines === 0) return 0;
    const totalThreats = analysis.failedLogins + analysis.suspiciousEvents;
    const threatRatio = totalThreats / analysis.parsedLines;
    const critCount = detections.filter((d) => d.severity === 'critical').length;
    const highCount = detections.filter((d) => d.severity === 'high').length;

    const raw =
      Math.min(45, Math.round(threatRatio * 45)) +
      Math.min(30, critCount * 12 + highCount * 6) +
      Math.min(25, Math.round(Math.log10(Math.max(1, totalThreats)) * 10));
    return Math.max(0, Math.min(100, raw));
  }

  function determineKillChain(analysis, detections) {
    const ids = new Set(detections.map((d) => d.mitreId));
    if (ids.has('T1078')) return 'Initial Access / Possible Compromise';
    if (ids.has('T1190')) return 'Exploitation / Injection Probing';
    if (ids.has('T1110.001') || ids.has('T1110.003') || ids.has('T1110.004')) {
      return 'Credential Access (Brute Force)';
    }
    if (ids.has('T1595.002') || (analysis && analysis.suspiciousEvents > 0)) {
      return 'Reconnaissance & Enumeration';
    }
    return 'Baseline / Normal Operations';
  }

  /**
   * Correlate parsed log analysis into structured SOC detections and threat intelligence.
   */
  function analyzeThreats(analysis, context = {}) {
    if (!analysis) return null;

    const detections = [];
    const format = analysis.format;
    const totalThreats = analysis.failedLogins + analysis.suspiciousEvents;

    // 1. Brute-force / Credential Stuffing detections per top hostile IP
    for (const ipRow of analysis.attackerIps) {
      if (format === 'auth' && ipRow.failedCount >= 10) {
        detections.push({
          id: buildDetectionId(detections.length),
          title: `SSH Brute-Force Campaign from ${ipRow.ip}`,
          severity: ipRow.failedCount >= 25 ? 'critical' : 'high',
          confidence: ipRow.failedCount >= 25 ? 96 : 88,
          mitreId: 'T1110.001',
          mitreTactic: 'Credential Access',
          sourceIp: ipRow.ip,
          evidenceCount: ipRow.failedCount,
          targets: ipRow.topTargets.map((t) => t.name),
          summary: `${ipRow.failedCount} failed authentication attempts targeting ${ipRow.topTargets.slice(0, 3).map((t) => t.name).join(', ') || 'multiple accounts'} (${ipRow.firstSeen} – ${ipRow.lastSeen}).`,
          playbook: `Block ${ipRow.ip} at perimeter firewall (ufw deny from ${ipRow.ip}) and enforce SSH key-only auth.`,
          command: `sudo ufw deny from ${ipRow.ip} to any port 22`,
          status: 'open'
        });
      } else if (format === 'apache' && ipRow.failedCount >= 8) {
        detections.push({
          id: buildDetectionId(detections.length),
          title: `Web Auth Brute-Force / Credential Stuffing (${ipRow.ip})`,
          severity: ipRow.failedCount >= 20 ? 'critical' : 'high',
          confidence: 92,
          mitreId: 'T1110.004',
          mitreTactic: 'Credential Access',
          sourceIp: ipRow.ip,
          evidenceCount: ipRow.failedCount,
          targets: ipRow.topTargets.map((t) => t.name),
          summary: `${ipRow.failedCount} HTTP 401/403 authentication failures against ${ipRow.topTargets.slice(0, 3).map((t) => t.name).join(', ')}.`,
          playbook: `Rate-limit ${ipRow.ip} on WAF / reverse proxy and enable CAPTCHA/MFA on login routes.`,
          command: `iptables -A INPUT -s ${ipRow.ip} -p tcp --dport 443 -j DROP`,
          status: 'open'
        });
      }

      if (format === 'auth' && ipRow.topTargets.length >= 4 && ipRow.suspiciousCount >= 4) {
        detections.push({
          id: buildDetectionId(detections.length),
          title: `Username Enumeration / Password Spraying (${ipRow.ip})`,
          severity: 'high',
          confidence: 87,
          mitreId: 'T1110.003',
          mitreTactic: 'Credential Access',
          sourceIp: ipRow.ip,
          evidenceCount: ipRow.suspiciousCount,
          targets: ipRow.topTargets.map((t) => t.name),
          summary: `Probed ${ipRow.topTargets.length} distinct accounts (${ipRow.suspiciousCount} invalid-user events).`,
          playbook: `Disable password auth on sshd and restrict AllowUsers/AllowGroups.`,
          command: `sudo fail2ban-client set sshd banip ${ipRow.ip}`,
          status: 'open'
        });
      }
    }

    // 2. Web Exploit / Injection Probes & Automated Scanners
    const exploitEvents = analysis.events.filter((e) => e.eventType === 'Exploit / Injection Probe');
    if (exploitEvents.length > 0) {
      const exploitIps = [...new Set(exploitEvents.map((e) => e.ip).filter((x) => x !== '-'))];
      detections.push({
        id: buildDetectionId(detections.length),
        title: `Web Exploit & Injection Probing Detected (${exploitEvents.length} hits)`,
        severity: exploitEvents.length >= 10 ? 'critical' : 'high',
        confidence: 94,
        mitreId: 'T1190',
        mitreTactic: 'Initial Access',
        sourceIp: exploitIps.slice(0, 3).join(', '),
        evidenceCount: exploitEvents.length,
        targets: [...new Set(exploitEvents.map((e) => e.target))].slice(0, 4),
        summary: `Detected SQLi, XSS, path traversal, or sensitive file (.env/.git) probing from ${exploitIps.length} IP(s).`,
        playbook: `Enable OWASP CRS WAF ruleset, verify .env/.git are blocked at web server root, and block scanner IPs.`,
        command: exploitIps[0] ? `iptables -A INPUT -s ${exploitIps[0]} -j DROP` : 'Enable OWASP ModSecurity CRS',
        status: 'open'
      });
    }

    const scannerEvents = analysis.events.filter((e) => e.eventType === 'Automated Scanner');
    if (scannerEvents.length > 0) {
      const scanIps = [...new Set(scannerEvents.map((e) => e.ip).filter((x) => x !== '-'))];
      detections.push({
        id: buildDetectionId(detections.length),
        title: `Automated Vulnerability Scanner Activity`,
        severity: 'medium',
        confidence: 90,
        mitreId: 'T1595.002',
        mitreTactic: 'Reconnaissance',
        sourceIp: scanIps.slice(0, 3).join(', '),
        evidenceCount: scannerEvents.length,
        targets: [...new Set(scannerEvents.map((e) => e.target))].slice(0, 4),
        summary: `Observed scanner user-agents (sqlmap, Nikto, Nuclei, Hydra) across ${scannerEvents.length} requests.`,
        playbook: `Block automated scanner signatures at edge proxy/CDN and audit exposed endpoints.`,
        command: scanIps[0] ? `sudo ufw deny from ${scanIps[0]}` : 'Block scanner User-Agent headers',
        status: 'open'
      });
    }

    // 3. Post-failure successful login correlation (Auth logs)
    if (format === 'auth' && analysis.successfulEvents > 0) {
      const failedUsers = new Set(
        analysis.events.filter((e) => e.category === 'failed' && e.target !== '-').map((e) => e.target)
      );
      const riskySuccesses = analysis.events.filter(
        (e) => e.category === 'success' && failedUsers.has(e.target)
      );
      if (riskySuccesses.length > 0) {
        const users = [...new Set(riskySuccesses.map((e) => e.target))];
        detections.push({
          id: buildDetectionId(detections.length),
          title: `Successful Login on Previously Targeted Account(s)`,
          severity: 'high',
          confidence: 82,
          mitreId: 'T1078',
          mitreTactic: 'Initial Access',
          sourceIp: [...new Set(riskySuccesses.map((e) => e.ip))].join(', '),
          evidenceCount: riskySuccesses.length,
          targets: users,
          summary: `Account(s) ${users.join(', ')} experienced failed logins and also had ${riskySuccesses.length} accepted login(s). Verify legitimacy.`,
          playbook: `Confirm login source IPs with account owners and rotate SSH keys/passwords if unrecognized.`,
          command: `last -a | grep -E "${users.join('|')}"`,
          status: 'open'
        });
      }
    }

    // 4. Sudo failure detection
    const sudoFails = analysis.events.filter((e) => e.eventType === 'Sudo Auth Failure');
    if (sudoFails.length > 0) {
      detections.push({
        id: buildDetectionId(detections.length),
        title: `Sudo Privilege Escalation Authentication Failure`,
        severity: 'medium',
        confidence: 85,
        mitreId: 'T1548.003',
        mitreTactic: 'Privilege Escalation',
        sourceIp: 'localhost',
        evidenceCount: sudoFails.length,
        targets: [...new Set(sudoFails.map((e) => e.target))],
        summary: `${sudoFails.length} failed sudo privilege elevation attempt(s) recorded locally.`,
        playbook: `Review local TTY session activity and verify sudoers membership.`,
        command: `grep sudo /var/log/auth.log | tail -n 20`,
        status: 'open'
      });
    }

    // Sort detections by severity priority
    const sevRank = { critical: 4, high: 3, medium: 2, low: 1 };
    detections.sort((a, b) => (sevRank[b.severity] || 0) - (sevRank[a.severity] || 0) || b.evidenceCount - a.evidenceCount);

    const riskScore = computeRiskScore(analysis, detections);
    const killChain = determineKillChain(analysis, detections);
    const priority = riskScore >= 75 ? 'P1 — Critical' :
                     riskScore >= 50 ? 'P2 — High' :
                     riskScore >= 25 ? 'P3 — Medium' : 'P4 — Low';

    const ipProfiles = analysis.attackerIps.slice(0, 10).map((ip) => ({
      ...ip,
      classification: classifyIpBehavior(ip, format),
      sharePct: totalThreats > 0 ? Math.round((ip.threatHits / totalThreats) * 100) : 0
    }));

    const incidentId = context.incidentId || `INC-${new Date().getFullYear()}-${String((analysis.parsedLines * 17 + totalThreats * 31) % 9000 + 1000)}`;

    const recommendations = buildRecommendations(analysis, detections, ipProfiles);

    return {
      incidentId,
      generatedAt: new Date().toISOString(),
      analyst: context.analyst || 'SOC Analyst',
      fileName: context.fileName || 'collected-logs.log',
      riskScore,
      priority,
      killChain,
      totalThreats,
      detections,
      ipProfiles,
      recommendations
    };
  }

  function buildRecommendations(analysis, detections, ipProfiles) {
    const recs = [];
    const topIps = ipProfiles.slice(0, 3).map((p) => p.ip);
    if (topIps.length > 0) {
      recs.push({
        priority: 'Immediate',
        title: `Isolate Top Hostile Source IPs (${topIps.join(', ')})`,
        detail: `Apply perimeter firewall / WAF block rules for the top ${topIps.length} offending IP(s) accounting for the highest threat volume.`
      });
    }
    if (analysis.format === 'auth') {
      recs.push({
        priority: 'High',
        title: 'Harden SSH Daemon Authentication',
        detail: 'Disable password authentication (`PasswordAuthentication no`), enforce Ed25519 keys, and enable Fail2Ban rate-limiting.'
      });
    } else {
      recs.push({
        priority: 'High',
        title: 'Enforce WAF Rules & Rate Limiting on Auth Endpoints',
        detail: 'Enable OWASP ModSecurity CRS to block SQLi/XSS/.env probes and apply IP throttling on login endpoints.'
      });
    }
    if (detections.some((d) => d.mitreId === 'T1078')) {
      recs.push({
        priority: 'High',
        title: 'Audit Targeted Accounts with Accepted Logins',
        detail: 'Validate successful logins on accounts that also saw brute-force failures and rotate active credentials/tokens.'
      });
    }
    if (analysis.peakHour) {
      recs.push({
        priority: 'Follow-up',
        title: `Correlate Downstream Telemetry Around ${analysis.peakHour.label}`,
        detail: `Inspect host process creation, outbound network connections, and file integrity logs during peak window ${analysis.peakHour.label}.`
      });
    }
    return recs;
  }

  /**
   * Generate a complete Markdown incident report string from analysis + threat intel.
   */
  function generateIncidentReportMarkdown(analysis, intel) {
    if (!analysis || !intel) return '';
    const threatPct = analysis.parsedLines > 0
      ? ((intel.totalThreats / analysis.parsedLines) * 100).toFixed(1)
      : '0.0';

    const lines = [
      `# SOC Incident Report — ${intel.incidentId}`,
      ``,
      `- **Generated At**: ${intel.generatedAt}`,
      `- **Assigned Analyst**: ${intel.analyst}`,
      `- **Source Telemetry**: \`${intel.fileName}\` (${analysis.format.toUpperCase()})`,
      `- **Priority / Risk Score**: **${intel.priority}** (${intel.riskScore}/100)`,
      `- **Kill-Chain Assessment**: ${intel.killChain}`,
      ``,
      `## 1. Executive Summary`,
      `Automated analysis of **${analysis.parsedLines.toLocaleString()}** parsed log entries identified **${intel.totalThreats.toLocaleString()}** security threat events (**${threatPct}%** of traffic), comprising **${analysis.failedLogins.toLocaleString()}** authentication failures and **${analysis.suspiciousEvents.toLocaleString()}** suspicious probes across **${analysis.attackerIpCount}** hostile source IP(s).`,
      analysis.peakHour
        ? `Peak malicious activity occurred at **${analysis.peakHour.label}** with **${(analysis.peakHour.failed + analysis.peakHour.suspicious).toLocaleString()}** threat events.`
        : '',
      ``,
      `## 2. Correlated Detections (MITRE ATT&CK)`,
      `| ID | Severity | MITRE | Detection | Evidence | Status |`,
      `|---|---|---|---|---:|---|`,
      ...intel.detections.map((d) =>
        `| ${d.id} | ${d.severity.toUpperCase()} | ${d.mitreId} (${d.mitreTactic}) | ${d.title} | ${d.evidenceCount} | ${d.status.toUpperCase()} |`
      ),
      ``,
      `## 3. Indicators of Compromise (Top Hostile IPs)`,
      `| Source IP | Classification | Severity | Failed | Suspicious | Share | Targeted Assets |`,
      `|---|---|---|---:|---:|---:|---|`,
      ...intel.ipProfiles.map((ip) => {
        const tgts = ip.topTargets.slice(0, 3).map((t) => `${t.name} (${t.count})`).join(', ') || '-';
        return `| \`${ip.ip}\` | ${ip.classification} | ${ip.severity.toUpperCase()} | ${ip.failedCount} | ${ip.suspiciousCount} | ${ip.sharePct}% | ${tgts} |`;
      }),
      ``,
      `## 4. Recommended Containment & Remediation`,
      ...intel.recommendations.map((r, i) => `${i + 1}. **[${r.priority}] ${r.title}** — ${r.detail}`),
      ``,
      `### Suggested Containment Commands`,
      '```bash',
      ...intel.detections.slice(0, 5).map((d) => d.command),
      '```'
    ];
    return lines.filter((l) => l !== null && l !== undefined).join('\n');
  }

  /**
   * Plain-English explanations for MITRE ATT&CK IDs so answers read clearly for humans.
   */
  const MITRE_PLAIN_ENGLISH = {
    'T1110.001': 'Password Guessing (Brute Force) — Bots repeatedly trying common passwords against SSH accounts.',
    'T1110.003': 'Password Spraying / Username Probing — Attackers testing many different usernames to see which accounts exist.',
    'T1110.004': 'Credential Stuffing — Automated login bursts against web login endpoints.',
    'T1190': 'Exploit & Injection Probing — Attempts to exploit SQL injection, XSS, path traversal, or exposed config files.',
    'T1595.002': 'Automated Vulnerability Scanning — Recon tools (like Nikto, sqlmap, Nuclei) mapping weaknesses.',
    'T1078': 'Valid Account Risk — An account that faced brute-force attempts also recorded a successful login.',
    'T1548.003': 'Sudo Escalation Failure — Someone logged in locally entered an incorrect password while trying to run root commands.'
  };

  /**
   * Answer natural-language analyst queries in a clear, conversational ChatGPT/Gemini style
   * grounded strictly in the parsed telemetry and threat intelligence.
   */
  function answerAnalystQuery(question, analysis, intel) {
    if (!analysis || !intel) {
      return '### No Telemetry Loaded\nUpload or collect a log file first, and I will break down the threats, attackers, and next steps for you.';
    }
    const q = String(question || '').trim().toLowerCase();
    if (!q) {
      return '### How I Can Help\nAsk me anything about the current logs in plain English, for example:\n- **"Summarize this incident"**\n- **"Who are the top attackers?"**\n- **"Is my server compromised?"**\n- **"Explain the MITRE detections"**\n- **"How do I fix this?"**';
    }

    const totalThreats = intel.totalThreats;
    const threatPct = analysis.parsedLines > 0
      ? Math.round((totalThreats / analysis.parsedLines) * 100)
      : 0;

    // 1. Compromised / breach check
    if (/(compromis|breach|hacked|broke in|did they get in|success)/.test(q)) {
      const t1078 = intel.detections.find((d) => d.mitreId === 'T1078');
      if (t1078) {
        return [
          `### Potential Account Risk Detected`,
          `While most attempts failed (**${analysis.failedLogins.toLocaleString()}** blocked/rejected), there **was** a successful login on an account that attackers also targeted:`,
          `- **Affected Account(s):** \`${t1078.targets.join(', ')}\``,
          `- **Login Source IP(s):** \`${t1078.sourceIp}\``,
          `- **Why this matters:** Even if that login came from a legitimate admin IP, you should verify it immediately.`,
          ``,
          `**Recommended check:** Confirm whether \`${t1078.sourceIp}\` is a trusted internal/VPN IP, and rotate credentials if anything looks unfamiliar.`
        ].join('\n');
      }
      return [
        `### No Signs of Successful Intrusion`,
        `Good news — out of **${totalThreats.toLocaleString()}** hostile attempts, **zero** unauthorized logins succeeded in these logs.`,
        `- **Failed attempts:** ${analysis.failedLogins.toLocaleString()}`,
        `- **Legitimate accepted/2xx events:** ${analysis.successfulEvents.toLocaleString()}`,
        ``,
        `**Next step:** Block the top attacking IPs below so they cannot keep hammering your server.`
      ].join('\n');
    }

    // 2. Top Attackers
    if (/(top|who|attacker|ip|source|offender)/.test(q)) {
      if (intel.ipProfiles.length === 0) {
        return '### No Hostile IPs Found\nAll source IPs in this dataset appear normal with zero failed logins or suspicious probes.';
      }
      const top = intel.ipProfiles[0];
      const bullets = intel.ipProfiles.slice(0, 4).map((p, i) => {
        const targets = p.topTargets.slice(0, 3).map((t) => `\`${t.name}\``).join(', ') || 'multiple targets';
        return `${i + 1}. **\`${p.ip}\`** — **${p.threatHits.toLocaleString()}** threat hits (${p.sharePct}% share) • *${p.classification}* targeting ${targets}`;
      });
      return [
        `### Top Threat Actors (${analysis.attackerIpCount} total hostile IPs)`,
        `Your heaviest attacker is **\`${top.ip}\`**, responsible for **${top.sharePct}%** of all suspicious activity (${top.failedCount} failed logins, ${top.suspiciousCount} probes).`,
        ``,
        ...bullets,
        ``,
        `**Quick action:** Click any IP in the **Threat Actors** tab to inspect its exact log lines, or block \`${top.ip}\` at your firewall.`
      ].join('\n');
    }

    // 3. Peak Window / Timeline
    if (/(when|hour|peak|spike|time|timeline)/.test(q)) {
      if (!analysis.peakHour) return '### Timeline Unavailable\nNo hourly timestamps were parsed from this file.';
      const p = analysis.peakHour;
      const activeHours = analysis.hourly.filter((h) => (h.failed + h.suspicious) > 0)
        .sort((a, b) => (b.failed + b.suspicious) - (a.failed + a.suspicious))
        .slice(0, 3)
        .map((h) => `- **${h.label}** — **${(h.failed + h.suspicious).toLocaleString()}** threat events (${h.failed} failed, ${h.suspicious} suspicious)`);
      return [
        `### Attack Timing & Spike Window`,
        `The biggest attack surge happened at **${p.label}**, generating **${(p.failed + p.suspicious).toLocaleString()}** threat events out of **${p.total.toLocaleString()}** total logs in that hour.`,
        ``,
        `**Top 3 busiest attack hours:**`,
        ...activeHours,
        ``,
        `**Tip:** Click the **${p.label.slice(0, 2)}** bar in the **Hourly Activity** chart on Overview to filter the Event Stream to that exact hour.`
      ].join('\n');
    }

    // 4. Targeted Accounts / Endpoints
    if (/(target|user|account|endpoint|path|url|attacked)/.test(q)) {
      const topTargets = analysis.topTargets.slice(0, 5);
      if (topTargets.length === 0) {
        return '### No Specific Targets Recorded\nNo targeted usernames or URLs appeared in failed/suspicious events.';
      }
      const noun = analysis.format === 'apache' ? 'web endpoints' : 'user accounts';
      const bullets = topTargets.map((t, i) =>
        `${i + 1}. **\`${t.target}\`** — **${t.total.toLocaleString()}** hits from **${t.uniqueIps}** unique IP(s)`
      );
      return [
        `### Most Targeted ${analysis.format === 'apache' ? 'Endpoints' : 'Accounts'}`,
        `Attackers concentrated heavily on these ${noun}:`,
        ``,
        ...bullets,
        ``,
        analysis.format === 'apache'
          ? '**Why this matters:** Bots look for login pages (`/wp-login.php`, `/api/auth`) and leaked config files (`/.env`, `/.git`) to gain instant access.'
          : '**Why this matters:** Attackers routinely target privileged/default accounts (`root`, `postgres`, `admin`) first. Make sure password logins for `root` are disabled.'
      ].join('\n');
    }

    // 5. MITRE ATT&CK / Detections (Human-friendly grouped explanation!)
    if (/(mitre|technique|tactic|detect|rule|alert|explain)/.test(q)) {
      if (intel.detections.length === 0) {
        return '### All Clear\nNo MITRE ATT&CK detection rules were triggered on the current log dataset.';
      }
      const crit = intel.detections.filter((d) => d.severity === 'critical').length;
      const high = intel.detections.filter((d) => d.severity === 'high').length;
      const med = intel.detections.filter((d) => d.severity === 'medium').length;

      // Group detections by MITRE ID so we don't repeat 12 nearly identical lines!
      const grouped = new Map();
      for (const d of intel.detections) {
        if (!grouped.has(d.mitreId)) {
          grouped.set(d.mitreId, {
            id: d.mitreId,
            tactic: d.mitreTactic,
            count: 0,
            totalEvidence: 0,
            ips: []
          });
        }
        const g = grouped.get(d.mitreId);
        g.count++;
        g.totalEvidence += d.evidenceCount;
        if (d.sourceIp && g.ips.length < 3 && !g.ips.includes(d.sourceIp)) {
          g.ips.push(d.sourceIp);
        }
      }

      const summaryBullets = Array.from(grouped.values()).map((g) => {
        const plain = MITRE_PLAIN_ENGLISH[g.id] || g.tactic;
        const ipTxt = g.ips.length > 0 ? ` (e.g. \`${g.ips.join('`, `')}\`)` : '';
        return `- **${g.id} (${g.tactic})** — ${plain} Observed **${g.totalEvidence.toLocaleString()}** events across ${g.count} alert(s)${ipTxt}.`;
      });

      return [
        `### What Our Detection Engine Found (${intel.detections.length} Alerts)`,
        `Instead of reading raw alert codes, here is what is actually happening in plain English (**${crit} Critical**, **${high} High**, **${med} Medium**):`,
        ``,
        ...summaryBullets,
        ``,
        `**Next step:** Scroll through the **Automated Detections** cards on the left and click **Execute Playbook** on the critical ones to contain them.`
      ].join('\n');
    }

    // 6. Remediation / Fix / What should I do
    if (/(fix|remediat|block|contain|mitigat|do|action|recommend|help)/.test(q)) {
      const steps = intel.recommendations.map((r, i) =>
        `${i + 1}. **${r.title}** (*${r.priority}*) — ${r.detail}`
      );
      const topCmds = intel.detections.slice(0, 3).map((d) => `- \`${d.command}\``);
      return [
        `### Recommended Action Plan (${intel.priority})`,
        `Here is the prioritized checklist to stop this activity right now:`,
        ``,
        ...steps,
        ``,
        `**Copy-ready containment commands:**`,
        ...topCmds
      ].join('\n');
    }

    // 7. Default Executive Briefing (ChatGPT / Gemini style)
    const topActor = intel.ipProfiles[0];
    return [
      `### Incident Briefing — ${intel.incidentId}`,
      `Here is a quick human-readable summary of **\`${intel.fileName}\`**:`,
      `- **Overall Risk:** **${intel.priority}** (Risk Score **${intel.riskScore}/100**) — currently in the *${intel.killChain}* stage.`,
      `- **What happened:** Out of **${analysis.parsedLines.toLocaleString()}** log lines, **${totalThreats.toLocaleString()}** (**${threatPct}%**) were suspicious or failed attempts across **${analysis.attackerIpCount}** hostile IPs.`,
      analysis.peakHour
        ? `- **Peak Activity:** Spiked at **${analysis.peakHour.label}** with **${(analysis.peakHour.failed + analysis.peakHour.suspicious).toLocaleString()}** threat events.`
        : '',
      topActor
        ? `- **Biggest Offender:** \`${topActor.ip}\` (*${topActor.classification}*, **${topActor.sharePct}%** of all threat traffic).`
        : '',
      ``,
      `Ask me **"How do I fix this?"** or **"Explain the MITRE detections"** for deeper guidance, or open **Incident Reports** to export a full PDF/Markdown report.`
    ].filter(Boolean).join('\n');
  }

  global.SocAutomationEngine = {
    analyzeThreats,
    generateIncidentReportMarkdown,
    answerAnalystQuery
  };
})(typeof window !== 'undefined' ? window : globalThis);
