/**
 * SENTINEX — AI-Powered SOC & Security Log Analyzer Controller
 */
(function () {
  'use strict';

  const { analyzeLogAsync, detectLogFormat, parseAuthLine, parseApacheLine } = window.SecurityLogParser;
  const { HourlyChart, ThreatDonutChart } = window.SecurityLogCharts;
  const Auth = window.SentinelAuth;
  const SocEngine = window.SocAutomationEngine;

  const PAGE_SIZE = 50;

  const VIEW_TITLES = {
    overview: 'Security Overview',
    collector: 'Log Collector',
    analysis: 'AI Threat Analysis',
    actors: 'Threat Actors',
    events: 'Event Stream',
    reports: 'Incident Reports',
    diagnostics: 'Parser Diagnostics'
  };

  const state = {
    analysis: null,
    intel: null,
    rawBuffer: '',
    collectedSources: [],
    containedIds: new Set(),
    copilotMessages: [],
    liveStreamTimer: null,
    liveTick: 0,
    fileName: '',
    activeView: 'overview',
    chartMode: '24h',
    showNormalTraffic: true,
    showRawLogs: false,
    selectedIp: null,
    selectedHour: null,
    selectedTarget: null,
    actorSearch: '',
    categoryFilter: 'threats',
    searchQuery: '',
    page: 1,
    filteredEvents: []
  };

  const els = {
    authGate: document.getElementById('authGate'),
    workspace: document.getElementById('workspace'),
    tabSignIn: document.getElementById('tabSignIn'),
    tabRegister: document.getElementById('tabRegister'),
    authErrorBanner: document.getElementById('authErrorBanner'),
    loginForm: document.getElementById('loginForm'),
    loginUsername: document.getElementById('loginUsername'),
    loginPassword: document.getElementById('loginPassword'),
    toggleLoginPassBtn: document.getElementById('toggleLoginPassBtn'),
    rememberCheck: document.getElementById('rememberCheck'),
    fillAdminBtn: document.getElementById('fillAdminBtn'),
    fillAnalystBtn: document.getElementById('fillAnalystBtn'),
    registerForm: document.getElementById('registerForm'),
    regUsername: document.getElementById('regUsername'),
    regRole: document.getElementById('regRole'),
    regPassword: document.getElementById('regPassword'),
    sessionUserName: document.getElementById('sessionUserName'),
    sessionUserRole: document.getElementById('sessionUserRole'),
    logoutBtn: document.getElementById('logoutBtn'),

    fileInput: document.getElementById('fileInput'),
    uploadTriggerBtn: document.getElementById('uploadTriggerBtn'),
    dropOverlay: document.getElementById('dropOverlay'),
    navItems: document.querySelectorAll('.nav-item[data-view]'),
    viewPanes: {
      overview: document.getElementById('view-overview'),
      collector: document.getElementById('view-collector'),
      analysis: document.getElementById('view-analysis'),
      actors: document.getElementById('view-actors'),
      events: document.getElementById('view-events'),
      reports: document.getElementById('view-reports'),
      diagnostics: document.getElementById('view-diagnostics')
    },
    viewTitle: document.getElementById('viewTitle'),
    navAlertsCount: document.getElementById('navAlertsCount'),
    navActorsCount: document.getElementById('navActorsCount'),
    navEventsCount: document.getElementById('navEventsCount'),

    loadAuthSampleBtn: document.getElementById('loadAuthSampleBtn'),
    loadApacheSampleBtn: document.getElementById('loadApacheSampleBtn'),
    formatSelect: document.getElementById('formatSelect'),
    exportCsvBtn: document.getElementById('exportCsvBtn'),
    exportJsonBtn: document.getElementById('exportJsonBtn'),

    progressBarWrap: document.getElementById('progressBarWrap'),
    progressLabel: document.getElementById('progressLabel'),
    progressPct: document.getElementById('progressPct'),
    progressFill: document.getElementById('progressFill'),

    detectedFormatBadge: document.getElementById('detectedFormatBadge'),
    fileNameDisplay: document.getElementById('fileNameDisplay'),
    fileStatsDisplay: document.getElementById('fileStatsDisplay'),
    riskPostureBadge: document.getElementById('riskPostureBadge'),
    insightSummaryText: document.getElementById('insightSummaryText'),

    kpiTotalLines: document.getElementById('kpiTotalLines'),
    kpiParsedSub: document.getElementById('kpiParsedSub'),
    kpiFailedLabel: document.getElementById('kpiFailedLabel'),
    kpiFailedCount: document.getElementById('kpiFailedCount'),
    kpiFailedSub: document.getElementById('kpiFailedSub'),
    kpiSuspiciousCount: document.getElementById('kpiSuspiciousCount'),
    kpiSuccessSub: document.getElementById('kpiSuccessSub'),
    kpiAttackerIps: document.getElementById('kpiAttackerIps'),
    kpiUniqueIps: document.getElementById('kpiUniqueIps'),
    kpiPeakHour: document.getElementById('kpiPeakHour'),
    kpiPeakSub: document.getElementById('kpiPeakSub'),

    hourlyCanvas: document.getElementById('hourlyCanvas'),
    chartTooltip: document.getElementById('chartTooltip'),
    mode24hBtn: document.getElementById('mode24hBtn'),
    modeTimelineBtn: document.getElementById('modeTimelineBtn'),
    showNormalToggle: document.getElementById('showNormalToggle'),
    donutCanvas: document.getElementById('donutCanvas'),
    donutLegend: document.getElementById('donutLegend'),

    overviewAttackerBody: document.getElementById('overviewAttackerBody'),
    actorSearchInput: document.getElementById('actorSearchInput'),
    attackerCountPill: document.getElementById('attackerCountPill'),
    attackerTableBody: document.getElementById('attackerTableBody'),

    targetsHeading: document.getElementById('targetsHeading'),
    targetsSub: document.getElementById('targetsSub'),
    targetsCountPill: document.getElementById('targetsCountPill'),
    targetsBarList: document.getElementById('targetsBarList'),
    eventTypeList: document.getElementById('eventTypeList'),

    eventsSummaryText: document.getElementById('eventsSummaryText'),
    searchInput: document.getElementById('searchInput'),
    categoryFilter: document.getElementById('categoryFilter'),
    showRawToggle: document.getElementById('showRawToggle'),
    resetFiltersBtn: document.getElementById('resetFiltersBtn'),
    activeFilterChips: document.getElementById('activeFilterChips'),
    eventTargetCol: document.getElementById('eventTargetCol'),
    eventsTableBody: document.getElementById('eventsTableBody'),
    pageInfo: document.getElementById('pageInfo'),
    prevPageBtn: document.getElementById('prevPageBtn'),
    nextPageBtn: document.getElementById('nextPageBtn'),

    runSelfTestBtn: document.getElementById('runSelfTestBtn'),
    selfTestSummary: document.getElementById('selfTestSummary'),
    selfTestOutput: document.getElementById('selfTestOutput'),

    // Collector, AI Analysis & Reports
    toggleLiveStreamBtn: document.getElementById('toggleLiveStreamBtn'),
    appendFileBtn: document.getElementById('appendFileBtn'),
    appendFileInput: document.getElementById('appendFileInput'),
    pasteLogInput: document.getElementById('pasteLogInput'),
    ingestAppendBtn: document.getElementById('ingestAppendBtn'),
    ingestReplaceBtn: document.getElementById('ingestReplaceBtn'),
    liveStreamStatus: document.getElementById('liveStreamStatus'),
    collectorTotalLines: document.getElementById('collectorTotalLines'),
    collectorSourcesBody: document.getElementById('collectorSourcesBody'),

    aiRiskScore: document.getElementById('aiRiskScore'),
    aiPrioritySub: document.getElementById('aiPrioritySub'),
    aiKillChain: document.getElementById('aiKillChain'),
    aiDetectionsCount: document.getElementById('aiDetectionsCount'),
    aiContainedSub: document.getElementById('aiContainedSub'),
    aiTopBehavior: document.getElementById('aiTopBehavior'),
    aiTopActorSub: document.getElementById('aiTopActorSub'),
    detectionsList: document.getElementById('detectionsList'),
    copilotMessages: document.getElementById('copilotMessages'),
    copilotForm: document.getElementById('copilotForm'),
    copilotInput: document.getElementById('copilotInput'),

    reportHeading: document.getElementById('reportHeading'),
    reportSub: document.getElementById('reportSub'),
    reportDocument: document.getElementById('reportDocument'),
    copyReportBtn: document.getElementById('copyReportBtn'),
    downloadReportMdBtn: document.getElementById('downloadReportMdBtn'),
    printReportBtn: document.getElementById('printReportBtn')
  };

  function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  const hourlyChart = new HourlyChart(els.hourlyCanvas, els.chartTooltip, (barData) => {
    if (state.chartMode !== '24h') return;
    state.selectedHour = state.selectedHour === barData.hour ? null : barData.hour;
    state.page = 1;
    updateChart();
    applyEventFilters();
    if (state.selectedHour !== null) {
      switchView('events');
    }
  });

  const donutChart = new ThreatDonutChart(els.donutCanvas);

  function switchView(viewName) {
    if (!els.viewPanes[viewName]) return;
    state.activeView = viewName;
    els.viewTitle.textContent = VIEW_TITLES[viewName] || 'Security Overview';

    els.navItems.forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-view') === viewName);
    });

    Object.entries(els.viewPanes).forEach(([key, pane]) => {
      pane.hidden = key !== viewName;
    });

    if (viewName === 'overview' && state.analysis) {
      requestAnimationFrame(() => {
        updateChart();
        donutChart.render();
      });
    }
  }

  function updateSampleButtons(activeName) {
    els.loadAuthSampleBtn.classList.toggle('active', activeName === 'sample-auth.log');
    els.loadApacheSampleBtn.classList.toggle('active', activeName === 'sample-apache.log');
  }

  async function processLogText(text, fileName, forcedFormat, options = {}) {
    if (forcedFormat) {
      els.formatSelect.value = forcedFormat;
    }

    const append = Boolean(options.append);
    const silent = Boolean(options.silent);
    const sourceMethod = options.method || 'Upload';

    const combinedText = append && state.rawBuffer
      ? `${state.rawBuffer.trimEnd()}\n${text}`
      : text;

    if (!silent) {
      els.progressBarWrap.hidden = false;
      els.progressLabel.textContent = `Parsing ${fileName}...`;
      els.progressPct.textContent = '0%';
      els.progressFill.style.width = '0%';
    }

    try {
      const result = await analyzeLogAsync(combinedText, {
        format: els.formatSelect.value,
        onProgress: (pct) => {
          if (!silent) {
            els.progressPct.textContent = `${pct}%`;
            els.progressFill.style.width = `${pct}%`;
          }
        }
      });

      const incomingLines = text.split(/\r?\n/).filter((l) => l.trim()).length;
      if (!append) {
        state.collectedSources = [];
        state.containedIds = new Set();
        state.copilotMessages = [];
      }

      if (sourceMethod === 'Live Stream') {
        const existingLive = state.collectedSources.find((s) => s.method === 'Live Stream');
        if (existingLive) {
          existingLive.lines += incomingLines;
          existingLive.time = new Date().toLocaleTimeString();
        } else {
          state.collectedSources.push({ name: fileName, method: sourceMethod, lines: incomingLines, time: new Date().toLocaleTimeString() });
        }
      } else {
        state.collectedSources.push({ name: fileName, method: sourceMethod, lines: incomingLines, time: new Date().toLocaleTimeString() });
      }

      state.rawBuffer = combinedText;
      state.analysis = result;
      state.fileName = state.collectedSources.length > 1
        ? `${state.collectedSources[0].name} (+${state.collectedSources.length - 1} sources)`
        : fileName;

      const session = Auth.getSession();
      state.intel = SocEngine.analyzeThreats(result, {
        fileName: state.fileName,
        analyst: session ? `${session.username} (${session.role})` : 'SOC Analyst'
      });
      for (const det of state.intel.detections) {
        if (state.containedIds.has(det.id)) det.status = 'contained';
      }

      if (!append) {
        state.selectedIp = null;
        state.selectedHour = null;
        state.selectedTarget = null;
        state.actorSearch = '';
        state.searchQuery = '';
        state.categoryFilter = 'threats';
        state.page = 1;
        els.actorSearchInput.value = '';
        els.searchInput.value = '';
        els.categoryFilter.value = 'threats';
      }

      els.progressBarWrap.hidden = true;
      updateSampleButtons(fileName);
      renderAll();
    } catch (err) {
      els.progressBarWrap.hidden = true;
      alert(`Failed to parse log: ${err && err.message ? err.message : err}`);
    }
  }

  function handleFile(file, append) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      processLogText(String(reader.result || ''), file.name, null, {
        append: Boolean(append),
        method: append ? 'Appended File' : 'File Upload'
      });
    };
    reader.onerror = () => {
      alert('Could not read the selected file.');
    };
    reader.readAsText(file);
  }

  function renderExecutiveSummary(a) {
    const totalThreats = a.failedLogins + a.suspiciousEvents;
    const threatRatio = a.parsedLines > 0 ? totalThreats / a.parsedLines : 0;

    let posture = 'low';
    let postureLabel = 'Low Risk';
    if (totalThreats >= 100 || threatRatio >= 0.4) {
      posture = 'critical';
      postureLabel = 'Critical Risk';
    } else if (totalThreats >= 30 || threatRatio >= 0.15) {
      posture = 'high';
      postureLabel = 'High Risk';
    } else if (totalThreats >= 5) {
      posture = 'medium';
      postureLabel = 'Elevated Risk';
    }

    els.riskPostureBadge.className = `status-pill status-${posture}`;
    els.riskPostureBadge.innerHTML = `<span class="dot"></span><span>${postureLabel}</span>`;

    if (totalThreats === 0) {
      els.insightSummaryText.innerHTML =
        `Parsed <strong>${a.parsedLines.toLocaleString()}</strong> events with zero failed logins or exploit probes detected.`;
      return;
    }

    const topIp = a.attackerIps[0];
    const topIpShare = topIp && totalThreats > 0
      ? Math.round((topIp.threatHits / totalThreats) * 100)
      : 0;
    const topTargets = topIp && topIp.topTargets.length > 0
      ? topIp.topTargets.slice(0, 3).map((t) => escapeHtml(t.name)).join(', ')
      : 'multiple targets';
    const peakLabel = a.peakHour ? a.peakHour.label : '--:--';
    const peakCount = a.peakHour ? (a.peakHour.failed + a.peakHour.suspicious) : 0;

    els.insightSummaryText.innerHTML =
      `<strong>${totalThreats.toLocaleString()}</strong> threat events (${Math.round(threatRatio * 100)}% of traffic) peaking at <strong>${peakLabel}</strong> (${peakCount.toLocaleString()} threats). ` +
      (topIp
        ? `Primary source <code>${escapeHtml(topIp.ip)}</code> accounts for <strong>${topIpShare}%</strong> of hostile traffic targeting <code>${topTargets}</code>.`
        : '');
  }

  function renderDonut(a) {
    const normal = Math.max(0, a.parsedLines - a.failedLogins - a.suspiciousEvents);
    donutChart.setData({
      failed: a.failedLogins,
      suspicious: a.suspiciousEvents,
      normal
    });

    const total = Math.max(1, a.parsedLines);
    const items = [
      { label: 'Failed Logins', val: a.failedLogins, dot: 'dot-red' },
      { label: 'Suspicious', val: a.suspiciousEvents, dot: 'dot-amber' },
      { label: 'Normal', val: normal, dot: 'dot-muted' }
    ];

    els.donutLegend.innerHTML = items.map((item) => {
      const pct = ((item.val / total) * 100).toFixed(1);
      return `
        <div class="donut-row">
          <span class="donut-row-left"><span class="dot ${item.dot}"></span>${item.label}</span>
          <span class="donut-row-right">${item.val.toLocaleString()} <span class="muted">(${pct}%)</span></span>
        </div>
      `;
    }).join('');
  }

  function renderAll() {
    const a = state.analysis;
    if (!a) return;

    els.exportCsvBtn.disabled = false;
    els.exportJsonBtn.disabled = false;

    els.detectedFormatBadge.textContent = a.format === 'apache' ? 'APACHE / HTTP' : 'AUTH / SSH';
    els.fileNameDisplay.textContent = state.fileName;
    els.fileStatsDisplay.textContent = `${a.parsedLines.toLocaleString()} lines • ${a.elapsedMs}ms`;

    els.navAlertsCount.textContent = state.intel ? state.intel.detections.length.toLocaleString() : '0';
    els.navActorsCount.textContent = a.attackerIpCount.toLocaleString();
    els.navEventsCount.textContent = (a.failedLogins + a.suspiciousEvents).toLocaleString();

    renderExecutiveSummary(a);

    els.kpiTotalLines.textContent = a.totalLines.toLocaleString();
    els.kpiParsedSub.textContent = a.unparsedLines > 0
      ? `${a.parsedLines.toLocaleString()} parsed (${a.unparsedLines} skipped)`
      : `${a.parsedLines.toLocaleString()} parsed (100% match)`;

    els.kpiFailedLabel.textContent = a.format === 'apache' ? 'Failed Auth (401/403)' : 'Failed Logins';
    els.kpiFailedCount.textContent = a.failedLogins.toLocaleString();
    const failPct = a.parsedLines > 0 ? ((a.failedLogins / a.parsedLines) * 100).toFixed(1) : '0.0';
    els.kpiFailedSub.textContent = `${failPct}% of parsed lines`;

    els.kpiSuspiciousCount.textContent = a.suspiciousEvents.toLocaleString();
    els.kpiSuccessSub.textContent = a.format === 'apache'
      ? `${a.successfulEvents.toLocaleString()} 2xx responses`
      : `${a.successfulEvents.toLocaleString()} accepted logins`;

    els.kpiAttackerIps.textContent = a.attackerIpCount.toLocaleString();
    els.kpiUniqueIps.textContent = `of ${a.uniqueIpCount.toLocaleString()} unique IPs`;

    if (a.peakHour) {
      els.kpiPeakHour.textContent = a.peakHour.label;
      const peakThreats = a.peakHour.failed + a.peakHour.suspicious;
      els.kpiPeakSub.textContent = `${peakThreats.toLocaleString()} threats (${a.peakHour.total.toLocaleString()} total)`;
    }

    updateChart();
    renderDonut(a);
    renderAttackersTables();
    renderTargetsAndTypes();
    applyEventFilters();
    renderCollector();
    renderThreatAnalysis();
    renderIncidentReport();
  }

  function renderCollector() {
    if (!els.collectorSourcesBody) return;
    const total = state.collectedSources.reduce((acc, s) => acc + s.lines, 0);
    els.collectorTotalLines.textContent = `${total.toLocaleString()} lines buffered`;
    if (state.collectedSources.length === 0) {
      els.collectorSourcesBody.innerHTML = '<tr><td colspan="4" class="muted">No sources collected yet.</td></tr>';
      return;
    }
    els.collectorSourcesBody.innerHTML = state.collectedSources.map((s) => `
      <tr>
        <td class="mono">${escapeHtml(s.name)}</td>
        <td><span class="det-id">${escapeHtml(s.method)}</span></td>
        <td class="num">${s.lines.toLocaleString()}</td>
        <td class="mono muted nowrap">${escapeHtml(s.time)}</td>
      </tr>
    `).join('');
  }

  function renderThreatAnalysis() {
    const intel = state.intel;
    if (!intel) return;

    els.aiRiskScore.textContent = `${intel.riskScore} / 100`;
    els.aiPrioritySub.textContent = intel.priority;
    els.aiKillChain.textContent = intel.killChain;
    els.aiDetectionsCount.textContent = intel.detections.length.toLocaleString();
    const containedCount = intel.detections.filter((d) => d.status === 'contained').length;
    els.aiContainedSub.textContent = `${containedCount} contained via playbook`;

    const topProf = intel.ipProfiles[0];
    els.aiTopBehavior.textContent = topProf ? topProf.classification : 'Baseline';
    els.aiTopActorSub.textContent = topProf ? `${topProf.ip} (${topProf.sharePct}% share)` : 'No hostile actors';

    if (intel.detections.length === 0) {
      els.detectionsList.innerHTML = '<div class="muted">No automated security detections triggered on this dataset.</div>';
    } else {
      els.detectionsList.innerHTML = intel.detections.map((d) => {
        const isContained = d.status === 'contained';
        return `
          <div class="detection-card ${isContained ? 'is-contained' : ''}">
            <div class="detection-top">
              <div class="detection-title-wrap">
                <span class="det-id">${escapeHtml(d.id)}</span>
                <span class="sev-tag sev-${escapeHtml(d.severity)}">${escapeHtml(d.severity)}</span>
                <span class="mitre-tag">${escapeHtml(d.mitreId)} • ${escapeHtml(d.mitreTactic)}</span>
              </div>
              <span class="mono muted">${d.confidence}% conf.</span>
            </div>
            <div class="detection-title">${escapeHtml(d.title)}</div>
            <div class="detection-summary">${escapeHtml(d.summary)}</div>
            <div class="detection-actions">
              <code class="cmd-snippet">${escapeHtml(d.command)}</code>
              <button type="button" class="btn ${isContained ? 'btn-secondary' : 'btn-primary'} btn-sm playbook-btn" data-det-id="${escapeHtml(d.id)}" ${isContained ? 'disabled' : ''}>
                ${isContained ? 'Contained ✓' : 'Execute Playbook'}
              </button>
            </div>
          </div>
        `;
      }).join('');
    }

    if (state.copilotMessages.length === 0) {
      state.copilotMessages.push({
        role: 'ai',
        text: SocEngine.answerAnalystQuery('summarize', state.analysis, intel)
      });
    }
    renderCopilotMessages();
  }

  function formatInlineMarkdown(raw) {
    let s = escapeHtml(raw);
    s = s.replace(/`([^`]+)`/g, '<code>$1</code>');
    s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/\*([^*]+)\*/g, '<em>$1</em>');
    return s;
  }

  function formatCopilotMarkdown(text) {
    const lines = String(text || '').split(/\r?\n/);
    const out = [];
    let listType = null;

    const closeList = () => {
      if (listType) {
        out.push(`</${listType}>`);
        listType = null;
      }
    };

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) {
        closeList();
        continue;
      }
      if (line.startsWith('### ')) {
        closeList();
        out.push(`<h4>${formatInlineMarkdown(line.slice(4))}</h4>`);
      } else if (/^[-•]\s+/.test(line)) {
        if (listType !== 'ul') {
          closeList();
          listType = 'ul';
          out.push('<ul>');
        }
        out.push(`<li>${formatInlineMarkdown(line.replace(/^[-•]\s+/, ''))}</li>`);
      } else if (/^\d+\.\s+/.test(line)) {
        if (listType !== 'ol') {
          closeList();
          listType = 'ol';
          out.push('<ol>');
        }
        out.push(`<li>${formatInlineMarkdown(line.replace(/^\d+\.\s+/, ''))}</li>`);
      } else {
        closeList();
        out.push(`<p>${formatInlineMarkdown(line)}</p>`);
      }
    }
    closeList();
    return out.join('');
  }

  function renderCopilotMessages() {
    if (!els.copilotMessages) return;
    els.copilotMessages.innerHTML = state.copilotMessages.map((m) => `
      <div class="msg-bubble ${m.role === 'user' ? 'msg-user' : 'msg-ai'}">
        <div class="msg-role">${m.role === 'user' ? 'ANALYST' : 'SOC AI COPILOT'}</div>
        <div class="msg-body">${m.role === 'user' ? escapeHtml(m.text) : formatCopilotMarkdown(m.text)}</div>
      </div>
    `).join('');
    els.copilotMessages.scrollTop = els.copilotMessages.scrollHeight;
  }

  function renderIncidentReport() {
    const a = state.analysis;
    const intel = state.intel;
    if (!a || !intel || !els.reportDocument) return;

    els.reportHeading.textContent = `Incident Report — ${intel.incidentId}`;
    els.reportSub.textContent = `Auto-generated ${new Date(intel.generatedAt).toLocaleString()} • Assigned to ${intel.analyst}`;

    const threatPct = a.parsedLines > 0 ? ((intel.totalThreats / a.parsedLines) * 100).toFixed(1) : '0.0';
    const peakTxt = a.peakHour ? `${a.peakHour.label} (${a.peakHour.failed + a.peakHour.suspicious} threats)` : 'N/A';

    els.reportDocument.innerHTML = `
      <div class="report-banner">
        <div>
          <div class="report-id">${escapeHtml(intel.incidentId)} • AUTO-GENERATED SOC REPORT</div>
          <h3>Security Incident Assessment — ${escapeHtml(intel.fileName)}</h3>
        </div>
        <span class="status-pill status-${intel.riskScore >= 75 ? 'critical' : intel.riskScore >= 50 ? 'high' : intel.riskScore >= 25 ? 'medium' : 'low'}">
          <span class="dot"></span>
          <span>${escapeHtml(intel.priority)} (${intel.riskScore}/100)</span>
        </span>
      </div>

      <div class="report-meta-grid">
        <div class="report-meta-item"><span>Assigned Analyst</span><strong>${escapeHtml(intel.analyst)}</strong></div>
        <div class="report-meta-item"><span>Telemetry Schema</span><strong>${a.format.toUpperCase()} (${a.parsedLines.toLocaleString()} lines)</strong></div>
        <div class="report-meta-item"><span>Kill-Chain Stage</span><strong>${escapeHtml(intel.killChain)}</strong></div>
        <div class="report-meta-item"><span>Peak Attack Window</span><strong>${escapeHtml(peakTxt)}</strong></div>
      </div>

      <div class="report-section">
        <h4>1. Executive Summary</h4>
        <p>Automated SOC correlation analyzed <strong>${a.parsedLines.toLocaleString()}</strong> log events and flagged <strong>${intel.totalThreats.toLocaleString()}</strong> malicious or suspicious events (<strong>${threatPct}%</strong> of observed traffic), consisting of <strong>${a.failedLogins.toLocaleString()}</strong> failed authentication attempts and <strong>${a.suspiciousEvents.toLocaleString()}</strong> suspicious probes across <strong>${a.attackerIpCount}</strong> hostile source IP(s).</p>
      </div>

      <div class="report-section">
        <h4>2. Correlated MITRE ATT&amp;CK Detections (${intel.detections.length})</h4>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr><th>ID</th><th>Severity</th><th>MITRE</th><th>Detection</th><th class="num">Evidence</th><th>Status</th></tr>
            </thead>
            <tbody>
              ${intel.detections.length === 0
                ? '<tr><td colspan="6" class="muted">No automated detections triggered.</td></tr>'
                : intel.detections.map((d) => `
                  <tr>
                    <td class="mono">${escapeHtml(d.id)}</td>
                    <td><span class="sev-tag sev-${escapeHtml(d.severity)}">${escapeHtml(d.severity)}</span></td>
                    <td class="mono">${escapeHtml(d.mitreId)}</td>
                    <td>${escapeHtml(d.title)}</td>
                    <td class="num">${d.evidenceCount.toLocaleString()}</td>
                    <td class="mono">${escapeHtml(d.status.toUpperCase())}</td>
                  </tr>
                `).join('')}
            </tbody>
          </table>
        </div>
      </div>

      <div class="report-section">
        <h4>3. Indicators of Compromise (Top Hostile IPs)</h4>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr><th>IP Address</th><th>Classification</th><th>Severity</th><th class="num">Failed</th><th class="num">Susp.</th><th class="num">Share</th><th>Targeted Assets</th></tr>
            </thead>
            <tbody>
              ${intel.ipProfiles.length === 0
                ? '<tr><td colspan="7" class="muted">No hostile IPs recorded.</td></tr>'
                : intel.ipProfiles.map((ip) => `
                  <tr>
                    <td class="mono">${escapeHtml(ip.ip)}</td>
                    <td>${escapeHtml(ip.classification)}</td>
                    <td><span class="sev-tag sev-${escapeHtml(ip.severity)}">${escapeHtml(ip.severity)}</span></td>
                    <td class="num">${ip.failedCount.toLocaleString()}</td>
                    <td class="num">${ip.suspiciousCount.toLocaleString()}</td>
                    <td class="num">${ip.sharePct}%</td>
                    <td class="mono muted">${ip.topTargets.slice(0, 3).map((t) => `${escapeHtml(t.name)} (${t.count})`).join(', ') || '—'}</td>
                  </tr>
                `).join('')}
            </tbody>
          </table>
        </div>
      </div>

      <div class="report-section">
        <h4>4. Automated Containment &amp; Remediation Plan</h4>
        <ol class="rec-list">
          ${intel.recommendations.map((r) => `<li><strong>[${escapeHtml(r.priority)}] ${escapeHtml(r.title)}:</strong> ${escapeHtml(r.detail)}</li>`).join('')}
        </ol>
      </div>
    `;
  }

  function updateChart() {
    if (!state.analysis) return;
    hourlyChart.setData(
      state.analysis.hourly,
      state.analysis.timeline,
      state.chartMode,
      state.showNormalTraffic,
      state.selectedHour
    );
  }

  function renderAttackersTables() {
    const a = state.analysis;
    if (!a) return;

    const allAttackers = a.attackerIps;
    const maxThreatHits = allAttackers.length > 0 ? Math.max(1, allAttackers[0].threatHits) : 1;

    // 1. Compact Overview Table (top 6)
    const overviewRows = allAttackers.slice(0, 6);
    if (overviewRows.length === 0) {
      els.overviewAttackerBody.innerHTML =
        '<tr><td colspan="6" class="muted">No hostile source IPs detected.</td></tr>';
    } else {
      els.overviewAttackerBody.innerHTML = overviewRows.map((row) => {
        const volPct = Math.max(6, Math.round((row.threatHits / maxThreatHits) * 100));
        const targetsText = row.topTargets.length > 0
          ? row.topTargets.slice(0, 3).map((t) => `${escapeHtml(t.name)} (${t.count})`).join(', ')
          : '—';
        return `
          <tr class="clickable-row" data-ip="${escapeHtml(row.ip)}">
            <td><button type="button" class="ip-link" data-ip="${escapeHtml(row.ip)}">${escapeHtml(row.ip)}</button></td>
            <td><span class="sev-tag sev-${escapeHtml(row.severity)}">${escapeHtml(row.severity)}</span></td>
            <td><div class="vol-track"><div class="vol-fill" style="width:${volPct}%"></div></div></td>
            <td class="num">${row.failedCount.toLocaleString()}</td>
            <td class="num">${row.suspiciousCount.toLocaleString()}</td>
            <td class="mono muted">${targetsText}</td>
          </tr>
        `;
      }).join('');
    }

    // 2. Full Threat Actors View Table
    const q = state.actorSearch.trim().toLowerCase();
    const filteredActors = q
      ? allAttackers.filter((r) =>
          r.ip.toLowerCase().includes(q) ||
          r.topTargets.some((t) => t.name.toLowerCase().includes(q))
        )
      : allAttackers;

    els.attackerCountPill.textContent = `${filteredActors.length} IPs`;

    if (filteredActors.length === 0) {
      els.attackerTableBody.innerHTML =
        '<tr><td colspan="10" class="muted">No matching threat actors found.</td></tr>';
      return;
    }

    els.attackerTableBody.innerHTML = filteredActors.map((row) => {
      const isSelected = state.selectedIp === row.ip;
      const volPct = Math.max(6, Math.round((row.threatHits / maxThreatHits) * 100));
      const targetsText = row.topTargets.length > 0
        ? row.topTargets.map((t) => `${escapeHtml(t.name)} (${t.count})`).join(', ')
        : '—';
      return `
        <tr class="clickable-row ${isSelected ? 'selected-row' : ''}" data-ip="${escapeHtml(row.ip)}">
          <td><button type="button" class="ip-link" data-ip="${escapeHtml(row.ip)}">${escapeHtml(row.ip)}</button></td>
          <td><span class="sev-tag sev-${escapeHtml(row.severity)}">${escapeHtml(row.severity)}</span></td>
          <td><div class="vol-track"><div class="vol-fill" style="width:${volPct}%"></div></div></td>
          <td class="num">${row.failedCount.toLocaleString()}</td>
          <td class="num">${row.suspiciousCount.toLocaleString()}</td>
          <td class="num">${row.totalCount.toLocaleString()}</td>
          <td class="mono muted">${targetsText}</td>
          <td class="mono muted nowrap">${escapeHtml(row.firstSeen)}</td>
          <td class="mono muted nowrap">${escapeHtml(row.lastSeen)}</td>
          <td><button type="button" class="btn btn-ghost btn-sm inspect-ip-btn" data-ip="${escapeHtml(row.ip)}">Inspect</button></td>
        </tr>
      `;
    }).join('');
  }

  function renderTargetsAndTypes() {
    const a = state.analysis;
    const isApache = a.format === 'apache';
    els.targetsHeading.textContent = isApache ? 'Top Targeted Endpoints' : 'Top Targeted Usernames';
    els.targetsSub.textContent = 'Click a target to isolate matching events';
    els.eventTargetCol.textContent = isApache ? 'Endpoint' : 'Username';

    const targets = a.topTargets.slice(0, 6);
    els.targetsCountPill.textContent = `${a.topTargets.length} targets`;

    if (targets.length === 0) {
      els.targetsBarList.innerHTML = '<div class="muted">No targeted accounts or paths recorded.</div>';
    } else {
      const maxTotal = Math.max(1, targets[0].total);
      els.targetsBarList.innerHTML = targets.map((t) => {
        const pct = Math.max(4, Math.round((t.total / maxTotal) * 100));
        return `
          <div class="bar-item" data-target="${escapeHtml(t.target)}" title="Filter events targeting ${escapeHtml(t.target)}">
            <div class="bar-item-top">
              <span class="bar-item-name">${escapeHtml(t.target)}</span>
              <span class="bar-item-count">${t.total.toLocaleString()} • ${t.uniqueIps} IPs</span>
            </div>
            <div class="bar-track">
              <div class="bar-fill" style="width: ${pct}%"></div>
            </div>
          </div>
        `;
      }).join('');
    }

    els.eventTypeList.innerHTML = a.eventTypes.slice(0, 8).map((et) => `
      <div class="stat-chip">
        <span>${escapeHtml(et.type)}</span>
        <strong>${et.count.toLocaleString()}</strong>
      </div>
    `).join('');
  }

  function applyEventFilters() {
    if (!state.analysis) return;
    const all = state.analysis.events;
    const q = state.searchQuery.trim().toLowerCase();
    const cat = state.categoryFilter;

    state.filteredEvents = all.filter((ev) => {
      if (cat === 'threats' && ev.category !== 'failed' && ev.category !== 'suspicious') return false;
      if (cat !== 'all' && cat !== 'threats' && ev.category !== cat) return false;
      if (state.selectedIp && ev.ip !== state.selectedIp) return false;
      if (state.selectedHour !== null && ev.hour !== state.selectedHour) return false;
      if (state.selectedTarget && ev.target !== state.selectedTarget) return false;

      if (q) {
        const hay = `${ev.time} ${ev.eventType} ${ev.ip} ${ev.target} ${ev.raw}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    renderActiveFilterChips();
    renderEventsPage();
  }

  function renderActiveFilterChips() {
    const chips = [];
    if (state.selectedIp) {
      chips.push(`<span class="filter-chip">ip:${escapeHtml(state.selectedIp)} <button type="button" data-clear="ip" aria-label="Remove IP filter">&times;</button></span>`);
    }
    if (state.selectedHour !== null) {
      const hLabel = `${String(state.selectedHour).padStart(2, '0')}:00`;
      chips.push(`<span class="filter-chip">hour:${hLabel} <button type="button" data-clear="hour" aria-label="Remove hour filter">&times;</button></span>`);
    }
    if (state.selectedTarget) {
      chips.push(`<span class="filter-chip">target:${escapeHtml(state.selectedTarget)} <button type="button" data-clear="target" aria-label="Remove target filter">&times;</button></span>`);
    }

    const hasAnyFilter = chips.length > 0 || state.searchQuery.trim() !== '' || state.categoryFilter !== 'threats';
    els.resetFiltersBtn.hidden = !hasAnyFilter;

    if (chips.length > 0) {
      els.activeFilterChips.hidden = false;
      els.activeFilterChips.innerHTML = chips.join('');
    } else {
      els.activeFilterChips.hidden = true;
      els.activeFilterChips.innerHTML = '';
    }
  }

  function renderEventsPage() {
    const total = state.filteredEvents.length;
    const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    if (state.page > totalPages) state.page = totalPages;

    const start = (state.page - 1) * PAGE_SIZE;
    const slice = state.filteredEvents.slice(start, start + PAGE_SIZE);

    els.eventsSummaryText.textContent = state.analysis.eventsTruncated
      ? `${total.toLocaleString()} matching events (capped at 15,000)`
      : `${total.toLocaleString()} matching events`;

    if (slice.length === 0) {
      els.eventsTableBody.innerHTML =
        '<tr><td colspan="6" class="muted">No events match the current filters.</td></tr>';
    } else {
      els.eventsTableBody.innerHTML = slice.map((ev) => `
        <tr>
          <td class="mono muted nowrap">${escapeHtml(ev.time)}</td>
          <td><span class="sev-tag sev-${escapeHtml(ev.category)}">${escapeHtml(ev.category)}</span></td>
          <td>${escapeHtml(ev.eventType)}</td>
          <td>
            ${ev.ip !== '-'
              ? `<button type="button" class="ip-link" data-ip="${escapeHtml(ev.ip)}">${escapeHtml(ev.ip)}</button>`
              : '<span class="muted">-</span>'}
          </td>
          <td class="mono">${escapeHtml(ev.target)}</td>
          <td class="detail-cell">
            <div>${escapeHtml(ev.detail)}</div>
            ${state.showRawLogs ? `<span class="raw-toggle">${escapeHtml(ev.raw)}</span>` : ''}
          </td>
        </tr>
      `).join('');
    }

    els.pageInfo.textContent = `Page ${state.page} of ${totalPages} (${total.toLocaleString()} events)`;
    els.prevPageBtn.disabled = state.page <= 1;
    els.nextPageBtn.disabled = state.page >= totalPages;
  }

  function inspectIp(ip) {
    state.selectedIp = ip;
    state.page = 1;
    renderAttackersTables();
    applyEventFilters();
    switchView('events');
  }

  function downloadFile(content, filename, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  function exportCsv() {
    if (!state.analysis) return;
    const rows = [
      ['IP Address', 'Severity', 'Failed Count', 'Suspicious Count', 'Total Requests', 'Top Targets', 'First Seen', 'Last Seen']
    ];
    for (const ip of state.analysis.attackerIps) {
      const targets = ip.topTargets.map((t) => `${t.name}(${t.count})`).join('; ');
      rows.push([
        ip.ip,
        ip.severity,
        ip.failedCount,
        ip.suspiciousCount,
        ip.totalCount,
        `"${targets.replace(/"/g, '""')}"`,
        `"${ip.firstSeen}"`,
        `"${ip.lastSeen}"`
      ]);
    }
    downloadFile(rows.map((r) => r.join(',')).join('\n'), 'attacker-ips-report.csv', 'text/csv;charset=utf-8');
  }

  function exportJson() {
    if (!state.analysis) return;
    const a = state.analysis;
    const report = {
      fileName: state.fileName,
      format: a.format,
      summary: {
        totalLines: a.totalLines,
        parsedLines: a.parsedLines,
        failedLogins: a.failedLogins,
        suspiciousEvents: a.suspiciousEvents,
        successfulEvents: a.successfulEvents,
        uniqueIpCount: a.uniqueIpCount,
        attackerIpCount: a.attackerIpCount,
        peakHour: a.peakHour
      },
      hourly: a.hourly,
      topAttackerIps: a.attackerIps.slice(0, 50),
      topTargets: a.topTargets
    };
    downloadFile(JSON.stringify(report, null, 2), 'security-log-report.json', 'application/json');
  }

  async function runSelfTests() {
    els.selfTestSummary.textContent = 'Running 20 parser & analyzer checks...';
    els.selfTestSummary.className = 'card-sub';
    els.selfTestOutput.textContent = 'Running...';

    const results = [];
    let passed = 0;
    let failed = 0;
    function assert(condition, name) {
      if (condition) {
        passed++;
        results.push(`PASS  ${name}`);
      } else {
        failed++;
        results.push(`FAIL  ${name}`);
      }
    }

    assert(detectLogFormat(window.SAMPLE_LOGS.auth) === 'auth', 'Detects auth.log format');
    assert(detectLogFormat(window.SAMPLE_LOGS.apache) === 'apache', 'Detects Apache access log format');
    assert(detectLogFormat('random non log line') === 'unknown', 'Returns unknown for unrecognized lines');

    const f1 = parseAuthLine('Dec 10 02:14:09 prod-web-01 sshd[4101]: Failed password for root from 185.220.101.47 port 44123 ssh2');
    assert(f1 && f1.category === 'failed' && f1.ip === '185.220.101.47' && f1.target === 'root' && f1.ts.hour === 2, 'Parses SSH Failed password');

    const f2 = parseAuthLine('Dec 10 03:05:11 prod-web-01 sshd[4102]: Invalid user postgres from 103.149.28.11 port 51200');
    assert(f2 && f2.category === 'suspicious' && f2.ip === '103.149.28.11' && f2.target === 'postgres', 'Parses SSH Invalid user');

    const f3 = parseAuthLine('2026-12-10T14:22:01Z host sshd[99]: Accepted publickey for deploy from 10.20.4.15 port 52410 ssh2');
    assert(f3 && f3.category === 'success' && f3.ip === '10.20.4.15' && f3.ts.hour === 14, 'Parses ISO-8601 Accepted publickey');

    const f4 = parseAuthLine('Dec 10 11:22:14 prod-web-01 sudo: alice : 1 incorrect password attempt ; TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls');
    assert(f4 && f4.category === 'failed' && f4.target === 'alice', 'Parses singular sudo incorrect password attempt');

    const a1 = parseApacheLine('198.51.100.77 - - [10/Dec/2026:14:15:20 +0000] "POST /wp-login.php HTTP/1.1" 401 412 "-" "python-requests/2.31.0"');
    assert(a1 && a1.category === 'failed' && a1.ip === '198.51.100.77' && a1.status === 401 && a1.ts.hour === 14, 'Parses Apache 401 login failure');

    const a2 = parseApacheLine('203.0.113.42 - - [10/Dec/2026:14:20:05 +0000] "GET /search?q=%27%20UNION%20SELECT%201,2,3-- HTTP/1.1" 404 412 "-" "sqlmap/1.7.11"');
    assert(a2 && a2.category === 'suspicious' && a2.eventType === 'Exploit / Injection Probe', 'Detects URL-encoded SQLi probe');

    const a3 = parseApacheLine('10.0.1.14 - - [10/Dec/2026:10:00:00 +0000] "GET /api/health HTTP/1.1" 200 1840 "-" "Mozilla/5.0"');
    assert(a3 && a3.category === 'success' && a3.status === 200, 'Parses normal 200 response');

    const authRes = await analyzeLogAsync(window.SAMPLE_LOGS.auth, { format: 'auto' });
    assert(authRes.format === 'auth', 'Sample auth analyzed as auth');
    assert(authRes.totalLines === 274 && authRes.parsedLines === 274, `All 274 auth lines parsed (${authRes.parsedLines})`);
    assert(authRes.failedLogins > 150, `Auth failed logins counted (${authRes.failedLogins})`);
    assert(authRes.successfulEvents === 5, `Auth successful logins = 5 (${authRes.successfulEvents})`);
    assert(authRes.attackerIps[0].ip === '185.220.101.47', `Top auth attacker IP is 185.220.101.47`);

    const apacheRes = await analyzeLogAsync(window.SAMPLE_LOGS.apache, { format: 'auto' });
    assert(apacheRes.format === 'apache', 'Sample apache analyzed as apache');
    assert(apacheRes.totalLines === 212 && apacheRes.parsedLines === 212, `All 212 apache lines parsed (${apacheRes.parsedLines})`);
    assert(apacheRes.failedLogins === 56, `Apache 401/403 failed auth hits = 56 (${apacheRes.failedLogins})`);
    assert(apacheRes.suspiciousEvents === 44, `Apache suspicious probes = 44 (${apacheRes.suspiciousEvents})`);
    assert(apacheRes.peakHour && apacheRes.peakHour.hour === 14, `Apache peak attack hour is 14:00`);

    const authIntel = SocEngine.analyzeThreats(authRes, { fileName: 'sample-auth.log', analyst: 'admin' });
    assert(authIntel && authIntel.riskScore >= 70 && authIntel.detections.length >= 3, `Generates SOC detections (score ${authIntel?.riskScore})`);
    assert(authIntel.detections.some((d) => d.mitreId === 'T1110.001'), 'Maps SSH brute force to MITRE T1110.001');
    const mdReport = SocEngine.generateIncidentReportMarkdown(authRes, authIntel);
    assert(mdReport.includes(authIntel.incidentId), `Generates incident report ${authIntel.incidentId}`);

    els.selfTestSummary.textContent = `${passed} passed, ${failed} failed`;
    els.selfTestSummary.className = failed === 0 ? 'card-sub test-pass' : 'card-sub test-fail';
    els.selfTestOutput.textContent = results.join('\n');
  }

  // Navigation & Actions
  els.navItems.forEach((btn) => {
    btn.addEventListener('click', () => {
      switchView(btn.getAttribute('data-view'));
    });
  });

  document.querySelectorAll('[data-jump]').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.getAttribute('data-jump')));
  });

  els.uploadTriggerBtn.addEventListener('click', () => els.fileInput.click());
  els.fileInput.addEventListener('change', (e) => handleFile(e.target.files[0]));

  // Global drag & drop (active only when authenticated)
  let dragDepth = 0;
  window.addEventListener('dragenter', (e) => {
    if (els.workspace.hidden) return;
    e.preventDefault();
    dragDepth++;
    els.dropOverlay.hidden = false;
  });
  window.addEventListener('dragover', (e) => {
    if (els.workspace.hidden) return;
    e.preventDefault();
  });
  window.addEventListener('dragleave', () => {
    if (els.workspace.hidden) return;
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) els.dropOverlay.hidden = true;
  });
  window.addEventListener('drop', (e) => {
    if (els.workspace.hidden) return;
    e.preventDefault();
    dragDepth = 0;
    els.dropOverlay.hidden = true;
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleFile(e.dataTransfer.files[0]);
    }
  });

  els.loadAuthSampleBtn.addEventListener('click', () => {
    if (window.SAMPLE_LOGS && window.SAMPLE_LOGS.auth) {
      processLogText(window.SAMPLE_LOGS.auth, 'sample-auth.log', 'auto');
    }
  });

  els.loadApacheSampleBtn.addEventListener('click', () => {
    if (window.SAMPLE_LOGS && window.SAMPLE_LOGS.apache) {
      processLogText(window.SAMPLE_LOGS.apache, 'sample-apache.log', 'auto');
    }
  });

  els.exportCsvBtn.addEventListener('click', exportCsv);
  els.exportJsonBtn.addEventListener('click', exportJson);

  els.mode24hBtn.addEventListener('click', () => {
    state.chartMode = '24h';
    els.mode24hBtn.classList.add('active');
    els.modeTimelineBtn.classList.remove('active');
    updateChart();
  });

  els.modeTimelineBtn.addEventListener('click', () => {
    state.chartMode = 'timeline';
    els.modeTimelineBtn.classList.add('active');
    els.mode24hBtn.classList.remove('active');
    updateChart();
  });

  els.showNormalToggle.addEventListener('change', (e) => {
    state.showNormalTraffic = e.target.checked;
    updateChart();
  });

  els.showRawToggle.addEventListener('change', (e) => {
    state.showRawLogs = e.target.checked;
    renderEventsPage();
  });

  els.actorSearchInput.addEventListener('input', (e) => {
    state.actorSearch = e.target.value;
    renderAttackersTables();
  });

  els.overviewAttackerBody.addEventListener('click', (e) => {
    const row = e.target.closest('[data-ip]');
    if (!row) return;
    inspectIp(row.getAttribute('data-ip'));
  });

  els.attackerTableBody.addEventListener('click', (e) => {
    const row = e.target.closest('[data-ip]');
    if (!row) return;
    inspectIp(row.getAttribute('data-ip'));
  });

  els.eventsTableBody.addEventListener('click', (e) => {
    const btn = e.target.closest('.ip-link[data-ip]');
    if (!btn) return;
    const ip = btn.getAttribute('data-ip');
    state.selectedIp = state.selectedIp === ip ? null : ip;
    state.page = 1;
    renderAttackersTables();
    applyEventFilters();
  });

  els.targetsBarList.addEventListener('click', (e) => {
    const item = e.target.closest('.bar-item[data-target]');
    if (!item) return;
    state.selectedTarget = item.getAttribute('data-target');
    state.page = 1;
    applyEventFilters();
    switchView('events');
  });

  els.activeFilterChips.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-clear]');
    if (!btn) return;
    const kind = btn.getAttribute('data-clear');
    if (kind === 'ip') {
      state.selectedIp = null;
      renderAttackersTables();
    } else if (kind === 'hour') {
      state.selectedHour = null;
      updateChart();
    } else if (kind === 'target') {
      state.selectedTarget = null;
    }
    state.page = 1;
    applyEventFilters();
  });

  els.searchInput.addEventListener('input', (e) => {
    state.searchQuery = e.target.value;
    state.page = 1;
    applyEventFilters();
  });

  els.categoryFilter.addEventListener('change', (e) => {
    state.categoryFilter = e.target.value;
    state.page = 1;
    applyEventFilters();
  });

  els.resetFiltersBtn.addEventListener('click', () => {
    state.selectedIp = null;
    state.selectedHour = null;
    state.selectedTarget = null;
    state.searchQuery = '';
    state.categoryFilter = 'threats';
    state.page = 1;
    els.searchInput.value = '';
    els.categoryFilter.value = 'threats';
    renderAttackersTables();
    updateChart();
    applyEventFilters();
  });

  els.prevPageBtn.addEventListener('click', () => {
    if (state.page > 1) {
      state.page--;
      renderEventsPage();
    }
  });

  els.nextPageBtn.addEventListener('click', () => {
    const totalPages = Math.max(1, Math.ceil(state.filteredEvents.length / PAGE_SIZE));
    if (state.page < totalPages) {
      state.page++;
      renderEventsPage();
    }
  });

  els.runSelfTestBtn.addEventListener('click', runSelfTests);

  // Collector, Live Stream, Playbook & Incident Report Listeners
  function stopLiveStream() {
    if (state.liveStreamTimer) {
      clearInterval(state.liveStreamTimer);
      state.liveStreamTimer = null;
    }
    if (els.toggleLiveStreamBtn) els.toggleLiveStreamBtn.textContent = 'Start Live Stream';
    if (els.liveStreamStatus) els.liveStreamStatus.textContent = 'Live stream idle';
  }

  function buildSimulatedLogBatch() {
    state.liveTick++;
    const now = new Date();
    const hh = String(now.getHours()).padStart(2, '0');
    const mm = String(now.getMinutes()).padStart(2, '0');
    const ss = String(now.getSeconds()).padStart(2, '0');
    const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    const mon = months[now.getMonth()];
    const day = String(now.getDate()).padStart(2, '0');

    if (state.analysis && state.analysis.format === 'apache') {
      const ips = ['198.51.100.77', '203.0.113.42', '45.142.212.61'];
      const ip = ips[state.liveTick % ips.length];
      return `${ip} - - [${day}/${mon}/${now.getFullYear()}:${hh}:${mm}:${ss} +0000] "POST /api/auth/login HTTP/1.1" 401 412 "-" "python-requests/2.31.0"\n` +
        `203.0.113.42 - - [${day}/${mon}/${now.getFullYear()}:${hh}:${mm}:${ss} +0000] "GET /.env HTTP/1.1" 404 412 "-" "Nuclei/3.2"`;
    }
    const ips = ['185.220.101.47', '45.155.205.91', '193.32.162.14'];
    const users = ['root', 'admin', 'postgres', 'devops'];
    const ip = ips[state.liveTick % ips.length];
    const user = users[state.liveTick % users.length];
    const pid = 9000 + state.liveTick;
    return `${mon} ${day} ${hh}:${mm}:${ss} soc-sensor-01 sshd[${pid}]: Failed password for ${user} from ${ip} port ${42000 + state.liveTick} ssh2\n` +
      `${mon} ${day} ${hh}:${mm}:${ss} soc-sensor-01 sshd[${pid + 1}]: Invalid user oracle from ${ip} port ${42100 + state.liveTick}`;
  }

  els.toggleLiveStreamBtn.addEventListener('click', () => {
    if (state.liveStreamTimer) {
      stopLiveStream();
      return;
    }
    els.toggleLiveStreamBtn.textContent = 'Stop Live Stream';
    els.liveStreamStatus.textContent = 'Streaming telemetry every 2s...';
    state.liveStreamTimer = setInterval(() => {
      if (els.workspace.hidden) {
        stopLiveStream();
        return;
      }
      processLogText(buildSimulatedLogBatch(), 'live-soc-sensor.stream', null, {
        append: true,
        silent: true,
        method: 'Live Stream'
      });
    }, 2000);
  });

  els.appendFileBtn.addEventListener('click', () => els.appendFileInput.click());
  els.appendFileInput.addEventListener('change', (e) => {
    handleFile(e.target.files[0], true);
    e.target.value = '';
  });

  els.ingestAppendBtn.addEventListener('click', () => {
    const raw = els.pasteLogInput.value.trim();
    if (!raw) return;
    processLogText(raw, `pasted-logs-${Date.now().toString().slice(-4)}.log`, null, {
      append: true,
      method: 'Manual Paste'
    });
    els.pasteLogInput.value = '';
  });

  els.ingestReplaceBtn.addEventListener('click', () => {
    const raw = els.pasteLogInput.value.trim();
    if (!raw) return;
    processLogText(raw, `manual-ingest-${Date.now().toString().slice(-4)}.log`, 'auto', {
      append: false,
      method: 'Manual Paste'
    });
    els.pasteLogInput.value = '';
  });

  els.detectionsList.addEventListener('click', (e) => {
    const btn = e.target.closest('.playbook-btn[data-det-id]');
    if (!btn) return;
    const detId = btn.getAttribute('data-det-id');
    state.containedIds.add(detId);
    if (state.intel) {
      const det = state.intel.detections.find((d) => d.id === detId);
      if (det) det.status = 'contained';
      renderThreatAnalysis();
      renderIncidentReport();
    }
  });

  function submitCopilotQuestion(q) {
    const clean = String(q || '').trim();
    if (!clean) return;
    state.copilotMessages.push({ role: 'user', text: clean });
    const answer = SocEngine.answerAnalystQuery(clean, state.analysis, state.intel);
    state.copilotMessages.push({ role: 'ai', text: answer });
    renderCopilotMessages();
  }

  els.copilotForm.addEventListener('submit', (e) => {
    e.preventDefault();
    submitCopilotQuestion(els.copilotInput.value);
    els.copilotInput.value = '';
  });

  document.querySelectorAll('.chip-btn[data-prompt]').forEach((btn) => {
    btn.addEventListener('click', () => {
      submitCopilotQuestion(btn.getAttribute('data-prompt'));
    });
  });

  els.copyReportBtn.addEventListener('click', async () => {
    const md = SocEngine.generateIncidentReportMarkdown(state.analysis, state.intel);
    if (!md) return;
    try {
      await navigator.clipboard.writeText(md);
      const prev = els.copyReportBtn.textContent;
      els.copyReportBtn.textContent = 'Copied ✓';
      setTimeout(() => { els.copyReportBtn.textContent = prev; }, 1600);
    } catch (_) {
      downloadFile(md, `${state.intel.incidentId}-report.md`, 'text/markdown;charset=utf-8');
    }
  });

  els.downloadReportMdBtn.addEventListener('click', () => {
    const md = SocEngine.generateIncidentReportMarkdown(state.analysis, state.intel);
    if (!md) return;
    downloadFile(md, `${state.intel.incidentId}-report.md`, 'text/markdown;charset=utf-8');
  });

  els.printReportBtn.addEventListener('click', () => window.print());

  // Authentication Gate Logic
  function showAuthError(msg) {
    if (!msg) {
      els.authErrorBanner.hidden = true;
      els.authErrorBanner.textContent = '';
    } else {
      els.authErrorBanner.hidden = false;
      els.authErrorBanner.textContent = msg;
    }
  }

  function setAuthTab(mode) {
    showAuthError('');
    const isSignIn = mode === 'signin';
    els.tabSignIn.classList.toggle('active', isSignIn);
    els.tabSignIn.setAttribute('aria-selected', String(isSignIn));
    els.tabRegister.classList.toggle('active', !isSignIn);
    els.tabRegister.setAttribute('aria-selected', String(!isSignIn));
    els.loginForm.hidden = !isSignIn;
    els.registerForm.hidden = isSignIn;
  }

  function enterWorkspace(session) {
    els.authGate.hidden = true;
    els.workspace.hidden = false;
    els.sessionUserName.textContent = session.username;
    els.sessionUserRole.textContent = session.role || 'Security Analyst';

    if (!state.analysis) {
      const urlParams = new URLSearchParams(window.location.search);
      const preset = urlParams.get('preset');
      const initialKey = (preset && window.SAMPLE_LOGS && window.SAMPLE_LOGS[preset]) ? preset : 'auth';
      if (window.SAMPLE_LOGS && window.SAMPLE_LOGS[initialKey]) {
        processLogText(window.SAMPLE_LOGS[initialKey], `sample-${initialKey}.log`, 'auto');
      }
    } else {
      requestAnimationFrame(() => {
        updateChart();
        donutChart.render();
      });
    }
  }

  function lockWorkspace() {
    stopLiveStream();
    Auth.logout();
    state.analysis = null;
    els.workspace.hidden = true;
    els.authGate.hidden = false;
    els.loginPassword.value = '';
    showAuthError('');
    setAuthTab('signin');
    els.loginUsername.focus();
  }

  els.tabSignIn.addEventListener('click', () => setAuthTab('signin'));
  els.tabRegister.addEventListener('click', () => setAuthTab('register'));

  els.toggleLoginPassBtn.addEventListener('click', () => {
    const isHidden = els.loginPassword.type === 'password';
    els.loginPassword.type = isHidden ? 'text' : 'password';
    els.toggleLoginPassBtn.textContent = isHidden ? 'Hide' : 'Show';
  });

  els.fillAdminBtn.addEventListener('click', () => {
    els.loginUsername.value = 'admin';
    els.loginPassword.value = 'Admin@123';
    showAuthError('');
  });

  els.fillAnalystBtn.addEventListener('click', () => {
    els.loginUsername.value = 'analyst';
    els.loginPassword.value = 'Analyst@123';
    showAuthError('');
  });

  els.loginForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const res = Auth.login(els.loginUsername.value, els.loginPassword.value, els.rememberCheck.checked);
    if (!res.ok) {
      showAuthError(res.error);
      return;
    }
    showAuthError('');
    enterWorkspace(res.session);
  });

  els.registerForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const res = Auth.register(els.regUsername.value, els.regPassword.value, els.regRole.value);
    if (!res.ok) {
      showAuthError(res.error);
      return;
    }
    showAuthError('');
    enterWorkspace(res.session);
  });

  els.logoutBtn.addEventListener('click', lockWorkspace);

  // Enforce authentication gate on boot
  const existingSession = Auth.getSession();
  if (existingSession) {
    enterWorkspace(existingSession);
  } else {
    els.authGate.hidden = false;
    els.workspace.hidden = true;
  }
})();
