/**
 * SentinelLog — Precision HiDPI Canvas Charts
 * Zero external dependencies; clean obsidian/zinc enterprise styling.
 */
(function (global) {
  'use strict';

  function niceMax(val) {
    if (val <= 0) return 5;
    const exp = Math.pow(10, Math.floor(Math.log10(val)));
    const frac = val / exp;
    let nice;
    if (frac <= 1) nice = 1;
    else if (frac <= 2) nice = 2;
    else if (frac <= 5) nice = 5;
    else nice = 10;
    return nice * exp;
  }

  function fillRoundedTopRect(ctx, x, y, w, h, r) {
    const rad = Math.min(r, w / 2, h);
    ctx.beginPath();
    ctx.moveTo(x, y + h);
    ctx.lineTo(x, y + rad);
    ctx.quadraticCurveTo(x, y, x + rad, y);
    ctx.lineTo(x + w - rad, y);
    ctx.quadraticCurveTo(x + w, y, x + w, y + rad);
    ctx.lineTo(x + w, y + h);
    ctx.closePath();
    ctx.fill();
  }

  class HourlyChart {
    constructor(canvas, tooltipEl, onBarClick) {
      this.canvas = canvas;
      this.tooltip = tooltipEl;
      this.onBarClick = onBarClick;
      this.data = [];
      this.mode = '24h';
      this.showTotal = true;
      this.selectedHour = null;
      this.hoverIndex = -1;
      this.barRects = [];

      this._onMouseMove = this._handleMouseMove.bind(this);
      this._onMouseLeave = this._handleMouseLeave.bind(this);
      this._onClick = this._handleClick.bind(this);
      this._onResize = () => this.render();

      canvas.addEventListener('mousemove', this._onMouseMove);
      canvas.addEventListener('mouseleave', this._onMouseLeave);
      canvas.addEventListener('click', this._onClick);
      window.addEventListener('resize', this._onResize);
    }

    setData(hourly24, timeline, mode, showTotal, selectedHour) {
      this.hourly24 = hourly24 || [];
      this.timeline = timeline || [];
      this.mode = mode || '24h';
      this.showTotal = showTotal !== false;
      this.selectedHour = selectedHour;
      this.data = this.mode === 'timeline' && this.timeline.length > 0
        ? this.timeline.map((b) => ({
            label: b.key,
            shortLabel: b.key.slice(-5),
            hour: parseInt(b.key.slice(-5, -3), 10),
            total: b.total,
            failed: b.failed,
            suspicious: b.suspicious,
            success: b.success
          }))
        : this.hourly24.map((b) => ({
            label: b.label,
            shortLabel: String(b.hour).padStart(2, '0'),
            hour: b.hour,
            total: b.total,
            failed: b.failed,
            suspicious: b.suspicious,
            success: b.success
          }));
      this.render();
    }

    render() {
      const canvas = this.canvas;
      const parent = canvas.parentElement;
      if (!parent) return;

      const width = Math.max(300, parent.clientWidth);
      const height = 256;
      const dpr = window.devicePixelRatio || 1;

      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;

      const ctx = canvas.getContext('2d');
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      const pad = { top: 18, right: 10, bottom: 34, left: 42 };
      const plotW = width - pad.left - pad.right;
      const plotH = height - pad.top - pad.bottom;

      if (!this.data || this.data.length === 0) {
        ctx.fillStyle = '#71717a';
        ctx.font = '13px Inter, system-ui, sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText('No telemetry loaded', width / 2, height / 2);
        this.barRects = [];
        return;
      }

      const maxVal = niceMax(
        Math.max(
          1,
          ...this.data.map((d) =>
            this.showTotal ? d.total : (d.failed + d.suspicious)
          )
        )
      );

      // Clean hairline gridlines
      const ticks = 5;
      ctx.font = '11px "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.textAlign = 'right';
      ctx.textBaseline = 'middle';

      for (let i = 0; i <= ticks; i++) {
        const val = Math.round((maxVal / ticks) * i);
        const y = Math.round(pad.top + plotH - (plotH * i) / ticks) + 0.5;

        ctx.strokeStyle = i === 0 ? '#27272a' : 'rgba(255, 255, 255, 0.05)';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(pad.left, y);
        ctx.lineTo(pad.left + plotW, y);
        ctx.stroke();

        ctx.fillStyle = '#71717a';
        ctx.fillText(val.toLocaleString(), pad.left - 8, y);
      }

      const count = this.data.length;
      const slotW = plotW / count;
      const barW = Math.max(5, Math.min(22, slotW * 0.56));
      const labelStep = count > 30 ? Math.ceil(count / 12) : count > 24 ? 2 : 1;

      this.barRects = [];

      for (let i = 0; i < count; i++) {
        const d = this.data[i];
        const x = pad.left + i * slotW + (slotW - barW) / 2;
        const isHover = i === this.hoverIndex;
        const isSelected = this.mode === '24h' && this.selectedHour !== null && d.hour === this.selectedHour;

        if (isHover || isSelected) {
          ctx.fillStyle = isSelected ? 'rgba(99, 102, 241, 0.12)' : 'rgba(255, 255, 255, 0.035)';
          ctx.fillRect(pad.left + i * slotW, pad.top, slotW, plotH);
        }

        const normalCount = this.showTotal ? Math.max(0, d.total - d.failed - d.suspicious) : 0;
        const segments = [];
        if (d.failed > 0) {
          segments.push({ val: d.failed, color: isHover ? '#f43f5e' : '#e11d48' });
        }
        if (d.suspicious > 0) {
          segments.push({ val: d.suspicious, color: isHover ? '#fbbf24' : '#d97706' });
        }
        if (normalCount > 0) {
          segments.push({ val: normalCount, color: isHover ? '#3f3f46' : '#27272a' });
        }

        let yCursor = pad.top + plotH;
        segments.forEach((seg, sIdx) => {
          const h = Math.max(2, (seg.val / maxVal) * plotH);
          yCursor -= h;
          ctx.fillStyle = seg.color;
          if (sIdx === segments.length - 1) {
            fillRoundedTopRect(ctx, x, yCursor, barW, h, 2.5);
          } else {
            ctx.fillRect(x, yCursor, barW, h);
          }
        });

        if (isSelected) {
          ctx.strokeStyle = '#818cf8';
          ctx.lineWidth = 1.25;
          ctx.strokeRect(x - 1.5, pad.top, barW + 3, plotH);
        }

        this.barRects.push({
          x: pad.left + i * slotW,
          y: pad.top,
          w: slotW,
          h: plotH,
          data: d,
          index: i
        });

        if (i % labelStep === 0) {
          ctx.fillStyle = isSelected ? '#a5b4fc' : '#71717a';
          ctx.font = '11px "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace';
          ctx.textAlign = 'center';
          ctx.textBaseline = 'top';
          ctx.fillText(d.shortLabel, x + barW / 2, pad.top + plotH + 10);
        }
      }
    }

    _findBarAt(clientX, clientY) {
      const rect = this.canvas.getBoundingClientRect();
      const x = clientX - rect.left;
      const y = clientY - rect.top;
      for (const b of this.barRects) {
        if (x >= b.x && x <= b.x + b.w && y >= b.y && y <= b.y + b.h) {
          return { bar: b, relX: x, relY: y };
        }
      }
      return null;
    }

    _handleMouseMove(e) {
      const hit = this._findBarAt(e.clientX, e.clientY);
      if (!hit) {
        if (this.hoverIndex !== -1) {
          this.hoverIndex = -1;
          this.tooltip.hidden = true;
          this.render();
        }
        return;
      }

      if (this.hoverIndex !== hit.bar.index) {
        this.hoverIndex = hit.bar.index;
        this.render();
      }

      const d = hit.bar.data;
      const normal = Math.max(0, d.total - d.failed - d.suspicious);
      this.tooltip.innerHTML = `
        <div class="tt-title">${d.label}</div>
        <div class="tt-row"><span class="dot dot-red"></span>Failed Logins<strong>${d.failed.toLocaleString()}</strong></div>
        <div class="tt-row"><span class="dot dot-amber"></span>Suspicious<strong>${d.suspicious.toLocaleString()}</strong></div>
        <div class="tt-row"><span class="dot dot-muted"></span>Normal<strong>${normal.toLocaleString()}</strong></div>
        <div class="tt-total">Total Events<strong>${d.total.toLocaleString()}</strong></div>
      `;
      this.tooltip.hidden = false;

      const wrapRect = this.canvas.parentElement.getBoundingClientRect();
      const ttW = this.tooltip.offsetWidth || 180;
      let left = hit.relX + 14;
      if (left + ttW > wrapRect.width - 8) {
        left = Math.max(8, hit.relX - ttW - 14);
      }
      const top = Math.max(8, Math.min(hit.relY - 12, wrapRect.height - 115));
      this.tooltip.style.left = `${left}px`;
      this.tooltip.style.top = `${top}px`;
    }

    _handleMouseLeave() {
      this.hoverIndex = -1;
      this.tooltip.hidden = true;
      this.render();
    }

    _handleClick(e) {
      const hit = this._findBarAt(e.clientX, e.clientY);
      if (hit && typeof this.onBarClick === 'function') {
        this.onBarClick(hit.bar.data);
      }
    }
  }

  class ThreatDonutChart {
    constructor(canvas) {
      this.canvas = canvas;
      this.segments = [];
      this.total = 0;
      this.threatPct = 0;
      window.addEventListener('resize', () => this.render());
    }

    setData({ failed, suspicious, normal }) {
      this.total = failed + suspicious + normal;
      const threats = failed + suspicious;
      this.threatPct = this.total > 0 ? Math.round((threats / this.total) * 100) : 0;
      this.segments = [
        { label: 'Failed Logins', val: failed, color: '#e11d48' },
        { label: 'Suspicious', val: suspicious, color: '#d97706' },
        { label: 'Normal', val: normal, color: '#3f3f46' }
      ].filter((s) => s.val > 0);
      this.render();
    }

    render() {
      const canvas = this.canvas;
      const parent = canvas.parentElement;
      if (!parent) return;

      const size = Math.min(180, Math.max(144, parent.clientWidth - 24));
      const dpr = window.devicePixelRatio || 1;
      canvas.width = Math.floor(size * dpr);
      canvas.height = Math.floor(size * dpr);
      canvas.style.width = `${size}px`;
      canvas.style.height = `${size}px`;

      const ctx = canvas.getContext('2d');
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, size, size);

      const cx = size / 2;
      const cy = size / 2;
      const radius = size / 2 - 14;
      const lineW = 11;

      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.strokeStyle = '#18181b';
      ctx.lineWidth = lineW;
      ctx.stroke();

      if (this.total > 0) {
        let angle = -Math.PI / 2;
        const gap = this.segments.length > 1 ? 0.04 : 0;
        for (const seg of this.segments) {
          const slice = (seg.val / this.total) * Math.PI * 2;
          const drawSlice = Math.max(0.02, slice - gap);
          ctx.beginPath();
          ctx.arc(cx, cy, radius, angle, angle + drawSlice);
          ctx.strokeStyle = seg.color;
          ctx.lineWidth = lineW;
          ctx.lineCap = 'butt';
          ctx.stroke();
          angle += slice;
        }
      }

      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillStyle = '#fafafa';
      ctx.font = '600 24px "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.fillText(`${this.threatPct}%`, cx, cy - 7);

      ctx.fillStyle = '#71717a';
      ctx.font = '500 10px Inter, system-ui, sans-serif';
      ctx.fillText('THREAT SHARE', cx, cy + 13);
    }
  }

  global.SecurityLogCharts = {
    HourlyChart,
    ThreatDonutChart
  };
})(typeof window !== 'undefined' ? window : globalThis);
