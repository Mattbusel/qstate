// qstate lab dashboard. Plain JS, no build step, no external assets; served by qstate-node.
//
// Data sources: the public REST API (the /api/v1 routes) and the SSE stream (/api/v1/events). Both carry public
// data only (ids, epochs, fingerprints, counts, timings). This file never asks for, stores or renders
// secret material, and inserts every server string as a text node (nothing is parsed as HTML).
'use strict';

(() => {
  const LABEL = 'simulated operational attack (classical simulation; no quantum cryptanalysis performed)';
  const EVENT_TYPES = [
    'node-registered', 'network-ready', 'network-error', 'network-reset', 'custody-dealt', 'refresh',
    'refresh-skipped', 'refresh-failed', 'rotation', 'rotation-deferred', 'rotation-failed', 'tx', 'crash',
    'node-lost', 'custody-deal-failed', 'custody-dropped', 'recovery', 'compromise', 'window-opened', 'window-closed', 'adversary-reset', 'config-changed',
    'workload-started', 'workload-finished',
  ];
  const FEED_GROUPS = [
    { id: 'tx', name: 'transactions', cls: '1', types: ['tx'] },
    { id: 'protocol', name: 'refresh & rotation', cls: '2', types: ['custody-dealt', 'custody-deal-failed', 'custody-dropped', 'refresh', 'refresh-skipped', 'refresh-failed', 'rotation', 'rotation-deferred', 'rotation-failed'] },
    { id: 'nodes', name: 'crash & recovery', cls: '3', types: ['node-registered', 'crash', 'node-lost', 'recovery'] },
    { id: 'adversary', name: 'adversary', cls: '5', types: ['compromise', 'window-opened', 'window-closed', 'adversary-reset'] },
    { id: 'network', name: 'network & config', cls: '7', types: ['network-ready', 'network-error', 'network-reset', 'config-changed', 'workload-started', 'workload-finished'] },
  ];
  // Byte categories of the internal API (crates/qstate-node/src/net.rs), in a fixed color order:
  // color follows the category, never its rank.
  const BYTE_CATS = ['tx', 'refresh', 'rotation', 'custody', 'recovery', 'setup', 'adversary', 'control'];
  const SLH_SETS = ['shake-128s', 'shake-128f', 'shake-192s', 'shake-192f', 'shake-256s', 'shake-256f',
    'sha2-128s', 'sha2-128f', 'sha2-192s', 'sha2-192f', 'sha2-256s', 'sha2-256f'];
  const LAB_CAPS = ['read-shares', 'read-seed', 'memory-snapshot'];
  const SIM_CAPS = ['read-shares', 'read-seed', 'memory-snapshot', 'malicious-dealer', 'malicious-dealer-inconsistent', 'crash'];
  const MAX_FEED_ITEMS = 250;
  const MAX_EVENTS = 4000;
  const MAX_TXS = 50000;

  // ------------------------------------------------------------------------------------------
  // DOM helpers (text only: every value goes in as a text node)
  // ------------------------------------------------------------------------------------------
  const $ = (id) => document.getElementById(id);
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v == null || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = String(v);
        else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    for (const kid of kids.flat(3)) {
      if (kid == null || kid === false) continue;
      el.append(kid instanceof Node ? kid : String(kid));
    }
    return el;
  }
  const SVGNS = 'http://www.w3.org/2000/svg';
  function sv(tag, attrs, ...kids) {
    const el = document.createElementNS(SVGNS, tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) if (v != null) el.setAttribute(k, String(v));
    for (const kid of kids.flat()) if (kid != null) el.append(kid instanceof Node ? kid : String(kid));
    return el;
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
  function status(kind, icon, text) {
    return h('span', { class: `st st-${kind}` }, h('span', { class: 'ico', 'aria-hidden': 'true', text: icon }), text);
  }
  const ICON = { good: '✓', critical: '✕', serious: '⚠', warning: '⚠', neutral: '○' };
  function yesNo(v, goodWhenTrue = true) {
    if (v == null) return status('neutral', ICON.neutral, 'unknown');
    const good = goodWhenTrue ? v : !v;
    return status(good ? 'good' : 'critical', good ? ICON.good : ICON.critical, v ? 'yes' : 'no');
  }
  function msg(id, text, ok) {
    const el = $(id);
    if (!el) return;
    el.textContent = text || '';
    el.className = 'msg' + (text ? (ok ? ' ok' : ' err') : '');
  }
  function tile(label, value, note, extraClass) {
    return h('div', { class: 'tile' + (extraClass ? ' ' + extraClass : '') },
      h('div', { class: 'label', text: label }),
      h('div', { class: 'value' }, value instanceof Node ? value : String(value)),
      note ? h('div', { class: 'note' }, note) : null);
  }

  // ------------------------------------------------------------------------------------------
  // Formatting
  // ------------------------------------------------------------------------------------------
  const isNum = (x) => typeof x === 'number' && Number.isFinite(x);
  function fmtMs(ms) {
    if (!isNum(ms)) return '–';
    const a = Math.abs(ms);
    if (a === 0) return '0 ms';
    if (a < 0.01) return ms.toFixed(4) + ' ms';
    if (a < 1) return ms.toFixed(3) + ' ms';
    if (a < 10) return ms.toFixed(2) + ' ms';
    if (a < 1000) return ms.toFixed(1) + ' ms';
    if (a < 60000) return (ms / 1000).toFixed(2) + ' s';
    if (a < 3600000) return (ms / 60000).toFixed(1) + ' min';
    return (ms / 3600000).toFixed(2) + ' h';
  }
  function fmtBytes(b) {
    if (!isNum(b)) return '–';
    const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let i = 0;
    let x = b;
    while (Math.abs(x) >= 1024 && i < u.length - 1) { x /= 1024; i++; }
    return (i === 0 ? Math.round(x) : x.toFixed(Math.abs(x) < 10 ? 2 : 1)) + ' ' + u[i];
  }
  function fmtInt(n) { return isNum(n) ? Math.round(n).toLocaleString('en-US') : '–'; }
  function fmtNum(n, d = 2) {
    if (!isNum(n)) return '–';
    if (Math.abs(n) >= 1000) return Math.round(n).toLocaleString('en-US');
    return n.toFixed(d);
  }
  function fmtCompact(n) {
    if (!isNum(n)) return '–';
    const a = Math.abs(n);
    if (a >= 1e9) return (n / 1e9).toFixed(a >= 1e10 ? 0 : 1) + 'G';
    if (a >= 1e6) return (n / 1e6).toFixed(a >= 1e7 ? 0 : 1) + 'M';
    if (a >= 1e4) return (n / 1e3).toFixed(a >= 1e5 ? 0 : 1) + 'K';
    if (a >= 100 || Number.isInteger(n)) return String(Math.round(n));
    return n.toFixed(a >= 10 ? 1 : 2);
  }
  function fmtPct(f, d = 0) { return isNum(f) ? (f * 100).toFixed(d) + '%' : '–'; }
  // A share label that never rounds a partial share to 0% or 100%.
  function shareLabel(f) {
    if (f >= 1) return '100%';
    if (f > 0.99 || f < 0.1) return `${(Math.floor(f * 1000) / 10).toFixed(1)}%`;
    return `${Math.round(f * 100)}%`;
  }
  const pad2 = (x) => String(x).padStart(2, '0');
  function hms(ts, secs = true) {
    const d = new Date(ts);
    return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + (secs ? ':' + pad2(d.getSeconds()) : '');
  }
  function ago(ts) {
    if (!isNum(ts)) return '–';
    const s = Math.max(0, (Date.now() - ts) / 1000);
    if (s < 1) return 'just now';
    if (s < 60) return Math.floor(s) + ' s ago';
    if (s < 3600) return Math.floor(s / 60) + ' min ago';
    return Math.floor(s / 3600) + ' h ago';
  }
  const fp = (s, n = 12) => (typeof s === 'string' && s ? s.slice(0, n) : '–');
  const ids = (a) => (Array.isArray(a) && a.length ? a.join(', ') : 'none');

  // Nearest-rank percentile (same definition as qstate-node and qstate-eval).
  function pct(sorted, p) {
    if (!sorted.length) return null;
    const r = Math.ceil((p / 100) * sorted.length);
    return sorted[Math.min(sorted.length, Math.max(1, r)) - 1];
  }

  let measureCtx = null;
  function textW(s, px = 11) {
    if (!measureCtx) measureCtx = document.createElement('canvas').getContext('2d');
    measureCtx.font = `${px}px system-ui, -apple-system, "Segoe UI", sans-serif`;
    return Math.ceil(measureCtx.measureText(String(s)).width);
  }

  // Axis ticks: one number of decimals per axis, chosen from the tick step.
  function tickDecimals(ticks) {
    const step = ticks.length > 1 ? Math.abs(ticks[1] - ticks[0]) : 1;
    return step >= 1 ? 0 : Math.min(6, Math.ceil(-Math.log10(step) - 1e-9));
  }
  function fmtTick(v, dec) {
    if (Math.abs(v) >= 10000) return fmtCompact(v);
    return v.toLocaleString('en-US', { minimumFractionDigits: dec, maximumFractionDigits: dec });
  }
  function fmtInterval(ms) {
    if (ms === 0) return 'never';
    if (ms < 1000) return `${ms} ms`;
    if (ms % 1000 === 0) return `${ms / 1000} s`;
    return `${(ms / 1000).toFixed(2)} s`;
  }

  function niceTicks(lo, hi, count = 4) {
    if (!(hi > lo)) hi = lo + 1;
    const raw = (hi - lo) / count;
    const mag = Math.pow(10, Math.floor(Math.log10(raw)));
    const e = raw / mag;
    const step = (e >= 7.5 ? 10 : e >= 3.5 ? 5 : e >= 1.5 ? 2 : 1) * mag;
    const a = Math.floor(lo / step) * step;
    const b = Math.ceil(hi / step - 1e-9) * step;
    const ticks = [];
    for (let v = a; v <= b + step / 2; v += step) ticks.push(Math.abs(v) < step / 1e6 ? 0 : v);
    return { lo: a, hi: b, ticks };
  }
  function timeTicks(x0, x1, iw) {
    const steps = [1e3, 2e3, 5e3, 1e4, 15e3, 3e4, 6e4, 12e4, 3e5, 6e5, 9e5, 18e5, 36e5, 72e5];
    const max = Math.max(2, Math.floor(iw / 78));
    const step = steps.find((s) => (x1 - x0) / s <= max) || 72e5;
    const out = [];
    for (let t = Math.ceil(x0 / step) * step; t <= x1; t += step) out.push({ v: t, label: hms(t, step < 6e4) });
    return out;
  }

  // ------------------------------------------------------------------------------------------
  // Charts (SVG). Line: 2px strokes, end dots with a surface ring, crosshair + one tooltip for every
  // series, keyboard arrows, table view. Bars: <= 24px, rounded data end, per-bar tooltip.
  // ------------------------------------------------------------------------------------------
  function chartParts(host) {
    if (host._parts) return host._parts;
    clear(host);
    const legend = h('div', { class: 'legend' });
    const plot = h('div', { class: 'plot' });
    const tip = h('div', { class: 'tooltip', hidden: true });
    plot.append(tip);
    const tw = h('div', { class: 'tbl-wrap' });
    const det = h('details', { class: 'tv' }, h('summary', { text: 'Data table' }), tw);
    det.addEventListener('toggle', () => { if (det.open && host._table) renderTable(tw, host._table()); });
    host.append(legend, plot, det);
    host._parts = { legend, plot, tip, det, tw, width: 0 };
    if ('ResizeObserver' in window) {
      new ResizeObserver(() => {
        const w = plot.clientWidth;
        if (w && w !== host._parts.width && host._redraw) {
          cancelAnimationFrame(host._raf);
          host._raf = requestAnimationFrame(() => host._redraw());
        }
      }).observe(plot);
    }
    return host._parts;
  }

  function renderTable(wrap, t) {
    clear(wrap);
    if (!t || !t.rows.length) { wrap.append(h('p', { class: 'small muted', text: 'No rows.' })); return; }
    const head = h('tr', null, t.cols.map((c, i) => h('th', { scope: 'col', class: t.num && t.num[i] ? 'num' : null, text: c })));
    const body = t.rows.map((r) => h('tr', null, r.map((c, i) => h('td', { class: t.num && t.num[i] ? 'num' : null }, c == null ? '–' : c))));
    wrap.append(h('table', { class: 'tbl' }, t.caption ? h('caption', { text: t.caption }) : null, h('thead', null, head), h('tbody', null, body)));
  }

  function legendItems(legend, series, kind) {
    clear(legend);
    for (const s of series) {
      legend.append(h('span', { class: 'k' },
        h('span', { class: kind === 'rect' ? `key-rect bg${s.cls}` : `key-line bc${s.cls}`, 'aria-hidden': 'true' }), s.name));
    }
  }

  /**
   * spec: {series: [{name, cls, points: [[x, y|null]], marker}], x: {type: 'time'|'linear'|'band',
   * min, max, labels, ticks, fmt, tipFmt, name}, y: {fmt, max, title}, height, empty, aria}
   */
  function lineChart(host, spec) {
    const P = chartParts(host);
    host._redraw = () => drawLine(host, spec);
    host._table = () => lineTable(spec);
    drawLine(host, spec);
    if (P.det.open) renderTable(P.tw, lineTable(spec));
  }

  function lineTable(spec) {
    const xsSet = new Set();
    for (const s of spec.series) for (const p of s.points) if (p[1] != null) xsSet.add(p[0]);
    const xs = [...xsSet].sort((a, b) => a - b);
    const fx = spec.x.tipFmt || spec.x.fmt || String;
    const rows = xs.map((x) => [fx(x), ...spec.series.map((s) => {
      const p = s.points.find((q) => q[0] === x);
      return p && p[1] != null ? (spec.y.tableFmt || spec.y.fmt)(p[1]) : null;
    })]);
    return { cols: [spec.x.name || 'x', ...spec.series.map((s) => s.name)], rows, num: [false, ...spec.series.map(() => true)] };
  }

  function drawLine(host, spec) {
    const P = host._parts;
    const W = Math.max(260, P.plot.clientWidth || 600);
    P.width = P.plot.clientWidth;
    const H = spec.height || 200;
    const series = spec.series;
    const has = (s) => s.points.some((p) => p[1] != null && isNum(p[1]));
    const visible = series.filter(has);
    if (series.length >= 2) legendItems(P.legend, series, 'line'); else clear(P.legend);

    const ys = visible.flatMap((s) => s.points.map((p) => p[1]).filter(isNum));
    let ymax = spec.y.max != null ? spec.y.max : (ys.length ? Math.max(...ys) : 1);
    if (!(ymax > 0)) ymax = 1;
    const yt = spec.y.max != null ? niceTicks(0, spec.y.max, spec.y.tickCount || 4) : niceTicks(0, ymax * 1.05, 4);
    const ydec = tickDecimals(yt.ticks);
    const ytick = (t) => (spec.y.tick ? spec.y.tick(t, ydec) : fmtTick(t, ydec));
    const ylabels = yt.ticks.map(ytick);
    const ml = Math.max(...ylabels.map((l) => textW(l))) + 12;
    const direct = visible.length >= 1 && visible.length <= 4 && !spec.noDirect;
    const lastOf = (s) => { for (let i = s.points.length - 1; i >= 0; i--) if (isNum(s.points[i][1])) return s.points[i]; return null; };
    const dlText = (s) => { const l = lastOf(s); if (!l) return ''; return visible.length > 1 ? `${s.short || s.name} ${spec.y.fmt(l[1])}` : spec.y.fmt(l[1]); };
    const mr = direct ? Math.min(150, Math.max(...visible.map((s) => textW(dlText(s), 11.5))) + 14) : 12;
    const mt = 8;
    const mb = 22;
    const iw = Math.max(40, W - ml - mr);
    const ih = H - mt - mb;

    let xpos;
    let xticks;
    let xvals;
    if (spec.x.type === 'band') {
      const n = spec.x.labels.length;
      const step = iw / Math.max(1, n);
      xpos = (i) => ml + step * (i + 0.5);
      xticks = spec.x.labels.map((l, i) => ({ v: i, label: l }));
      xvals = spec.x.labels.map((_, i) => i);
    } else {
      const x0 = spec.x.min;
      const x1 = spec.x.max;
      xpos = (v) => ml + (x1 === x0 ? iw / 2 : ((v - x0) / (x1 - x0)) * iw);
      xticks = spec.x.type === 'time' ? timeTicks(x0, x1, iw) : (spec.x.ticks || []).map((v) => ({ v, label: (spec.x.fmt || String)(v) }));
      const set = new Set();
      for (const s of visible) for (const p of s.points) if (isNum(p[1])) set.add(p[0]);
      xvals = [...set].sort((a, b) => a - b);
    }
    const ypos = (v) => mt + ih - ((v - yt.lo) / (yt.hi - yt.lo)) * ih;

    const svg = sv('svg', { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img', 'aria-label': spec.aria || 'chart', tabindex: visible.length ? 0 : null });
    for (const t of yt.ticks) {
      const y = Math.round(ypos(t)) + 0.5;
      svg.append(sv('line', { class: t === yt.lo ? 'ax' : 'gl', x1: ml, x2: ml + iw, y1: y, y2: y }));
      svg.append(sv('text', { class: 'tick', x: ml - 6, y: y + 4, 'text-anchor': 'end' }, ytick(t)));
    }
    let lastRight = -Infinity;
    for (const t of xticks) {
      const x = xpos(t.v);
      const w = textW(t.label);
      if (x - w / 2 < lastRight + 6) continue; // never overlap tick labels
      lastRight = x + w / 2;
      svg.append(sv('text', { class: 'tick', x, y: H - 6, 'text-anchor': 'middle' }, t.label));
    }
    if (spec.refs) for (const r of spec.refs) {
      let d = '';
      r.points.forEach((p, i) => { d += (i ? 'L' : 'M') + xpos(p[0]).toFixed(1) + ',' + ypos(Math.min(p[1], yt.hi)).toFixed(1); });
      svg.append(sv('path', { class: 'ref', d }));
    }
    if (!visible.length) {
      svg.append(sv('text', { class: 'empty', x: ml + iw / 2, y: mt + ih / 2, 'text-anchor': 'middle' }, spec.empty || 'No data yet.'));
    }
    for (const s of series) {
      let d = '';
      let pen = false;
      const pts = s.points;
      for (let i = 0; i < pts.length; i++) {
        const [x, y] = pts[i];
        if (!isNum(y)) { pen = false; continue; }
        d += (pen ? 'L' : 'M') + xpos(x).toFixed(1) + ',' + ypos(y).toFixed(1);
        pen = true;
      }
      if (d) svg.append(sv('path', { class: `ln k${s.cls}`, d }));
      for (let i = 0; i < pts.length; i++) {
        const [x, y] = pts[i];
        if (!isNum(y)) continue;
        const lonely = !(i > 0 && isNum(pts[i - 1][1])) && !(i < pts.length - 1 && isNum(pts[i + 1][1]));
        const last = lastOf(s) === pts[i];
        if (s.marker || lonely || (direct && last)) svg.append(sv('circle', { class: `mk f${s.cls}`, cx: xpos(x), cy: ypos(y), r: 4 }));
      }
    }
    if (direct) {
      const labels = visible.map((s) => { const l = lastOf(s); return { s, x: xpos(l[0]), y: ypos(l[1]), text: dlText(s) }; });
      labels.sort((a, b) => a.y - b.y);
      const collide = labels.some((l, i) => i > 0 && l.y - labels[i - 1].y < 13);
      if (!collide || labels.length === 1) {
        for (const l of labels) {
          svg.append(sv('text', { class: 'dlabel', x: Math.min(l.x + 8, W - 2), y: l.y + 4, 'text-anchor': l.x + 8 + textW(l.text, 11.5) > W ? 'end' : 'start' }, l.text));
        }
      }
    }
    // Hover / keyboard layer.
    const layer = sv('g', { 'aria-hidden': 'true' });
    svg.append(layer);
    const hit = sv('rect', { class: 'hitbox', x: ml, y: mt, width: iw, height: ih });
    svg.append(hit);
    const show = (idx) => {
      clear(layer);
      if (idx == null || !xvals.length) { P.tip.hidden = true; return; }
      idx = Math.max(0, Math.min(xvals.length - 1, idx));
      host._hoverIdx = idx;
      host._hoverX = xvals[idx];
      const xv = xvals[idx];
      const x = Math.round(xpos(xv)) + 0.5;
      layer.append(sv('line', { class: 'xh', x1: x, x2: x, y1: mt, y2: mt + ih }));
      clear(P.tip);
      const fx = spec.x.tipFmt || spec.x.fmt || String;
      P.tip.append(h('div', { class: 'th', text: spec.x.type === 'band' ? spec.x.labels[xv] : fx(xv) }));
      for (const s of series) {
        const p = s.points.find((q) => q[0] === xv);
        const v = p ? p[1] : null;
        if (isNum(v)) layer.append(sv('circle', { class: `mk f${s.cls}`, cx: xpos(xv), cy: ypos(v), r: 4.5 }));
        P.tip.append(h('div', { class: 'tr' }, h('span', { class: `key-line bc${s.cls}`, 'aria-hidden': 'true' }),
          h('strong', { text: isNum(v) ? (spec.y.tipFmt || spec.y.fmt)(v) : '–' }), h('span', { class: 'n', text: s.name })));
      }
      if (spec.tipExtra) for (const line of spec.tipExtra(xv)) P.tip.append(h('div', { class: 'th', text: line }));
      P.tip.hidden = false;
      const tw = P.tip.offsetWidth || 160;
      let left = x + 12;
      if (left + tw > W) left = Math.max(0, x - 12 - tw);
      P.tip.style.left = left + 'px';
      P.tip.style.top = mt + 'px';
    };
    const nearest = (px) => {
      let best = null;
      let bd = Infinity;
      xvals.forEach((v, i) => { const d = Math.abs(xpos(v) - px); if (d < bd) { bd = d; best = i; } });
      return best;
    };
    svg.addEventListener('pointermove', (e) => {
      const r = svg.getBoundingClientRect();
      host._hovering = true;
      show(nearest(((e.clientX - r.left) / r.width) * W));
    });
    svg.addEventListener('pointerleave', () => { host._hovering = false; if (document.activeElement !== svg) show(null); });
    svg.addEventListener('focus', () => { host._hovering = true; show(host._hoverIdx != null ? host._hoverIdx : xvals.length - 1); });
    svg.addEventListener('blur', () => { host._hovering = false; show(null); });
    svg.addEventListener('keydown', (e) => {
      const i = host._hoverIdx != null ? host._hoverIdx : xvals.length - 1;
      if (e.key === 'ArrowLeft') { show(i - 1); e.preventDefault(); } else if (e.key === 'ArrowRight') { show(i + 1); e.preventDefault(); } else if (e.key === 'Home') { show(0); e.preventDefault(); } else if (e.key === 'End') { show(xvals.length - 1); e.preventDefault(); } else if (e.key === 'Escape') { show(null); }
    });
    const hadFocus = P.svg && document.activeElement === P.svg;
    if (P.svg) P.svg.replaceWith(svg); else P.plot.insertBefore(svg, P.tip);
    P.svg = svg;
    if (hadFocus) svg.focus({ preventScroll: true });
    if (host._hovering && host._hoverX != null && xvals.length) {
      const i = xvals.indexOf(host._hoverX);
      show(i >= 0 ? i : xvals.length - 1);
    } else {
      P.tip.hidden = true;
    }
  }

  /** Horizontal grouped bars. spec: {series: [{name, cls}], groups: [{label, bars: [{s, v, tip: []}]}], fmt, aria}. */
  function barChart(host, spec) {
    const P = chartParts(host);
    host._redraw = () => drawBars(host, spec);
    host._table = () => ({
      cols: ['', ...spec.series.map((s) => s.name)],
      rows: spec.groups.map((g) => [g.label, ...spec.series.map((_, si) => { const b = g.bars.find((x) => x.s === si); return b && isNum(b.v) ? spec.fmt(b.v) : null; })]),
      num: [false, ...spec.series.map(() => true)],
    });
    drawBars(host, spec);
    if (P.det.open) renderTable(P.tw, host._table());
  }

  function drawBars(host, spec) {
    const P = host._parts;
    const W = Math.max(240, P.plot.clientWidth || 400);
    P.width = P.plot.clientWidth;
    if (spec.series.length >= 2 && !spec.noLegend) legendItems(P.legend, spec.series, 'rect'); else clear(P.legend);
    const thick = 14;
    const gap = 2;
    const groupGap = 12;
    const ml = Math.max(...spec.groups.map((g) => textW(g.label, 12)), 10) + 12;
    const vals = spec.groups.flatMap((g) => g.bars.map((b) => b.v)).filter(isNum);
    const xt = niceTicks(0, (vals.length ? Math.max(...vals) : 1) * 1.02, 4);
    const mr = Math.max(...vals.map((v) => textW(spec.fmt(v), 11.5)), 20) + 12;
    const iw = Math.max(40, W - ml - mr);
    const mt = 4;
    let y = mt;
    const rows = [];
    for (const g of spec.groups) {
      const n = g.bars.length;
      rows.push({ g, y });
      y += n * thick + (n - 1) * gap + groupGap;
    }
    const ih = y - groupGap - mt;
    const H = ih + mt + 24;
    const xpos = (v) => ml + (v / xt.hi) * iw;
    const svg = sv('svg', { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img', 'aria-label': spec.aria || 'bar chart' });
    for (const t of xt.ticks) {
      const x = Math.round(xpos(t)) + 0.5;
      svg.append(sv('line', { class: t === 0 ? 'ax' : 'gl', x1: x, x2: x, y1: mt, y2: mt + ih }));
      svg.append(sv('text', { class: 'tick', x, y: H - 6, 'text-anchor': 'middle' }, fmtTick(t, tickDecimals(xt.ticks))));
    }
    const showTip = (b, g, bx, by) => {
      clear(P.tip);
      P.tip.append(h('div', { class: 'th', text: g.label }));
      P.tip.append(h('div', { class: 'tr' }, h('span', { class: `key-rect bg${spec.series[b.s].cls}`, 'aria-hidden': 'true' }),
        h('strong', { text: spec.fmt(b.v) }), h('span', { class: 'n', text: spec.series[b.s].name })));
      for (const line of b.tip || []) P.tip.append(h('div', { class: 'th', text: line }));
      P.tip.hidden = false;
      const tw = P.tip.offsetWidth || 160;
      let left = bx + 10;
      if (left + tw > W) left = Math.max(0, W - tw);
      P.tip.style.left = left + 'px';
      P.tip.style.top = Math.max(0, by - 8) + 'px';
    };
    for (const { g, y: gy } of rows) {
      const n = g.bars.length;
      const gh = n * thick + (n - 1) * gap;
      svg.append(sv('text', { class: 'tick', x: ml - 8, y: gy + gh / 2 + 4, 'text-anchor': 'end' }, g.label));
      g.bars.forEach((b, i) => {
        if (!isNum(b.v)) return;
        const by = gy + i * (thick + gap);
        const w = Math.max(1, xpos(b.v) - ml);
        const r = Math.min(4, w, thick / 2);
        const d = `M${ml},${by}H${ml + w - r}Q${ml + w},${by} ${ml + w},${by + r}V${by + thick - r}Q${ml + w},${by + thick} ${ml + w - r},${by + thick}H${ml}Z`;
        const lbl = `${g.label}, ${spec.series[b.s].name}: ${spec.fmt(b.v)}`;
        const grp = sv('g', { class: 'bar-g', tabindex: 0, role: 'img', 'aria-label': lbl });
        grp.append(sv('rect', { class: 'hitbox', x: ml, y: by - 1, width: Math.max(w, 24), height: thick + 2 }));
        grp.append(sv('path', { class: `bar f${spec.series[b.s].cls}`, d }));
        grp.addEventListener('pointerenter', () => showTip(b, g, ml + w, by));
        grp.addEventListener('focus', () => showTip(b, g, ml + w, by));
        grp.addEventListener('pointerleave', () => { P.tip.hidden = true; });
        grp.addEventListener('blur', () => { P.tip.hidden = true; });
        svg.append(grp);
        svg.append(sv('text', { class: 'dlabel', x: ml + w + 5, y: by + thick / 2 + 4 }, spec.fmt(b.v)));
      });
    }
    if (P.svg) P.svg.replaceWith(svg); else P.plot.insertBefore(svg, P.tip);
    P.svg = svg;
  }

  /** Signing-window timeline: bars from open to close (or now), compromise ticks below. */
  function windowsChart(host, spec) {
    const P = chartParts(host);
    host._redraw = () => drawWindows(host, spec);
    host._table = () => ({
      cols: ['key epoch', 'opened', 'closed', 'duration', 'refreshes during', 'keys held at open'],
      rows: spec.windows.map((w) => [String(w.key_epoch), hms(w.opened_ts_ms), w.closed_ts_ms ? hms(w.closed_ts_ms) : 'open',
        fmtMs(w.closed_ts_ms ? w.duration_ms : Date.now() - w.opened_ts_ms), fmtInt(w.refreshes_during), ids(w.keys_held_at_open)]),
      num: [true, false, false, true, true, false],
    });
    drawWindows(host, spec);
    if (P.det.open) renderTable(P.tw, host._table());
  }

  function drawWindows(host, spec) {
    const P = host._parts;
    const W = Math.max(260, P.plot.clientWidth || 600);
    P.width = P.plot.clientWidth;
    clear(P.legend);
    P.legend.append(
      h('span', { class: 'k' }, h('span', { class: 'key-rect bgcrit', 'aria-hidden': 'true' }), status('critical', ICON.critical, 'signing window: adversary holds t current keys')),
      h('span', { class: 'k' }, h('span', { class: 'key-rect bgref', 'aria-hidden': 'true' }), 'simulated compromise of one node'));
    const H = 74;
    const ml = 8;
    const mr = 8;
    const iw = W - ml - mr;
    const { x0, x1 } = spec;
    const xpos = (t) => ml + ((Math.min(Math.max(t, x0), x1) - x0) / (x1 - x0)) * iw;
    const svg = sv('svg', { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img', 'aria-label': spec.aria });
    svg.append(sv('line', { class: 'ax', x1: ml, x2: ml + iw, y1: 52.5, y2: 52.5 }));
    let lastRight = -Infinity;
    for (const t of timeTicks(x0, x1, iw)) {
      const x = xpos(t.v);
      const w = textW(t.label);
      if (x - w / 2 < lastRight + 6) continue;
      lastRight = x + w / 2;
      svg.append(sv('line', { class: 'gl', x1: Math.round(x) + 0.5, x2: Math.round(x) + 0.5, y1: 6, y2: 52 }));
      svg.append(sv('text', { class: 'tick', x, y: H - 6, 'text-anchor': 'middle' }, t.label));
    }
    let any = false;
    for (const w of spec.windows) {
      const end = w.closed_ts_ms || Date.now();
      if (end < x0 || w.opened_ts_ms > x1) continue;
      any = true;
      const a = xpos(w.opened_ts_ms);
      const b = Math.max(a + 2, xpos(end));
      const g = sv('g', { tabindex: 0, class: 'bar-g', role: 'img',
        'aria-label': `signing window in key epoch ${w.key_epoch}, ${w.closed_ts_ms ? 'closed after ' + fmtMs(w.duration_ms) : 'open for ' + fmtMs(end - w.opened_ts_ms)}` });
      g.append(sv('rect', { class: 'bar fcrit', x: a, y: 14, width: b - a, height: 16, rx: 3 }));
      const tipFn = () => {
        clear(P.tip);
        P.tip.append(h('div', { class: 'th', text: `key epoch ${w.key_epoch}` }));
        P.tip.append(h('div', { class: 'tr' }, h('strong', { text: fmtMs(w.closed_ts_ms ? w.duration_ms : end - w.opened_ts_ms) }), h('span', { class: 'n', text: w.closed_ts_ms ? 'closed by rotation' : 'still open' })));
        P.tip.append(h('div', { class: 'th', text: `opened ${hms(w.opened_ts_ms)}; keys held ${ids(w.keys_held_at_open)}` }));
        P.tip.append(h('div', { class: 'th', text: `refreshes during: ${fmtInt(w.refreshes_during)}` }));
        P.tip.hidden = false;
        const tw = P.tip.offsetWidth || 160;
        P.tip.style.left = Math.max(0, Math.min(a, W - tw)) + 'px';
        P.tip.style.top = '34px';
      };
      g.addEventListener('pointerenter', tipFn);
      g.addEventListener('focus', tipFn);
      g.addEventListener('pointerleave', () => { P.tip.hidden = true; });
      g.addEventListener('blur', () => { P.tip.hidden = true; });
      svg.append(g);
    }
    for (const c of spec.compromises) {
      if (c.ts < x0 || c.ts > x1) continue;
      any = true;
      const x = xpos(c.ts);
      svg.append(sv('path', { class: 'fref', d: `M${x},36L${x - 4},46L${x + 4},46Z` }));
    }
    if (!any) svg.append(sv('text', { class: 'empty', x: ml + iw / 2, y: 30, 'text-anchor': 'middle' }, 'No simulated compromise or signing window in this time range.'));
    if (P.svg) P.svg.replaceWith(svg); else P.plot.insertBefore(svg, P.tip);
    P.svg = svg;
  }

  // ------------------------------------------------------------------------------------------
  // API
  // ------------------------------------------------------------------------------------------
  class ApiError extends Error {
    constructor(status, message) { super(message); this.status = status; }
  }
  async function api(method, path, body, raw) {
    const opt = { method, headers: { accept: 'application/json' }, cache: 'no-store' };
    if (raw != null) { opt.body = raw; opt.headers['content-type'] = 'application/x-ndjson'; } else if (body !== undefined) { opt.body = JSON.stringify(body); opt.headers['content-type'] = 'application/json'; }
    let r;
    try { r = await fetch(path, opt); } catch (e) { S.apiDown = true; renderConn(); throw new ApiError(0, 'API unreachable'); }
    if (S.apiDown) { S.apiDown = false; renderConn(); }
    const text = await r.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch (e) { data = text; }
    if (!r.ok) throw new ApiError(r.status, (data && data.error) || `HTTP ${r.status}`);
    return data;
  }
  const errText = (e) => (e instanceof ApiError && e.status ? `${e.message} (HTTP ${e.status})` : String(e && e.message ? e.message : e));

  // ------------------------------------------------------------------------------------------
  // State
  // ------------------------------------------------------------------------------------------
  const S = {
    config: null, network: null, nodes: [], epochs: null, metrics: null, adversary: null, workload: null,
    reports: null, txRecent: [], txs: [], events: [], lastSeq: 0, lastTs: 0, coverageStart: null,
    nodeAct: {}, bytes: [], lastBytes: null, sse: 'connecting', apiDown: false, feedPaused: false,
    feedFilter: new Set(FEED_GROUPS.map((g) => g.id)), formDirty: false, results: new Map(),
    simJob: null, benchJob: null, simRunId: null, benchRunId: null, flash: new Map(), pageLoad: Date.now(),
  };
  const typeGroup = {};
  for (const g of FEED_GROUPS) for (const t of g.types) typeGroup[t] = g;

  // ------------------------------------------------------------------------------------------
  // Theme
  // ------------------------------------------------------------------------------------------
  function applyTheme(v) {
    if (v === 'light' || v === 'dark') document.documentElement.setAttribute('data-theme', v);
    else document.documentElement.removeAttribute('data-theme');
  }
  function initTheme() {
    let saved = 'auto';
    try { saved = localStorage.getItem('qstate-theme') || 'auto'; } catch (e) { /* storage disabled */ }
    const q = new URLSearchParams(location.search).get('theme');
    if (q === 'light' || q === 'dark' || q === 'auto') saved = q;
    $('theme').value = saved;
    applyTheme(saved);
    $('theme').addEventListener('change', () => {
      const v = $('theme').value;
      applyTheme(v);
      try { localStorage.setItem('qstate-theme', v); } catch (e) { /* storage disabled */ }
    });
  }

  // ------------------------------------------------------------------------------------------
  // Header / summary
  // ------------------------------------------------------------------------------------------
  function renderConn() {
    const el = clear($('conn'));
    if (S.apiDown) el.append(status('critical', ICON.critical, 'API unreachable'));
    else if (S.sse === 'live') el.append(status('good', ICON.good, 'live events'));
    else if (S.sse === 'reconnecting') el.append(status('serious', ICON.serious, 'events reconnecting'));
    else el.append(status('neutral', ICON.neutral, S.sse));
  }

  function phaseStatus(p) {
    const ph = p && (p.phase || p);
    if (ph === 'ready') return status('good', ICON.good, 'ready');
    if (ph === 'error') return status('critical', ICON.critical, 'error');
    if (ph === 'setting-up') return status('serious', ICON.serious, 'setting up');
    return status('neutral', ICON.neutral, String(ph || 'unknown').replace(/-/g, ' '));
  }

  function renderSummary() {
    const n = S.network;
    const m = S.metrics;
    const el = clear($('summary-tiles'));
    if (!n) { el.append(tile('Network', 'waiting for the API')); return; }
    $('mode-pill').textContent = `${n.mode} mode`;
    const detail = n.phase && n.phase.detail ? n.phase.detail : null;
    el.append(
      tile('Network', phaseStatus(n.phase), detail),
      tile('Committee', `${n.threshold} of ${n.nodes}`, h('span', null, h('code', { text: n.suite }), `, NIST category ${n.nist_category}`)),
      tile('Key epoch', fmtInt(n.key_epoch), `custody epoch ${fmtInt(n.custody_epoch)}`),
      tile('Refreshes', fmtInt(n.refreshes_total), S.config ? `${fmtInt(n.refreshes_since_rotation)} since rotation (rotate every ${fmtInt(S.config.network.rotation_every_refreshes)})` : null),
      tile('Rotations', fmtInt(n.rotations), n.redeal_pending ? 'custody re-deal pending' : null),
      tile('Alive nodes', `${(n.alive || []).length} / ${n.nodes}`, (n.crashed || []).length ? `crashed: ${ids(n.crashed)}` : 'none crashed'),
      tile('Can sign', yesNo(n.can_sign), 'at least t alive key holders'),
      tile('Can refresh', yesNo(n.can_refresh), 'at least t custody holders'),
      tile('Key set fingerprint', h('span', { class: 'mono', title: n.keyset_fingerprint || '', text: fp(n.keyset_fingerprint, 16) }), 'hash of the current public key set', 'tile-mono'),
    );
    if (m) {
      const t = m.transactions || {};
      el.append(
        tile('Authorized transactions', fmtInt(t.authorized), `of ${fmtInt(t.total)} submitted`),
        tile('Throughput', isNum(t.throughput_authorized_per_s) ? `${fmtNum(t.throughput_authorized_per_s)} tx/s` : '–', 'authorized, first to last submission'),
      );
      const pc = m.process && m.process.coordinator;
      if (pc) {
        const recent = isNum(pc.cores_busy_recent);
        el.append(tile('Process CPU', recent ? `${fmtNum(pc.cores_busy_recent)} cores` : (isNum(pc.cores_busy) ? `${fmtNum(pc.cores_busy)} cores` : '–'),
          `${recent ? 'since the previous sample' : 'average since start'}; average since start ${isNum(pc.cores_busy) ? fmtNum(pc.cores_busy) : '–'}; ${fmtInt(pc.logical_cores)} logical cores${m.process.shared_process ? '; lab: all nodes in this process' : ''}`));
        el.append(tile('Process memory (RSS)', fmtBytes(pc.rss_bytes), `peak sampled ${fmtBytes(pc.peak_rss_bytes_sampled)}`));
      }
    }
  }

  // ------------------------------------------------------------------------------------------
  // Nodes
  // ------------------------------------------------------------------------------------------
  function selectedManualCaps() {
    return [...document.querySelectorAll('#cap-manual input:checked')].map((i) => i.value);
  }
  async function nodeAction(id, what) {
    msg('nodes-msg', `${what} node ${id}…`, true);
    try {
      let r;
      if (what === 'compromise') {
        const caps = selectedManualCaps();
        r = await api('POST', `/api/v1/nodes/${id}/compromise`, caps.length ? { capabilities: caps } : {});
        const a = r.assessment || {};
        msg('nodes-msg', `Simulated compromise of node ${id}: can sign now: ${a.can_sign ? 'yes' : 'no'}; keys held ${ids(a.keys_held_current)}. (${LABEL})`, true);
      } else {
        r = await api('POST', `/api/v1/nodes/${id}/${what}`);
        if (what === 'crash') msg('nodes-msg', `Node ${id} crashed (simulated: its memory was wiped).`, true);
        else msg('nodes-msg', `Node ${id} recovery: ${r && r.ok === false ? 'failed' : 'done'}${r && r.reason ? ' (' + r.reason + ')' : ''}.`, r && r.ok !== false);
      }
      refreshSoon('core');
      refreshSoon('adversary');
    } catch (e) {
      msg('nodes-msg', `${what} node ${id}: ${errText(e)}`, false);
    }
  }

  // Node cards are patched in place (rebuilt only when the node set or a node's liveness changes), so
  // a button is never replaced under the pointer between mousedown and click.
  const nodeCards = new Map();
  function nodeCard(nd) {
    const alive = nd.status === 'alive';
    const dd = {};
    const dt = {};
    const row = (k, label) => [(dt[k] = h('dt', { text: label })), (dd[k] = h('dd'))];
    const card = h('article', { class: 'node' + (alive ? '' : ' crashed'), 'aria-label': `node ${nd.id}` },
      h('div', { class: 'head' }, h('span', { class: 'name', text: `Node ${nd.id}` }),
        alive ? status('good', ICON.good, 'alive') : status('critical', ICON.critical, 'crashed')),
      h('dl', null, row('key', 'key'), row('epoch', 'key epoch'), row('custody', 'custody'), row('signed', 'signed'),
        row('comp', 'compromised'), row('err', 'last error')),
      (dd.act = h('p', { class: 'act' })),
      h('div', { class: 'btns' },
        alive
          ? h('button', { type: 'button', class: 'small', 'aria-label': `Crash node ${nd.id}`, onclick: () => nodeAction(nd.id, 'crash') }, 'Crash')
          : h('button', { type: 'button', class: 'small', 'aria-label': `Recover node ${nd.id}`, onclick: () => nodeAction(nd.id, 'recover') }, 'Recover'),
        h('button', { type: 'button', class: 'small', 'aria-label': `Simulate a compromise of node ${nd.id}`, onclick: () => nodeAction(nd.id, 'compromise') }, 'Compromise')));
    dd.key.classList.add('mono');
    return { card, dd, dt, alive };
  }
  function setText(el, text, title) {
    if (el.textContent !== text || el.firstElementChild) { clear(el); el.textContent = text; }
    if (title != null) el.title = title;
  }
  function setNode(el, node) { clear(el).append(node); }

  function renderNodes() {
    const grid = $('node-grid');
    const nodes = S.nodes || [];
    const capIds = new Set((S.adversary && S.adversary.captures || []).map((c) => c.node));
    $('nodes-meta').textContent = S.network ? `${(S.network.alive || []).length} alive, ${(S.network.crashed || []).length} crashed${S.network.redeal_pending ? ', custody re-deal pending' : ''}` : '';
    if (!nodes.length) {
      nodeCards.clear();
      clear(grid).append(h('p', { class: 'muted', text: 'No nodes yet (the network is being set up).' }));
      return;
    }
    const want = nodes.map((n) => `${n.id}:${n.status}`).join(',');
    if (grid._shape !== want) {
      grid._shape = want;
      nodeCards.clear();
      clear(grid);
      for (const nd of nodes) { const c = nodeCard(nd); nodeCards.set(nd.id, c); grid.append(c.card); }
    }
    const now = Date.now();
    for (const nd of nodes) {
      const c = nodeCards.get(nd.id);
      if (!c) continue;
      const act = S.nodeAct[nd.id];
      c.card.classList.toggle('flash', (S.flash.get(nd.id) || 0) > now);
      setText(c.dd.key, fp(nd.key_fingerprint, 10), nd.key_fingerprint || '');
      setText(c.dd.epoch, nd.key_epoch == null ? '–' : String(nd.key_epoch));
      if (nd.has_custody) setText(c.dd.custody, `epoch ${nd.custody_epoch == null ? '–' : nd.custody_epoch}`);
      else if (!c.dd.custody.firstElementChild) setNode(c.dd.custody, status('serious', ICON.serious, 'no shares'));
      setText(c.dd.signed, `${fmtInt(nd.signatures)}${nd.refusals ? `, ${fmtInt(nd.refusals)} refused` : ''}`);
      const compText = nd.compromised ? `${fmtInt(nd.compromised)}× (simulated)` : (capIds.has(nd.id) ? 'earlier' : 'never');
      if (nd.compromised) { if (c.dd.comp.textContent.indexOf(compText) < 0) setNode(c.dd.comp, status('serious', ICON.serious, compText)); } else setText(c.dd.comp, compText);
      setText(c.dd.act, act ? `Last activity: ${act.what}, ${ago(act.ts)}` : 'Last activity: none seen yet', act ? new Date(act.ts).toISOString() : '');
      setText(c.dd.err, nd.last_error || '');
      c.dd.err.hidden = !nd.last_error;
      c.dt.err.hidden = !nd.last_error;
    }
  }

  // ------------------------------------------------------------------------------------------
  // Transactions: outcomes, throughput and latency over time, server summaries, recent table
  // ------------------------------------------------------------------------------------------
  function rangeMs() { return Number($('range').value) || 300000; }

  function renderOutcomes() {
    const el = clear($('outcomes'));
    const o = (S.metrics && S.metrics.transactions && S.metrics.transactions.outcomes) || {};
    const groups = { authorized: 0, rejected: 0, failed: 0 };
    const reasons = [];
    for (const [k, v] of Object.entries(o)) {
      const head = k.split(':')[0].trim();
      if (head in groups) groups[head] += v; else groups.failed += v;
      reasons.push([k, v]);
    }
    const total = groups.authorized + groups.rejected + groups.failed;
    const segs = [
      ['authorized', 'good', ICON.good, 'authorized (t valid authorizations, applied to the ledger)'],
      ['rejected', 'critical', ICON.critical, 'rejected by the ledger (for example a replay)'],
      ['failed', 'serious', ICON.serious, 'failed (fewer than t valid authorizations)'],
    ];
    const bar = h('div', { class: 'segbar', role: 'img', 'aria-label': `Outcomes: ${segs.map(([k]) => `${k} ${groups[k]}`).join(', ')}` });
    if (!total) bar.append(h('div', { class: 'seg seg-empty', text: 'No transactions yet: start a workload or submit one.' }));
    for (const [k, cls] of segs) {
      if (!groups[k]) continue;
      const share = groups[k] / total;
      const seg = h('div', { class: `seg seg-${cls}`, title: `${k}: ${groups[k]} (${fmtPct(share, 1)})` });
      seg.style.flex = `${groups[k]} 1 0`;
      const label = shareLabel(share);
      if (textW(label, 12) + 14 < share * (el.clientWidth || 600)) { seg.textContent = label; seg.classList.add('lab'); }
      bar.append(seg);
    }
    el.append(bar);
    el.append(h('div', { class: 'legend' }, segs.map(([k, cls, ic, text]) => h('span', { class: 'k' }, status(cls, ic, `${text}: ${fmtInt(groups[k])}`)))));
    const other = reasons.filter(([k]) => k !== 'authorized');
    if (other.length) el.append(h('p', { class: 'small muted' }, 'By reason: ', other.map(([k, v]) => `${k} ×${v}`).join('; ')));
  }

  function txBins() {
    const range = rangeMs();
    const bin = Math.max(1000, Math.round(range / 60 / 1000) * 1000);
    const now = Date.now();
    const end = Math.floor(now / bin) * bin; // the bin in progress is left out
    const start = end - 60 * bin;
    const cover = Math.min(S.coverageStart != null ? S.coverageStart : S.pageLoad, S.pageLoad);
    const nb = Math.round((end - start) / bin);
    const counts = new Array(nb).fill(0);
    const lats = Array.from({ length: nb }, () => []);
    for (let i = S.txs.length - 1; i >= 0; i--) {
      const t = S.txs[i];
      if (t.ts < start) break;
      if (t.ts >= end) continue;
      const b = Math.floor((t.ts - start) / bin);
      if (t.outcome === 'authorized') { counts[b]++; lats[b].push(t.lat); }
    }
    const out = [];
    for (let b = 0; b < nb; b++) {
      const t0 = start + b * bin;
      const covered = t0 >= Math.floor(cover / bin) * bin;
      const sorted = lats[b].sort((x, y) => x - y);
      out.push({ t: t0 + bin / 2, t0, covered, rate: covered ? counts[b] / (bin / 1000) : null, n: sorted.length,
        p50: pct(sorted, 50), p95: pct(sorted, 95), p99: pct(sorted, 99) });
    }
    return { bins: out, bin, start, end };
  }

  function renderTxCharts() {
    const { bins, bin, start, end } = txBins();
    $('range-note').textContent = `${bin / 1000}-second bins; the bin in progress is not shown. Bins before this page's first event are left empty.`;
    lineChart($('chart-thr'), {
      series: [{ name: 'authorized per second', cls: '1', points: bins.map((b) => [b.t, b.rate]) }],
      x: { type: 'time', min: start, max: end, name: 'bin start', tipFmt: (t) => `${hms(t - bin / 2)} to ${hms(t + bin / 2)}` },
      y: { fmt: (v) => fmtNum(v, v < 10 ? 2 : 1), tipFmt: (v) => `${fmtNum(v)} tx/s`, tableFmt: (v) => fmtNum(v) },
      tipExtra: (t) => { const b = bins.find((x) => x.t === t); return b ? [`${b.n} authorized in this bin`] : []; },
      height: 190, empty: 'No transactions in this time range.', aria: 'Authorized transactions per second over time',
    });
    lineChart($('chart-lat'), {
      series: [
        { name: 'p50', cls: 'o1', points: bins.map((b) => [b.t, b.p50]) },
        { name: 'p95', cls: 'o2', points: bins.map((b) => [b.t, b.p95]) },
        { name: 'p99', cls: 'o3', points: bins.map((b) => [b.t, b.p99]) },
      ],
      x: { type: 'time', min: start, max: end, name: 'bin start', tipFmt: (t) => `${hms(t - bin / 2)} to ${hms(t + bin / 2)}` },
      y: { fmt: (v) => fmtNum(v, v < 10 ? 2 : 1), tipFmt: fmtMs, tableFmt: (v) => v.toFixed(3) },
      tipExtra: (t) => { const b = bins.find((x) => x.t === t); return b ? [`${b.n} samples${b.n && b.n < 100 ? ' (p99 of fewer than 100 samples is the maximum)' : ''}`] : []; },
      height: 190, empty: 'No authorized transactions in this time range.', aria: 'Authorization latency percentiles over time',
    });
  }

  function renderLatTiles() {
    const el = clear($('lat-tiles'));
    const m = S.metrics;
    if (!m) return;
    const L = m.latency_ms || {};
    const s = (k) => L[k] || {};
    const tx = s('tx_latency');
    el.append(
      tile('Authorization p50', fmtMs(tx.p50_ms), `${fmtInt(tx.count)} authorized samples`),
      tile('Authorization p95', fmtMs(tx.p95_ms)),
      tile('Authorization p99', fmtMs(tx.p99_ms), `max ${fmtMs(tx.max_ms)}`),
      tile('Node signing p50', fmtMs(s('node_sign').p50_ms), `${fmtInt(s('node_sign').count)} signatures; p99 ${fmtMs(s('node_sign').p99_ms)}`),
      tile('Verification p50', fmtMs(s('auth_verify').p50_ms), `${fmtInt(s('auth_verify').count)} at the coordinator`),
      tile('Refresh round p50', fmtMs(s('refresh_round').p50_ms), `${fmtInt(s('refresh_round').count)} rounds; p99 ${fmtMs(s('refresh_round').p99_ms)}`),
      tile('Rotation p50', fmtMs(s('rotation').p50_ms), `${fmtInt(s('rotation').count)} rotations`),
      tile('Recovery p50', fmtMs(s('recovery').p50_ms), `${fmtInt(s('recovery').count)} recoveries`),
    );
    const th = m.throughput || {};
    el.append(tile('Signing throughput', isNum(th.node_sign_ops_per_s_per_node) ? `${fmtNum(th.node_sign_ops_per_s_per_node)} /s` : '–', 'per node, 1 / mean, one core'));
    el.append(tile('Verification throughput', isNum(th.coordinator_verify_ops_per_s) ? `${fmtNum(th.coordinator_verify_ops_per_s)} /s` : '–', 'coordinator, 1 / mean, one core'));
    $('tx-meta').textContent = m.elapsed_s ? `metrics over ${fmtMs(m.elapsed_s * 1000)}` : '';
  }

  async function replayTx(seq) {
    try {
      const r = await api('POST', '/api/v1/transactions', { type: 'replay', seq });
      msg('tx-msg', `Replay of transaction #${seq}: ${r.outcome}${r.reason ? ' (' + r.reason + ')' : ''}.`, r.outcome !== 'authorized');
      refreshSoon('txs');
    } catch (e) { msg('tx-msg', `Replay of #${seq}: ${errText(e)}`, false); }
  }

  function outcomeStatus(o) {
    if (o === 'authorized') return status('good', ICON.good, 'authorized');
    if (o === 'rejected') return status('critical', ICON.critical, 'rejected');
    return status('serious', ICON.serious, o || 'unknown');
  }

  function renderTxTable() {
    const wrap = clear($('tx-table'));
    const rows = (S.txRecent || []).slice().reverse();
    if (!rows.length) { wrap.append(h('p', { class: 'small muted', text: 'No transactions yet.' })); return; }
    const head = h('tr', null, ['#', 'time', 'payload', 'outcome', 'reason', 'signers', 'key epoch', 'bytes', 'latency', ''].map((c, i) => h('th', { scope: 'col', class: [0, 6, 7, 8].includes(i) ? 'num' : null, text: c })));
    const body = rows.map((t) => h('tr', null,
      h('td', { class: 'num', text: String(t.seq) }), h('td', { text: hms(t.ts_ms) }),
      h('td', { text: t.payload + (t.replay_of != null ? ` of #${t.replay_of}` : '') }), h('td', null, outcomeStatus(t.outcome)),
      h('td', { class: 'wrap', text: t.reason || '' }), h('td', { text: ids(t.signers) }), h('td', { class: 'num', text: String(t.key_epoch) }),
      h('td', { class: 'num', text: fmtBytes(t.encoded_bytes) }), h('td', { class: 'num', text: fmtMs(t.latency_ms) }),
      h('td', null, t.outcome === 'authorized' && t.payload !== 'replay'
        ? h('button', { type: 'button', class: 'small', title: 'Submit the same signed transaction again (the ledger must refuse it)', onclick: () => replayTx(t.seq) }, 'Replay') : null)));
    wrap.append(h('table', { class: 'tbl' }, h('caption', { text: 'Newest first. "Replay" resubmits a stored signed transaction; the ledger must reject it.' }), h('thead', null, head), h('tbody', null, body)));
  }

  // ------------------------------------------------------------------------------------------
  // Bytes on the wire
  // ------------------------------------------------------------------------------------------
  function onMetrics(m) {
    const now = Date.now();
    const cats = (m.bytes && m.bytes.by_category) || {};
    if (S.lastBytes && now - S.lastBytes.t > 300) {
      const dt = (now - S.lastBytes.t) / 1000;
      const rates = {};
      for (const c of new Set([...Object.keys(cats), ...Object.keys(S.lastBytes.cats)])) {
        const cur = cats[c] || 0;
        const prev = S.lastBytes.cats[c] || 0;
        rates[c] = (cur >= prev ? cur - prev : cur) / dt; // a counter that went down was reset
      }
      S.bytes.push({ t: now, rates });
      if (S.bytes.length > 3000) S.bytes.shift();
    }
    S.lastBytes = { t: now, cats: { ...cats } };
  }

  function renderBytes() {
    const m = S.metrics;
    const tiles = clear($('bytes-tiles'));
    if (m && m.bytes) {
      const b = m.bytes;
      const cat = b.by_category || {};
      const total = Object.values(cat).reduce((a, x) => a + x, 0);
      tiles.append(
        tile('Per transaction', fmtBytes(b.per_transaction), 'signing requests + responses'),
        tile('Per refresh round', fmtBytes(b.per_refresh), 'deal, contributions, validate, commit'),
        tile('Per rotation', fmtBytes(b.per_rotation_excluding_tx), 'excluding custody re-deal transaction signing'),
        tile('Total so far', fmtBytes(total), BYTE_CATS.filter((c) => cat[c]).map((c) => `${c} ${fmtBytes(cat[c])}`).join(', ')));
    }
    const range = rangeMs();
    const now = Date.now();
    const pts = S.bytes.filter((p) => p.t >= now - range);
    const x0 = Math.max(now - range, S.bytes.length ? S.bytes[0].t - 1000 : now - range);
    const present = BYTE_CATS.filter((c) => pts.some((p) => (p.rates[c] || 0) > 0));
    const peak = Math.max(1, ...pts.flatMap((p) => present.map((c) => p.rates[c] || 0)));
    const k = Math.min(3, Math.max(0, Math.floor(Math.log(peak) / Math.log(1024))));
    const unit = ['B/s', 'KiB/s', 'MiB/s', 'GiB/s'][k];
    const div = Math.pow(1024, k);
    $('bytes-unit').textContent = `(${unit})`;
    const series = present.map((c) => ({ name: c, cls: String(BYTE_CATS.indexOf(c) + 1), points: pts.map((p) => [p.t, (p.rates[c] || 0) / div]) }));
    $('bytes-meta').textContent = pts.length ? `${pts.length} polls in range` : '';
    lineChart($('chart-bytes'), {
      series,
      x: { type: 'time', min: x0, max: now, name: 'poll time', tipFmt: (t) => hms(t) },
      y: { fmt: (v) => `${fmtNum(v, v < 10 ? 2 : 1)} ${unit}`, tipFmt: (v) => `${fmtBytes(v * div)}/s`, tableFmt: (v) => fmtNum(v * div, 0) },
      height: 200, empty: 'Collecting: rates appear after two polls of /api/v1/metrics.', aria: 'Bytes per second on the internal API by category',
    });
  }

  // ------------------------------------------------------------------------------------------
  // Adversary
  // ------------------------------------------------------------------------------------------
  function renderAdversary() {
    const a = S.adversary;
    if (!a) return;
    $('adv-label').textContent = a.label || LABEL;
    $('adv-evidence').textContent = `Evidence: ${a.evidence || 'unknown'}. ${a.model || ''}`;
    const as = a.assessment;
    const t = (as && as.threshold) || (S.network && S.network.threshold) || 0;
    const windows = a.windows || [];
    const range = rangeMs();
    const now = Date.now();
    let openNow = null;
    let inRange = 0;
    const from = Math.max(now - range, S.coverageStart != null ? S.coverageStart : S.pageLoad);
    const observed = Math.max(1, now - from);
    for (const w of windows) {
      const end = w.closed_ts_ms || now;
      if (!w.closed_ts_ms) openNow = w;
      inRange += Math.max(0, Math.min(end, now) - Math.max(w.opened_ts_ms, from));
    }
    const closed = windows.filter((w) => w.closed_ts_ms);
    const longest = windows.reduce((mx, w) => Math.max(mx, w.closed_ts_ms ? w.duration_ms : now - w.opened_ts_ms), 0);
    const tiles = clear($('adv-tiles'));
    tiles.append(
      tile('Simulated compromises', fmtInt(a.compromises)),
      tile('Can sign now', as ? (as.can_sign ? status('critical', ICON.critical, 'yes') : status('good', ICON.good, 'no')) : status('neutral', ICON.neutral, 'no data'), as ? `key epoch ${as.key_epoch}` : 'no compromise yet'),
      tile('Current keys held', as ? `${(as.keys_held_current || []).length + (as.keys_via_custody || []).length} of t = ${t}` : '–',
        as ? `read: ${ids(as.keys_held_current)}; via custody: ${ids(as.keys_via_custody)}` : null),
      tile('Seeds reconstructable', as ? fmtInt((as.seed_exposures || []).length) : '–', 'from t same-epoch custody shares'),
      tile('Signing window open', openNow ? status('critical', ICON.critical, fmtMs(now - openNow.opened_ts_ms)) : status('good', ICON.good, 'none'), openNow ? `since ${hms(openNow.opened_ts_ms)}, key epoch ${openNow.key_epoch}` : null),
      tile('Signing-capable time in range', fmtPct(inRange / observed, 1), `${fmtMs(inRange)} of ${fmtMs(observed)} observed`),
      tile('Windows', fmtInt(windows.length), `${closed.length} closed by rotation; longest ${fmtMs(longest)}`),
    );
    // Compromised nodes per key epoch (latest 10 epochs with captures).
    const caps = a.captures || [];
    const byEpoch = new Map();
    for (const c of caps) {
      const e = c.key_epoch == null ? 'none' : c.key_epoch;
      if (!byEpoch.has(e)) byEpoch.set(e, new Map());
      const mm = byEpoch.get(e);
      if (!mm.has(c.node)) mm.set(c.node, []);
      mm.get(c.node).push(c);
    }
    const n = (S.network && S.network.nodes) || 0;
    const mx = clear($('adv-matrix'));
    if (!byEpoch.size) {
      mx.append(h('p', { class: 'small muted', text: 'No simulated compromise yet. Use "Compromise" on a node, or set an automatic schedule in Parameters.' }));
    } else {
      const epochs = [...byEpoch.keys()].sort((x, y) => (y === 'none') - (x === 'none') || y - x).slice(0, 10);
      const head = h('tr', null, h('th', { class: 'rowh', scope: 'col', text: 'key epoch' }), Array.from({ length: n }, (_, i) => h('th', { scope: 'col', text: String(i + 1) })), h('th', { scope: 'col', text: 'nodes vs t' }));
      const body = epochs.map((e) => {
        const mm = byEpoch.get(e);
        const k = mm.size;
        return h('tr', null, h('th', { class: 'rowh', scope: 'row', text: String(e) }),
          Array.from({ length: n }, (_, i) => {
            const c = mm.get(i + 1);
            if (!c) return h('td', { 'aria-label': `node ${i + 1}: not compromised` });
            const cust = [...new Set(c.map((x) => x.custody_epoch).filter((x) => x != null))];
            return h('td', { class: 'hit', title: `node ${i + 1}: ${c.length} capture(s); custody epoch(s) ${cust.join(', ') || 'none'}; read ${[...new Set(c.flatMap((x) => x.capabilities || []))].join(', ')}`, 'aria-label': `node ${i + 1}: compromised` }, '●');
          }),
          h('td', { class: 'sum' }, k >= t ? status('critical', ICON.critical, `${k} ≥ t`) : status('neutral', ICON.neutral, `${k} < t`)));
      });
      mx.append(h('table', { class: 'matrix' }, h('caption', { class: 'vh', text: 'Simulated compromises by key epoch and node' }), h('thead', null, head), h('tbody', null, body)));
      mx.append(h('p', { class: 'hint', text: '● = node captured during that key epoch (hover for custody epochs). Shares combine only within one custody epoch; keys sign only within one key epoch.' }));
    }
    // Assessment details.
    const ad = clear($('adv-assess'));
    if (!as) {
      ad.append(h('p', { class: 'small muted', text: 'No assessment yet.' }));
    } else {
      const exposures = as.seed_exposures || [];
      const cross = as.cross_epoch_attempts || [];
      ad.append(h('dl', { class: 'kv' },
        h('dt', { text: 'can sign (key epoch ' + as.key_epoch + ')' }), h('dd', null, as.can_sign ? status('critical', ICON.critical, 'yes: holds t current keys') : status('good', ICON.good, 'no')),
        h('dt', { text: 'seeds reconstructable' }), h('dd', null, exposures.length
          ? exposures.slice(-6).map((x) => h('div', null, `node ${x.owner}'s seed from custody epoch ${x.custody_epoch} (key epoch ${x.key_epoch}), holders ${ids(x.holders)}`, x.proven === true ? ' — proven: rebuilt key matches' : x.proven === false ? ' — rebuilt key did NOT match' : ' — inferred'))
          : 'none'),
        h('dt', { text: 'cross-epoch share mixes' }), h('dd', null, cross.length
          ? `${cross.length} tried; ${cross.filter((c) => c.matched_real_key).length} matched a real key` + (cross.some((c) => c.matched_real_key) ? '' : ' (expected: refresh makes old shares useless)')
          : 'none tried'),
        h('dt', { text: 'forged-transaction proof' }), h('dd', null, as.proof
          ? (as.proof.ledger_validate_accepted ? status('critical', ICON.critical, `Ledger::validate accepted a forgery signed by ${ids(as.proof.signers)} (never applied)`) : status('good', ICON.good, `rejected: ${as.proof.detail || 'invalid'}`))
          : 'not attempted'),
        h('dt', { text: 'evidence' }), h('dd', { text: as.evidence || '' })));
    }
    $('adv-meta').textContent = `${fmtInt(caps.length)} captures shown`;
    windowsChart($('chart-windows'), {
      x0: now - range, x1: now, windows,
      compromises: caps.map((c) => ({ ts: c.ts_ms, node: c.node })),
      aria: 'Timeline of simulated compromises and signing windows',
    });
  }

  async function adversaryReset() {
    try {
      await api('POST', '/api/v1/adversary/reset');
      msg('adv-msg', 'Adversary state cleared (captures, assessment, windows).', true);
      refreshSoon('adversary');
    } catch (e) { msg('adv-msg', errText(e), false); }
  }

  // ------------------------------------------------------------------------------------------
  // Parameters
  // ------------------------------------------------------------------------------------------
  const PF = () => $('params-form');
  const field = (name) => PF().elements.namedItem(name);
  const STRUCTURAL = ['network.nodes', 'network.threshold', 'suite.mldsa', 'suite.slh'];

  function parseSuite(id) {
    const m = /^(?:mldsa(44|65|87))?(?:\+?slh-((?:shake|sha2)-(?:128|192|256)[sf]))?$/.exec(id || '');
    return m ? { mldsa: m[1] || '', slh: m[2] || '' } : { mldsa: '87', slh: 'shake-256f' };
  }
  function suiteId(mldsa, slh) {
    if (mldsa && slh) return `mldsa${mldsa}+slh-${slh}`;
    if (mldsa) return `mldsa${mldsa}`;
    if (slh) return `slh-${slh}`;
    return null;
  }
  function catOf(mldsa, slh) {
    const a = { 44: 2, 65: 3, 87: 5 }[mldsa];
    const b = slh ? { 128: 1, 192: 3, 256: 5 }[slh.split('-')[1].slice(0, 3)] : undefined;
    return a && b ? Math.min(a, b) : a || b;
  }
  function updateSuiteHint() {
    const ml = field('suite.mldsa').value;
    const sl = field('suite.slh').value;
    const id = suiteId(ml, sl);
    $('suite-hint').textContent = id
      ? `Suite ${id}: NIST category ${catOf(ml, sl)} as claimed by FIPS 204/205 for these parameter sets (a hybrid claims the lower). SLH-DSA "s" sets sign much more slowly than "f" sets.`
      : 'Choose at least one algorithm.';
  }

  function configValues(c) {
    const s = parseSuite(c.network.suite);
    return {
      'network.nodes': c.network.nodes, 'network.threshold': c.network.threshold, 'suite.mldsa': s.mldsa, 'suite.slh': s.slh,
      'network.refresh_interval_ms': c.network.refresh_interval_ms, 'network.rotation_every_refreshes': c.network.rotation_every_refreshes,
      'network.sign_fanout': c.network.sign_fanout, 'latency.mean_ms': c.latency.mean_ms, 'latency.jitter_ms': c.latency.jitter_ms,
      'latency.loss': c.latency.loss, 'latency.max_attempts': c.latency.max_attempts,
      'adversary.auto_every_refreshes': c.adversary.auto_every_refreshes, 'adversary.nodes_per_compromise': c.adversary.nodes_per_compromise,
      'adversary.strategy': c.adversary.strategy, 'adversary.fixed_nodes': (c.adversary.fixed_nodes || []).join(', '),
      'adversary.seed': c.adversary.seed, 'adversary.prove_with_signatures': !!c.adversary.prove_with_signatures,
    };
  }

  function fillParams(force) {
    const c = S.config;
    if (!c || (S.formDirty && !force)) return;
    const v = configValues(c);
    for (const [k, val] of Object.entries(v)) {
      const el = field(k);
      if (!el) continue;
      if (el.type === 'checkbox') el.checked = !!val; else el.value = String(val);
    }
    for (const box of document.querySelectorAll('#cap-auto input')) box.checked = (c.adversary.capabilities || []).includes(box.value);
    S.formDirty = false;
    markChanged();
    updateSuiteHint();
    $('params-meta').textContent = 'loaded from /api/v1/config';
  }

  function markChanged() {
    if (!S.config) return;
    const v = configValues(S.config);
    let dirty = false;
    let structural = false;
    for (const [k, val] of Object.entries(v)) {
      const el = field(k);
      if (!el) continue;
      const cur = el.type === 'checkbox' ? el.checked : el.value;
      const changed = el.type === 'checkbox' ? cur !== val : String(cur).trim() !== String(val);
      el.classList.toggle('changed', changed);
      if (changed) { dirty = true; if (STRUCTURAL.includes(k)) structural = true; }
    }
    const caps = [...document.querySelectorAll('#cap-auto input:checked')].map((i) => i.value).sort().join(',');
    if (caps !== [...(S.config.adversary.capabilities || [])].sort().join(',')) dirty = true;
    S.formDirty = dirty;
    $('apply-live').disabled = structural;
    $('apply-live').title = structural ? 'n, t and the suite change only with a reset' : '';
    $('params-meta').textContent = dirty ? (structural ? 'changed: needs a reset' : 'changed: not applied yet') : 'matches the running network';
  }

  function num(name, integer = true) {
    const raw = String(field(name).value).trim();
    if (raw === '') throw new Error(`${name} is empty`);
    const x = Number(raw);
    if (!Number.isFinite(x) || (integer && !Number.isInteger(x))) throw new Error(`${name}: ${raw} is not ${integer ? 'an integer' : 'a number'}`);
    return x;
  }
  function idList(raw) {
    const s = String(raw || '').trim();
    if (!s) return [];
    return s.split(/[\s,]+/).filter(Boolean).map((x) => { const n = Number(x); if (!Number.isInteger(n) || n < 0) throw new Error(`not a list of non-negative integers: ${s}`); return n; });
  }

  function livePatch() {
    return {
      network: {
        refresh_interval_ms: num('network.refresh_interval_ms'),
        rotation_every_refreshes: num('network.rotation_every_refreshes'),
        sign_fanout: field('network.sign_fanout').value,
      },
      latency: { mean_ms: num('latency.mean_ms', false), jitter_ms: num('latency.jitter_ms', false), loss: num('latency.loss', false), max_attempts: num('latency.max_attempts') },
      adversary: {
        auto_every_refreshes: num('adversary.auto_every_refreshes'),
        nodes_per_compromise: num('adversary.nodes_per_compromise'),
        strategy: field('adversary.strategy').value,
        fixed_nodes: idList(field('adversary.fixed_nodes').value),
        capabilities: [...document.querySelectorAll('#cap-auto input:checked')].map((i) => i.value),
        seed: num('adversary.seed'),
        prove_with_signatures: field('adversary.prove_with_signatures').checked,
      },
    };
  }

  async function applyLive() {
    let patch;
    try { patch = livePatch(); } catch (e) { msg('params-msg', e.message, false); return; }
    msg('params-msg', 'Applying…', true);
    try {
      S.config = await api('PUT', '/api/v1/config', patch);
      S.formDirty = false;
      fillParams(true);
      msg('params-msg', 'Applied to the running network (PUT /api/v1/config).', true);
      refreshSoon('core');
    } catch (e) { msg('params-msg', errText(e), false); }
  }

  async function applyReset() {
    let patch;
    try {
      patch = livePatch();
      const sid = suiteId(field('suite.mldsa').value, field('suite.slh').value);
      if (!sid) throw new Error('choose at least one signature algorithm');
      Object.assign(patch.network, { nodes: num('network.nodes'), threshold: num('network.threshold'), suite: sid });
    } catch (e) { msg('params-msg', e.message, false); return; }
    msg('params-msg', `Resetting to ${patch.network.threshold}-of-${patch.network.nodes}, ${patch.network.suite}…`, true);
    $('apply-reset').disabled = true;
    try {
      await api('POST', '/api/v1/network/reset', patch);
      S.nodeAct = {};
      S.config = await api('GET', '/api/v1/config');
      fillParams(true);
      msg('params-msg', 'Network reset (POST /api/v1/network/reset). New keys, new custody, new ledger.', true);
      refreshSoon('core');
      refreshSoon('adversary');
    } catch (e) { msg('params-msg', errText(e), false); } finally { $('apply-reset').disabled = false; }
  }

  function buildParamControls() {
    const sel = $('slh-select');
    for (const s of SLH_SETS) sel.append(h('option', { value: s, text: `SLH-DSA-${s.toUpperCase().replace('-', '-')}` }));
    const auto = $('cap-auto');
    for (const c of LAB_CAPS) auto.append(h('label', null, h('input', { type: 'checkbox', value: c }), c));
    const man = $('cap-manual');
    for (const c of LAB_CAPS) man.append(h('label', null, h('input', { type: 'checkbox', value: c, checked: c !== 'memory-snapshot' }), c));
    const simc = $('sim-caps');
    for (const c of SIM_CAPS) simc.append(h('label', null, h('input', { type: 'checkbox', name: 'cap', value: c, checked: c === 'read-shares' || c === 'read-seed' }), c));
    PF().addEventListener('input', () => { markChanged(); updateSuiteHint(); });
    PF().addEventListener('change', () => { markChanged(); updateSuiteHint(); });
    $('apply-live').addEventListener('click', applyLive);
    $('apply-reset').addEventListener('click', applyReset);
    $('params-reload').addEventListener('click', async () => {
      try { S.config = await api('GET', '/api/v1/config'); fillParams(true); msg('params-msg', 'Reloaded the running configuration.', true); } catch (e) { msg('params-msg', errText(e), false); }
    });
  }

  // ------------------------------------------------------------------------------------------
  // Workload and actions
  // ------------------------------------------------------------------------------------------
  function renderWorkload() {
    const w = S.workload;
    if (!w) return;
    const done = w.authorized + w.rejected + w.failed;
    $('wl-status').textContent = w.running
      ? `Running (${w.source}): ${fmtInt(w.submitted)} of ${fmtInt(w.target)} submitted; ${fmtInt(w.authorized)} authorized, ${fmtInt(w.rejected)} rejected, ${fmtInt(w.failed)} failed.`
      : (w.target ? `Last run (${w.source}): ${fmtInt(done)} of ${fmtInt(w.target)} done in ${fmtMs(w.wall_ms)}${w.stopped ? ', stopped' : ''}; ${fmtInt(w.authorized)} authorized, ${fmtInt(w.rejected)} rejected, ${fmtInt(w.failed)} failed.` : 'Idle.')
      + (w.uploaded_items ? ` Uploaded items: ${fmtInt(w.uploaded_items)}.` : '') + (w.last_error ? ` Last error: ${w.last_error}` : '');
    $('wl-stop').disabled = !w.running;
  }

  async function startWorkload(ev) {
    ev.preventDefault();
    const f = $('workload-form').elements;
    try {
      if (f.namedItem('source').value === 'uploaded' && f.namedItem('file').files.length) {
        const text = await f.namedItem('file').files[0].text();
        const r = await api('POST', '/api/v1/workload/upload', undefined, text);
        msg('actions-msg', `Uploaded ${r.items} workload items.`, true);
      }
      const body = {
        source: f.namedItem('source').value,
        count: Number(f.namedItem('count').value),
        rate_per_s: Number(f.namedItem('rate_per_s').value),
        payload: f.namedItem('payload').value,
        payload_bytes: Number(f.namedItem('payload_bytes').value),
      };
      S.workload = await api('POST', '/api/v1/workload/start', body);
      renderWorkload();
      msg('actions-msg', `Workload started: ${body.count} ${body.payload} transactions${body.rate_per_s ? ` at ${body.rate_per_s}/s` : ', unthrottled'}.`, true);
    } catch (e) { msg('actions-msg', errText(e), false); }
  }

  async function act(what) {
    try {
      if (what === 'refresh') {
        const r = await api('POST', '/api/v1/epochs/refresh');
        msg('actions-msg', `Refresh: ${r && r.custody_epoch_to != null ? `custody epoch ${r.custody_epoch_from} → ${r.custody_epoch_to}` : 'done'}${r && isNum(r.latency_ms) ? ` in ${fmtMs(r.latency_ms)}` : ''}.`, true);
      } else if (what === 'rotate') {
        const r = await api('POST', '/api/v1/epochs/rotate');
        msg('actions-msg', `Rotation: ${r && r.key_epoch_to != null ? `key epoch ${r.key_epoch_from} → ${r.key_epoch_to}` : 'done'}${r && isNum(r.latency_ms) ? ` in ${fmtMs(r.latency_ms)}` : ''}.`, true);
      } else {
        const r = await api('POST', '/api/v1/transactions', { type: 'transfer', amount: 1 });
        msg('actions-msg', `Transaction #${r.seq}: ${r.outcome}${r.reason ? ' (' + r.reason + ')' : ''} in ${fmtMs(r.latency_ms)}, signers ${ids(r.signers)}.`, r.outcome === 'authorized');
      }
      refreshSoon('core');
    } catch (e) { msg('actions-msg', `${what}: ${errText(e)}`, false); }
  }

  // ------------------------------------------------------------------------------------------
  // Event feed
  // ------------------------------------------------------------------------------------------
  function describe(ev) {
    switch (ev.type) {
      case 'node-registered': return `Node process registered (${ev.registered} registered).`;
      case 'network-ready': return `Network ready: ${ev.threshold}-of-${ev.nodes}, ${ev.suite}, key set ${fp(ev.keyset_fingerprint)}, setup ${fmtMs(ev.setup_ms)}.`;
      case 'network-error': return `Network error: ${ev.reason}`;
      case 'network-reset': return `Reset requested: ${ev.threshold}-of-${ev.nodes}, ${ev.suite}.`;
      case 'custody-dealt': return `Custody dealt (${ev.reason}): custody epoch ${ev.custody_epoch}, key epoch ${ev.key_epoch}, ${fmtMs(ev.latency_ms)}.`;
      case 'refresh': return `Refresh round ${ev.round}: custody epoch ${ev.custody_epoch_from} → ${ev.custody_epoch_to}, dealers ${ids(ev.dealers)}, ${fmtMs(ev.latency_ms)}.`;
      case 'refresh-skipped': return `Refresh skipped: ${ev.reason}`;
      case 'refresh-failed': return `Refresh round ${ev.round} failed and was aborted (no share changed): ${ev.reason}`;
      case 'rotation': return `Key-set rotation: key epoch ${ev.key_epoch_from} → ${ev.key_epoch_to}, signed by ${ids(ev.signers)}, ${fmtMs(ev.latency_ms)}, new key set ${fp(ev.keyset_fingerprint)}.`;
      case 'rotation-deferred': return `Rotation deferred: ${ev.reason}`;
      case 'rotation-failed': return `Rotation failed (nothing committed): ${ev.reason}`;
      case 'tx': return `tx #${ev.tx_seq} (${ev.payload})${ev.reason ? ': ' + ev.reason : ''}; signers ${ids(ev.signers)}, key epoch ${ev.key_epoch}, ${fmtMs(ev.latency_ms)}.`;
      case 'node-lost': return `Node ${ev.node} lost its memory outside the crash API (${ev.reason}); treated as crashed. Alive: ${ids(ev.alive)}.`;
      case 'custody-deal-failed': return `Custody deal failed (re-deal pending): ${ev.reason}. Holders of usable custody shares: ${ids(ev.holders)}.`;
      case 'custody-dropped': return `Custody erased on ${ids(ev.nodes)} (${ev.reason})${ev.pending && ev.pending.length ? `; not confirmed yet: ${ids(ev.pending)}` : ''}.`;
      case 'crash': return `Node ${ev.node} crashed (simulated). Alive: ${ids(ev.alive)}. Can sign: ${ev.can_sign ? 'yes' : 'no'}; can refresh: ${ev.can_refresh ? 'yes' : 'no'}.`;
      case 'recovery': return ev.ok
        ? `Node ${ev.node} recovered: key epoch ${ev.key_epoch}, key ${fp(ev.fingerprint)}, ${ev.shares_used} shares, ${ev.commitments_checked} commitments checked, ${fmtMs(ev.latency_ms)}.`
        : `Node ${ev.node} recovery failed: ${ev.reason || 'unknown reason'}.`;
      case 'compromise': {
        const a = ev.assessment || {};
        return `Node ${ev.node} compromised: key epoch ${ev.key_epoch_captured == null ? '–' : ev.key_epoch_captured}, custody epoch ${ev.custody_epoch_captured == null ? '–' : ev.custody_epoch_captured}, shares of ${ids(ev.share_owners_captured)}. Can sign: ${a.can_sign ? 'yes' : 'no'}.`;
      }
      case 'window-opened': return `Signing window opened in key epoch ${ev.key_epoch}: adversary holds keys of ${ids(ev.keys_held)}.`;
      case 'window-closed': return `Signing window of key epoch ${ev.key_epoch} closed by rotation after ${fmtMs(ev.duration_ms)} (${ev.refreshes_during} refreshes during it).`;
      case 'adversary-reset': return 'Adversary state cleared.';
      case 'config-changed': return 'Configuration changed.';
      case 'workload-started': return `Workload started: ${ev.count} items (${ev.source})${ev.rate_per_s ? ` at ${ev.rate_per_s}/s` : ', unthrottled'}.`;
      case 'workload-finished': return `Workload ${ev.stopped ? 'stopped' : 'finished'}: ${ev.authorized} authorized, ${ev.rejected} rejected, ${ev.failed} failed of ${ev.submitted}, ${fmtMs(ev.wall_ms)}.`;
      default: return ev.type;
    }
  }

  function feedItem(ev) {
    const g = typeGroup[ev.type] || FEED_GROUPS[4];
    let icon = null;
    if (ev.type === 'tx') icon = outcomeStatus(ev.outcome);
    else if (/failed|error/.test(ev.type) || (ev.type === 'recovery' && !ev.ok)) icon = status('critical', ICON.critical, ev.type);
    else if (/skipped|deferred/.test(ev.type) || ev.type === 'crash' || ev.type === 'compromise' || ev.type === 'window-opened') icon = status('serious', ICON.serious, ev.type);
    else icon = h('span', { class: 'st' }, h('span', { class: `dot bg${g.cls}`, 'aria-hidden': 'true' }), ev.type);
    const li = h('li', null, h('span', { class: 't', text: hms(ev.ts_ms) }),
      h('div', { class: 'tx-line' }, h('span', { class: 'ty' }, icon), ' ', describe(ev)));
    if (ev.label) li.append(h('span', { class: 'lbl', text: ev.label }));
    return li;
  }

  let feedQueue = [];
  function flushFeed(full) {
    const list = $('feed');
    if (S.feedPaused) return;
    if (full) {
      clear(list);
      const items = S.events.filter((e) => S.feedFilter.has((typeGroup[e.type] || FEED_GROUPS[4]).id)).slice(-MAX_FEED_ITEMS).reverse();
      for (const e of items) list.append(feedItem(e));
      feedQueue = [];
    } else if (feedQueue.length) {
      const items = feedQueue.filter((e) => S.feedFilter.has((typeGroup[e.type] || FEED_GROUPS[4]).id)).slice(-MAX_FEED_ITEMS);
      feedQueue = [];
      const frag = document.createDocumentFragment();
      for (let i = items.length - 1; i >= 0; i--) frag.append(feedItem(items[i]));
      list.insertBefore(frag, list.firstChild);
      while (list.children.length > MAX_FEED_ITEMS) list.removeChild(list.lastChild);
    }
    $('feed-meta').textContent = `${fmtInt(S.events.length)} events received`;
  }

  function buildFeedControls() {
    const f = $('feed-filters');
    for (const g of FEED_GROUPS) {
      const box = h('input', { type: 'checkbox', value: g.id, checked: true });
      box.addEventListener('change', () => { if (box.checked) S.feedFilter.add(g.id); else S.feedFilter.delete(g.id); flushFeed(true); });
      f.append(h('label', null, box, h('span', { class: `dot bg${g.cls}`, 'aria-hidden': 'true' }), g.name));
    }
    $('feed-pause').addEventListener('click', () => {
      S.feedPaused = !S.feedPaused;
      $('feed-pause').textContent = S.feedPaused ? 'Resume' : 'Pause';
      $('feed-pause').setAttribute('aria-pressed', String(S.feedPaused));
      if (!S.feedPaused) flushFeed(true);
    });
  }

  // ------------------------------------------------------------------------------------------
  // SSE
  // ------------------------------------------------------------------------------------------
  function touch(id, ts, what, flash) {
    if (!isNum(id)) return;
    const cur = S.nodeAct[id];
    if (!cur || cur.ts <= ts) S.nodeAct[id] = { ts, what };
    if (flash && Date.now() - ts < 3000) S.flash.set(id, Date.now() + 1500);
  }

  function ingest(ev) {
    if (!ev || !isNum(ev.seq) || !isNum(ev.ts_ms)) return;
    if (ev.seq <= S.lastSeq) {
      if (ev.seq < S.lastSeq && ev.ts_ms > S.lastTs) {
        // Sequence went back while time moved on: the coordinator process restarted.
        S.events = []; S.txs = []; S.nodeAct = {}; S.coverageStart = ev.ts_ms; flushFeed(true);
      } else {
        return; // replayed after a reconnect
      }
    }
    S.lastSeq = ev.seq;
    S.lastTs = Math.max(S.lastTs, ev.ts_ms);
    if (S.coverageStart == null) S.coverageStart = ev.ts_ms;
    S.events.push(ev);
    if (S.events.length > MAX_EVENTS) S.events.splice(0, S.events.length - MAX_EVENTS);
    feedQueue.push(ev);
    switch (ev.type) {
      case 'tx':
        S.txs.push({ ts: ev.ts_ms, lat: ev.latency_ms, outcome: ev.outcome });
        if (S.txs.length > MAX_TXS) S.txs.splice(0, S.txs.length - MAX_TXS);
        for (const s of ev.signers || []) touch(s, ev.ts_ms, `signed tx #${ev.tx_seq}`);
        dirty.txs = true;
        break;
      case 'refresh': for (const d of ev.dealers || []) touch(d, ev.ts_ms, `refresh round ${ev.round}`); dirty.core = true; break;
      case 'rotation': for (const d of ev.signers || []) touch(d, ev.ts_ms, `signed rotation to key epoch ${ev.key_epoch_to}`); dirty.core = true; dirty.adversary = true; break;
      case 'crash': case 'node-lost': touch(ev.node, ev.ts_ms, 'crashed', true); dirty.core = true; break;
      case 'recovery': touch(ev.node, ev.ts_ms, ev.ok ? 'recovered' : 'recovery failed', true); dirty.core = true; break;
      case 'compromise': touch(ev.node, ev.ts_ms, 'compromised (simulated)', true); dirty.adversary = true; dirty.core = true; break;
      case 'window-opened': case 'window-closed': case 'adversary-reset': dirty.adversary = true; break;
      case 'network-ready': case 'network-reset': case 'network-error': case 'custody-dealt': case 'refresh-skipped': case 'refresh-failed':
      case 'rotation-deferred': case 'rotation-failed': dirty.core = true; break;
      case 'config-changed': dirty.config = true; dirty.core = true; break;
      case 'workload-started': case 'workload-finished': dirty.workload = true; break;
      default: break;
    }
    scheduleFlush();
  }

  const dirty = { core: false, adversary: false, txs: false, config: false, workload: false };
  let flushTimer = null;
  function scheduleFlush() {
    if (flushTimer) return;
    flushTimer = setTimeout(() => {
      flushTimer = null;
      flushFeed(false);
      for (const k of Object.keys(dirty)) if (dirty[k]) { dirty[k] = false; refreshSoon(k); }
    }, 250);
  }

  let es = null;
  function connectSSE() {
    if (!('EventSource' in window)) { S.sse = 'no EventSource support'; renderConn(); return; }
    es = new EventSource('/api/v1/events?replay=2000');
    es.onopen = () => { S.sse = 'live'; renderConn(); };
    es.onerror = () => { S.sse = es.readyState === EventSource.CLOSED ? 'events closed' : 'reconnecting'; renderConn(); };
    for (const t of EVENT_TYPES) {
      es.addEventListener(t, (m) => {
        let ev;
        try { ev = JSON.parse(m.data); } catch (e) { return; }
        ingest(ev);
      });
    }
  }

  // ------------------------------------------------------------------------------------------
  // Reports, benchmarks and simulations
  // ------------------------------------------------------------------------------------------
  async function loadResults(id) {
    if (S.results.has(id)) return S.results.get(id);
    const r = await api('GET', `/api/v1/reports/${encodeURIComponent(id)}.json`);
    S.results.set(id, r);
    if (S.results.size > 6) S.results.delete(S.results.keys().next().value);
    return r;
  }
  function table(results, name) {
    const t = (results.tables || []).find((x) => x.name === name);
    if (!t) return null;
    return { ...t, objs: t.rows.map((r) => Object.fromEntries(t.columns.map((c, i) => [c, r[i]]))) };
  }
  function downloadLinks(d, compact) {
    if (!d) return null;
    const label = compact ? { html: 'HTML', md: 'MD', json: 'JSON', csv: 'CSV', toml: 'TOML' }
      : { html: 'HTML report', md: 'Markdown', json: 'results.json', csv: 'CSV index', toml: 'config.toml' };
    return h('span', { class: 'links' }, ['html', 'md', 'json', 'csv', 'toml'].filter((k) => d[k]).map((k) =>
      h('a', { href: d[k], target: k === 'html' ? '_blank' : null, rel: 'noopener', download: k === 'html' ? null : '' }, label[k])));
  }

  function renderReports() {
    const R = S.reports;
    if (!R) return;
    const jobs = clear($('jobs'));
    for (const j of (R.jobs || []).slice(0, 6)) {
      const st = j.status === 'running' ? status('serious', '◔', `running for ${fmtMs(Date.now() - j.started_ts_ms)}`)
        : j.status === 'succeeded' ? status('good', ICON.good, 'succeeded')
          : status('critical', ICON.critical, `${j.status}${j.exit_code != null ? ' (exit ' + j.exit_code + ')' : ''}`);
      const li = h('li', null, h('strong', { text: j.id }), ` (${j.kind}) `, st, ' ', j.status !== 'running' ? downloadLinks(j.downloads, true) : null);
      if (j.log_tail && j.log_tail.length && j.status !== 'succeeded') li.append(h('pre', { class: 'log', text: j.log_tail.join('\n') }));
      jobs.append(li);
    }
    const runs = R.runs || [];
    $('reports-meta').textContent = `${runs.length} report(s) in the reports directory`;
    const wrap = clear($('reports-table'));
    if (!runs.length) { wrap.append(h('p', { class: 'small muted', text: 'No reports yet. Start a simulation or a benchmark above, or run qstate-eval with --out pointing at this server\'s reports directory.' })); }
    else {
      const head = h('tr', null, ['report', 'kind', 'started (UTC)', 'duration', 'checks P / F / B', 'sections', 'commit', 'downloads'].map((c) => h('th', { scope: 'col', text: c })));
      const body = runs.map((r) => h('tr', null,
        h('td', { class: 'mono', text: r.id }), h('td', { text: r.kind }), h('td', { text: (r.started_utc || '').replace('T', ' ').replace(/\.\d+Z$/, 'Z') }),
        h('td', { class: 'num', text: fmtMs(r.duration_ms) }),
        h('td', null, r.checks && (r.checks.pass + r.checks.fail + r.checks.boundary) ? `${r.checks.pass} / ${r.checks.fail} / ${r.checks.boundary}` : '–'),
        h('td', { class: 'wrap', text: (r.sections || []).map((s) => s.id + (s.completed ? '' : ' (error)')).join(', ') || '–' }),
        h('td', { class: 'mono', text: r.git_commit ? r.git_commit.slice(0, 9) : '–' }),
        h('td', null, downloadLinks(r.downloads, true))));
      wrap.append(h('table', { class: 'tbl' }, h('caption', { text: 'Newest first. Checks: PASS / FAIL / BOUNDARY (BOUNDARY = the parameters reach a documented limit of the design).' }), h('thead', null, head), h('tbody', null, body)));
    }
    syncRunSelect();
    trackJobs();
  }

  const BENCH_SECTIONS = ['sign-verify', 'authorization', 'scaling', 'refresh', 'network-e2e', 'network-refresh', 'tradeoff'];
  function syncRunSelect() {
    const sel = $('bench-run-select');
    const runs = (S.reports && S.reports.runs || []).filter((r) => (r.sections || []).some((s) => BENCH_SECTIONS.includes(s.id)));
    const want = runs.map((r) => r.id).join('|');
    if (sel._ids === want) return;
    sel._ids = want;
    const prev = sel.value;
    clear(sel);
    if (!runs.length) sel.append(h('option', { value: '', text: 'no benchmark reports yet' }));
    for (const r of runs) sel.append(h('option', { value: r.id, text: `${r.id} (${r.kind})` }));
    sel.value = runs.some((r) => r.id === prev) ? prev : (runs[0] ? runs[0].id : '');
    if (sel.value !== S.benchRunId) renderBench(sel.value);
    if (S.simRunId == null) {
      const sim = (S.reports.runs || []).find((r) => r.kind === 'security' || r.kind === 'all');
      if (sim) renderSim(sim.id, false);
    }
  }

  async function renderBench(id) {
    S.benchRunId = id;
    const body = $('bench-body');
    if (!id) { clear(body).append(h('p', { class: 'small muted', text: 'No benchmark report yet. Start one below, or publish one with qstate-eval bench --out <reports dir>.' })); return; }
    body.classList.add('loading');
    let R;
    try { R = await loadResults(id); } catch (e) { clear(body).append(h('p', { class: 'msg err', text: `Could not load ${id}: ${errText(e)}` })); return; }
    if (S.benchRunId !== id) return;
    clear(body);
    const md = R.metadata || {};
    const mach = md.machine || {};
    const git = md.git || {};
    body.append(h('dl', { class: 'kv' },
      h('dt', { text: 'run' }), h('dd', null, h('span', { class: 'mono', text: md.run_id || id }), ` (${md.kind}), ${md.started_utc || ''}, ${fmtMs(md.duration_ms)}`),
      h('dt', { text: 'machine' }), h('dd', { text: [mach.cpu_brand, mach.logical_cpus != null ? `${mach.logical_cpus} logical CPUs` : null, mach.physical_cores != null ? `${mach.physical_cores} physical cores` : null, mach.total_memory_mb != null ? `${fmtInt(mach.total_memory_mb)} MB memory` : null, mach.os].filter(Boolean).join(', ') + (md.worker_threads_used != null ? `; ${md.worker_threads_used} worker threads used` : '') }),
      h('dt', { text: 'build' }), h('dd', { text: `git ${git.commit ? git.commit.slice(0, 9) : 'unknown'}${git.dirty ? ' (uncommitted changes)' : ''}; ${md.rustc || ''}; ${typeof md.build === 'string' ? md.build : (md.build && md.build.profile) || ''}` }),
      h('dt', { text: 'command' }), h('dd', { class: 'mono', text: Array.isArray(md.command_line) ? md.command_line.map((a) => (/[\s"']/.test(a) ? JSON.stringify(a) : a)).join(' ') : (md.command_line || '') }),
      h('dt', { text: 'notice' }), h('dd', { text: md.disclaimer || 'Experimental research software. Not audited. Not production-certified.' })));

    // Static vs evolving keys.
    const sv1 = table(R, 'sign_verify_summary');
    if (sv1) {
      const suites = [...new Set(sv1.objs.map((o) => o.suite))];
      const conf = md.config && md.config.network && md.config.network.suite;
      const suite = suites.includes(conf) ? conf : suites[0];
      const rows = sv1.objs.filter((o) => o.suite === suite);
      body.append(h('h3', { text: `Static key vs evolving key: ${suite}` }),
        h('p', { class: 'chart-sub', text: 'Same algorithm and parameters (equivalent assumptions). Bars are p50; hover or open the table for p95 / p99. One thread.' }));
      body.append(h('div', { class: 'legend' },
        h('span', { class: 'k' }, h('span', { class: 'key-rect bg1', 'aria-hidden': 'true' }), 'static key'),
        h('span', { class: 'k' }, h('span', { class: 'key-rect bg2', 'aria-hidden': 'true' }), 'evolving key (ratchet before every signature)')));
      const grid = h('div', { class: 'charts2' });
      body.append(grid);
      for (const op of ['sign', 'verify']) {
        const bars = [];
        ['static', 'evolving'].forEach((mode, si) => {
          const r = rows.find((o) => o.op === op && o.key_mode === mode);
          if (r) bars.push({ s: si, v: r.p50_ms, tip: [`p95 ${fmtMs(r.p95_ms)}, p99 ${fmtMs(r.p99_ms)}, max ${fmtMs(r.max_ms)}`, `${r.count} samples; ${fmtNum(r.ops_per_s_one_thread)} ops/s one thread`] });
        });
        if (!bars.length) continue;
        const host = h('div', { class: 'chart' });
        grid.append(h('div', null, h('p', { class: 'chart-title', text: `${op === 'sign' ? 'Signing' : 'Verification'} latency p50 (ms)` }), host));
        barChart(host, { series: [{ name: 'static key', cls: '1' }, { name: 'evolving key', cls: '2' }], groups: [{ label: op, bars }], fmt: fmtMs, noLegend: true, aria: `${op} latency, static vs evolving key` });
      }
      const extra = rows.filter((o) => o.op === 'evolve' || o.op === 'pk_decode_expand');
      if (extra.length) {
        body.append(h('div', { class: 'tiles' }, extra.map((o) => tile(o.op === 'evolve' ? 'Key evolution p50' : 'Public key decode + expand p50', fmtMs(o.p50_ms), `p99 ${fmtMs(o.p99_ms)}; only evolving keys pay this`))));
      }
      const tv = h('details', { class: 'tv' }, h('summary', { text: 'All sign / verify rows' }), h('div', { class: 'tbl-wrap' }));
      tv.addEventListener('toggle', () => { if (tv.open) renderTable(tv.lastChild, rawTable(sv1)); });
      body.append(tv);
    }
    // Authorization: single static key vs t-of-n.
    const au = table(R, 'authorization_summary');
    if (au) {
      const tot = au.objs.filter((o) => o.op === 'total');
      if (tot.length) {
        body.append(h('h3', { text: 'Authorization through the ledger: single static key vs t-of-n (total latency p50, ms)' }));
        const host = h('div', { class: 'chart' });
        body.append(host);
        barChart(host, {
          series: [{ name: 'total latency p50', cls: '1' }],
          groups: tot.map((o) => ({ label: o.scheme === 'qstate-threshold' ? `qstate ${o.t}-of-${o.n}` : `static ${o.t}-of-${o.n}`, bars: [{ s: 0, v: o.p50_ms, tip: [`p95 ${fmtMs(o.p95_ms)}, p99 ${fmtMs(o.p99_ms)}`, `signed transaction ${fmtBytes(o.signed_tx_bytes)}`, `${fmtNum(o.tx_per_s_sequential)} tx/s sequential`] }] })),
          fmt: fmtMs, aria: 'Authorization latency, static single key vs threshold',
        });
        body.append(h('p', { class: 'small muted', text: tot.map((o) => `${o.scheme}: signed transaction ${fmtBytes(o.signed_tx_bytes)}`).join('; ') }));
      }
    }
    // Multicore scaling.
    const sc = table(R, 'scaling_summary');
    if (sc) {
      const threads = [...new Set(sc.objs.map((o) => o.threads))].sort((a, b) => a - b);
      const series = ['sign', 'verify'].map((op, i) => ({ name: `${op} speedup`, short: op, cls: String(i + 1), marker: true,
        points: threads.map((t) => { const r = sc.objs.find((o) => o.op === op && o.threads === t); return [t, r ? r.speedup : null]; }) }))
        .filter((s) => s.points.some((p) => p[1] != null));
      body.append(h('h3', { text: 'Multicore scaling (speedup vs threads)' }),
        h('p', { class: 'chart-sub', text: `Dashed: ideal linear speedup. Baseline ${sc.objs[0] ? sc.objs[0].baseline_threads : 1} thread(s); batch of ${sc.objs[0] ? sc.objs[0].batch : '?'} operations.` }));
      const host = h('div', { class: 'chart' });
      body.append(host);
      const tmax = Math.max(...threads);
      lineChart(host, {
        series, refs: [{ points: [[threads[0], threads[0] / threads[0]], [tmax, tmax / threads[0]]] }],
        x: { type: 'linear', min: threads[0], max: tmax, ticks: threads, fmt: (v) => `${v}`, tipFmt: (v) => `${v} threads`, name: 'threads' },
        y: { fmt: (v) => `${fmtNum(v, v < 10 ? 2 : 1)}×`, tick: (v, dec) => `${fmtTick(v, dec)}×`, max: Math.max(tmax / threads[0], ...series.flatMap((s) => s.points.map((p) => p[1] || 0))) },
        tipExtra: (t) => sc.objs.filter((o) => o.threads === t).map((o) => `${o.op}: ${fmtNum(o.median_ops_per_s)} ops/s, efficiency ${fmtPct(o.efficiency)}${isNum(o.cores_busy) ? `, ${fmtNum(o.cores_busy)} cores busy` : ''}`),
        height: 200, aria: 'Speedup of signing and verification vs thread count',
      });
    }
    // Suite comparison and refresh vs n as tables (many measures per row).
    const sc2 = table(R, 'suite_comparison');
    if (sc2) body.append(h('h3', { text: 'Suites compared (one thread)' }), tableEl(sc2, ['suite', 'nist_category', 'public_key_bytes', 'signature_bytes', 'sign_p50_ms', 'verify_p50_ms', 'evolve_p50_ms', 'sign_ops_per_s_one_thread', 'verify_ops_per_s_one_thread']));
    const rf = table(R, 'refresh_summary');
    if (rf) body.append(h('h3', { text: 'Custody refresh round vs committee size (library)' }), tableEl(rf, ['n', 't', 'count', 'p50_ms', 'p95_ms', 'p99_ms', 'cpu_ms_per_round']));
    const ne = table(R, 'network_e2e_latency_summary');
    if (ne) body.append(h('h3', { text: 'Lab network end to end' }), tableEl(ne, ['phase', 'series', 'count', 'p50_ms', 'p95_ms', 'p99_ms', 'max_ms']));
    const tr = table(R, 'tradeoff');
    if (tr) body.append(h('h3', { text: 'Security-performance tradeoff' }), h('p', { class: 'honesty' }, `Label: ${LABEL}. Signing and custody columns come from the adversary simulator.`), tableEl(tr, ['refresh_interval_ms', 'signing_time_fraction', 'custody_recovered_runs', 'runs', 'refreshes_per_hour', 'rotations_per_hour', 'total_cpu_s_per_hour', 'total_bytes_per_hour', 'custody_claim', 'signing_claim']));
    const run = (S.reports && S.reports.runs || []).find((r) => r.id === id);
    if (run) body.append(h('p', { class: 'small' }, 'Downloads: ', downloadLinks(run.downloads)));
    body.classList.remove('loading');
  }

  function cell(v, col) {
    if (v == null) return null;
    if (col === 'refresh_interval_ms' && v === 0) return 'never (0)';
    if (typeof v === 'number') {
      if (Number.isInteger(v)) return fmtInt(v);
      if (/fraction|efficiency/.test(col)) return fmtPct(v, 1);
      if (/_ms$/.test(col)) return fmtNum(v, v < 1 ? 4 : v < 100 ? 3 : 1);
      if (/bytes/.test(col)) return fmtInt(v);
      return Number.isInteger(v) ? fmtInt(v) : fmtNum(v, 2);
    }
    return String(v);
  }
  function rawTable(t, cols) {
    const use = cols ? cols.filter((c) => t.columns.includes(c)) : t.columns;
    return { cols: use, rows: t.objs.map((o) => use.map((c) => cell(o[c], c))), num: use.map((c) => t.objs.some((o) => typeof o[c] === 'number')), caption: t.description };
  }
  function tableEl(t, cols) {
    const w = h('div', { class: 'tbl-wrap' });
    renderTable(w, rawTable(t, cols));
    return w;
  }

  async function renderSim(id, fromForm) {
    S.simRunId = id;
    const out = $('sim-result');
    let R;
    try { R = await loadResults(id); } catch (e) { clear(out).append(h('p', { class: 'msg err', text: `Could not load ${id}: ${errText(e)}` })); return; }
    if (S.simRunId !== id) return;
    clear(out);
    const ws = table(R, 'window_sweep');
    const ck = (R.checks || []).find((c) => c.id === 'compromise-window');
    out.append(h('p', { class: 'small' }, `Showing report `, h('span', { class: 'mono', text: id }), fromForm ? ' (the run you just started)' : ' (newest security report)', '. ', ck ? status(ck.status === 'PASS' ? 'good' : ck.status === 'FAIL' ? 'critical' : 'serious', ck.status === 'PASS' ? ICON.good : ck.status === 'FAIL' ? ICON.critical : ICON.serious, `compromise-window: ${ck.status}`) : null));
    if (ck && ck.summary) out.append(h('p', { class: 'small', text: ck.summary }));
    if (!ws) { out.append(h('p', { class: 'small muted', text: 'This report has no window_sweep table (the compromise-window check did not run).' })); return; }
    const rows = ws.objs;
    const labels = rows.map((r) => fmtInterval(r.refresh_interval_ms));
    const host = h('div', { class: 'chart' });
    out.append(h('p', { class: 'chart-title', text: 'Compromise window vs custody refresh interval' }),
      h('p', { class: 'chart-sub', text: 'Signing capability: share of simulated time the adversary could sign. Custody recovered: share of runs in which it rebuilt a seed from same-epoch shares. Both from the simulator, per interval.' }), host);
    lineChart(host, {
      series: [
        { name: 'signing capability, % of simulated time', short: 'signing', cls: '8', marker: true, points: rows.map((r, i) => [i, isNum(r.signing_time_fraction) ? r.signing_time_fraction * 100 : null]) },
        { name: 'custody recovered, % of runs', short: 'custody', cls: '1', marker: true, points: rows.map((r, i) => [i, r.runs ? (r.recovered_runs / r.runs) * 100 : null]) },
      ],
      x: { type: 'band', labels, name: 'refresh interval' },
      y: { fmt: (v) => `${Math.round(v)}%`, tick: (v) => `${Math.round(v)}%`, tipFmt: (v) => `${v.toFixed(1)}%`, max: 100, tableFmt: (v) => v.toFixed(1) },
      tipExtra: (i) => { const r = rows[i]; return r ? [`mean signing time ${fmtMs(r.mean_signing_time_ms)}, longest ${fmtMs(r.max_longest_signing_ms)}`, `model: custody ${r.custody_claim}, signing ${r.signing_claim}`, `${fmtInt(r.refreshes_per_hour)} refreshes/h, ${fmtInt(r.key_evolutions_per_hour)} key evolutions/h`] : []; },
      height: 220, aria: 'Compromise window versus refresh interval',
    });
    out.append(h('details', { class: 'tv' }, h('summary', { text: 'window_sweep table (every column)' }), tableEl(ws)));
    const run = (S.reports && S.reports.runs || []).find((r) => r.id === id);
    if (run) out.append(h('p', { class: 'small' }, 'Downloads: ', downloadLinks(run.downloads)));
  }

  async function submitSim(ev) {
    ev.preventDefault();
    const f = $('sim-form').elements;
    let body;
    try {
      const n = (name) => { const v = String(f.namedItem(name).value).trim(); const x = Number(v); if (v === '' || !Number.isInteger(x) || x < 0) throw new Error(`${name} must be a non-negative integer`); return x; };
      const adversary = {
        strategy: f.namedItem('strategy').value, nodes_per_epoch: n('nodes_per_epoch'), compromise_every_epochs: n('compromise_every_epochs'),
        epochs: n('epochs'), runs: n('runs'), seed: n('seed'),
        capabilities: [...document.querySelectorAll('#sim-caps input:checked')].map((i) => i.value),
      };
      const sweep = idList(f.namedItem('refresh_sweep_ms').value);
      if (sweep.length) adversary.refresh_sweep_ms = sweep;
      const config = { adversary };
      const rot = String(f.namedItem('rotation_every_refreshes').value).trim();
      if (rot !== '') config.network = { rotation_every_refreshes: n('rotation_every_refreshes') };
      body = { config };
      if (f.namedItem('only_window').checked) body.only = ['compromise-window'];
    } catch (e) { msg('sim-msg', e.message, false); return; }
    msg('sim-msg', 'Starting…', true);
    try {
      const r = await api('POST', '/api/v1/sim/run', body);
      S.simJob = r.job.id;
      msg('sim-msg', `Started ${r.job.id} (${r.label}).`, true);
      $('sim-run').disabled = true;
      refreshSoon('reports');
    } catch (e) { msg('sim-msg', errText(e), false); }
  }

  async function submitBench(ev) {
    ev.preventDefault();
    const f = $('bench-form').elements;
    let body;
    try {
      const bench = { iterations: Number(f.namedItem('iterations').value), warmup: Number(f.namedItem('warmup').value), threads: idList(f.namedItem('threads').value) };
      if (!Number.isInteger(bench.iterations) || bench.iterations < 1) throw new Error('iterations must be a positive integer');
      const extra = String(f.namedItem('compare_suites').value).split(/[\s,]+/).filter(Boolean);
      if (extra.length) bench.compare_suites = extra;
      body = { kind: f.namedItem('kind').value, config: { bench } };
    } catch (e) { msg('bench-msg', e.message, false); return; }
    msg('bench-msg', 'Starting…', true);
    try {
      const r = await api('POST', '/api/v1/bench/run', body);
      S.benchJob = r.job.id;
      msg('bench-msg', `Started ${r.job.id}. It appears under Reports when it finishes.`, true);
      $('bench-run').disabled = true;
      refreshSoon('reports');
    } catch (e) { msg('bench-msg', errText(e), false); }
  }

  function trackJobs() {
    const jobs = (S.reports && S.reports.jobs) || [];
    const running = jobs.some((j) => j.status === 'running');
    $('sim-run').disabled = running;
    $('bench-run').disabled = running;
    $('sim-status').textContent = running ? 'An evaluation run is in progress (one at a time).' : '';
    $('bench-status').textContent = $('sim-status').textContent;
    for (const key of ['simJob', 'benchJob']) {
      const id = S[key];
      if (!id) continue;
      const j = jobs.find((x) => x.id === id);
      if (!j || j.status === 'running') continue;
      S[key] = null;
      S.results.delete(id);
      const target = key === 'simJob' ? 'sim-msg' : 'bench-msg';
      if (j.status === 'succeeded' || j.status === 'failed') {
        msg(target, `${id} finished: ${j.status}${j.status === 'failed' ? ' (a check failed or a section errored; the report says which)' : ''}.`, j.status === 'succeeded');
        if (key === 'simJob') renderSim(id, true);
        else { const sel = $('bench-run-select'); sel._ids = null; syncRunSelect(); sel.value = id; renderBench(id); }
      } else {
        msg(target, `${id} ended: ${j.status}. ${(j.log_tail || []).slice(-2).join(' ')}`, false);
      }
    }
  }

  // ------------------------------------------------------------------------------------------
  // Fetchers and scheduling
  // ------------------------------------------------------------------------------------------
  const fetchers = {
    async core() {
      const [net, nodes, ep] = await Promise.all([api('GET', '/api/v1/network'), api('GET', '/api/v1/nodes'), api('GET', '/api/v1/epochs?limit=20')]);
      S.network = net; S.nodes = nodes; S.epochs = ep;
      renderSummary(); renderNodes();
    },
    async metrics() {
      const m = await api('GET', '/api/v1/metrics');
      S.metrics = m;
      onMetrics(m);
      renderSummary(); renderOutcomes(); renderLatTiles(); renderBytes();
    },
    async adversary() { S.adversary = await api('GET', '/api/v1/adversary?limit=500'); renderAdversary(); renderNodes(); },
    async txs() { S.txRecent = await api('GET', '/api/v1/transactions?limit=12'); renderTxTable(); },
    async config() { S.config = await api('GET', '/api/v1/config'); fillParams(false); markChanged(); renderSummary(); },
    async workload() { S.workload = await api('GET', '/api/v1/workload'); renderWorkload(); },
    async reports() { S.reports = await api('GET', '/api/v1/reports'); renderReports(); },
  };
  const busy = {};
  const soonTimers = {};
  async function run(name) {
    if (busy[name]) { busy[name] = 'again'; return; }
    busy[name] = true;
    try { await fetchers[name](); } catch (e) { if (!(e instanceof ApiError && e.status === 0)) console.warn(`qstate dashboard: ${name}: ${errText(e)}`); } finally {
      const again = busy[name] === 'again';
      busy[name] = false;
      if (again) refreshSoon(name);
    }
  }
  function refreshSoon(name) {
    if (!fetchers[name] || soonTimers[name]) return;
    soonTimers[name] = setTimeout(() => { soonTimers[name] = null; run(name); }, 200);
  }
  function every(ms, name) {
    setInterval(() => { if (!document.hidden) run(name); }, ms);
  }

  // ------------------------------------------------------------------------------------------
  // Init
  // ------------------------------------------------------------------------------------------
  function init() {
    initTheme();
    buildParamControls();
    buildFeedControls();
    renderConn();
    $('adv-reset').addEventListener('click', adversaryReset);
    $('workload-form').addEventListener('submit', startWorkload);
    $('wl-stop').addEventListener('click', async () => { try { S.workload = await api('POST', '/api/v1/workload/stop'); renderWorkload(); } catch (e) { msg('actions-msg', errText(e), false); } });
    $('act-refresh').addEventListener('click', () => act('refresh'));
    $('act-rotate').addEventListener('click', () => act('rotate'));
    $('act-tx').addEventListener('click', () => act('tx'));
    $('sim-form').addEventListener('submit', submitSim);
    $('bench-form').addEventListener('submit', submitBench);
    $('bench-run-select').addEventListener('change', (e) => renderBench(e.target.value));
    $('range').addEventListener('change', () => { renderTxCharts(); renderBytes(); renderAdversary(); });
    for (const k of Object.keys(fetchers)) run(k);
    connectSSE();
    every(3000, 'core');
    every(3000, 'metrics');
    every(5000, 'adversary');
    every(5000, 'txs');
    every(4000, 'workload');
    every(10000, 'config');
    setInterval(() => {
      if (document.hidden) return;
      const running = S.reports && (S.reports.jobs || []).some((j) => j.status === 'running');
      if (running || !S.reports || Date.now() - (S._lastReports || 0) > 15000) { S._lastReports = Date.now(); run('reports'); }
    }, 1500);
    setInterval(() => { if (!document.hidden) { renderTxCharts(); renderNodes(); } }, 1000);
    // The simulation form starts from the live rotation period.
    const fillSim = () => { const f = $('sim-form').elements.namedItem('rotation_every_refreshes'); if (S.config && f.value === '') f.value = String(S.config.network.rotation_every_refreshes); };
    setTimeout(fillSim, 800);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
