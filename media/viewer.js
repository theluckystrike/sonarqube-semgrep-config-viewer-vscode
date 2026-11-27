/* global acquireVsCodeApi */
(function () {
  'use strict';
  const vscode = acquireVsCodeApi();
  const app = document.getElementById('app');

  let state = {
    name: '',
    summary: null,
    pageSize: 100,
    page: 0,
    total: 0,
    rows: [],
    selected: null,
    tab: 'items',
    req: 0,
  };

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function post(msg) {
    state.req += 1;
    vscode.postMessage({ ...msg, req: state.req });
  }

  function fmtSize(n) {
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

  function renderShell() {
    const s = state.summary;
    const m = s.meta || {};
    const errChip = s.findingErrors > 0 ? `<span class="chip bad"><b>Errors:</b> ${s.findingErrors}</span>` : '<span class="chip"><b>Errors:</b> 0</span>';
    const warnChip = s.findingWarnings > 0 ? `<span class="chip warn"><b>Warnings:</b> ${s.findingWarnings}</span>` : '';

    app.innerHTML = `
      <div class="top">
        <div class="title">
          <span class="name">${esc(state.name)}</span>
          <span class="kind">${esc(m.format)} · ${s.totalLines} lines · ${fmtSize(s.fileSize)} · 100% offline</span>
        </div>
        <div class="summary">
          <span class="chip"><b>Entries:</b> ${s.rowCount}</span>
          <span class="chip"><b>Rules:</b> ${s.ruleCount}</span>
          <span class="chip"><b>Exclusions:</b> ${s.exclusionCount}</span>
          <span class="chip"><b>Hygiene:</b> ${s.hygieneCount}</span>
          ${errChip}${warnChip}
        </div>
        <div class="toolbar">
          <input id="q" type="search" placeholder="Filter by rule, exclusion, property, severity, finding..." />
          <select id="kindFilter">
            <option value="">All entries</option>
            <option value="rule">Rules</option>
            <option value="exclusion">Exclusions & Ignores</option>
            <option value="hygiene">Security & Hygiene</option>
            <option value="setting">Settings</option>
            <option value="findings">With Findings</option>
          </select>
          <button id="filterBtn" type="button">Filter</button>
          <span class="sep"></span>
          <div id="protools"></div>
        </div>
        <div class="tabs">
          <button class="tab on" data-tab="items" type="button">Entries (${s.rowCount})</button>
          <button class="tab" data-tab="rules" type="button">Rules (${s.ruleCount})</button>
          <button class="tab" data-tab="exclusions" type="button">Exclusions (${s.exclusionCount})</button>
          <button class="tab" data-tab="hygiene" type="button">Hygiene Audit (${s.hygieneCount})</button>
          <button class="tab" data-tab="findings" type="button">Static Findings (${(s.findings || []).length})</button>
        </div>
        <div id="hint" class="hint"></div>
      </div>
      <div class="main">
        <div id="leftPane" class="tablewrap"></div>
        <div id="detail" class="detail"><p class="muted">Select a SAST rule, exclusion, property or security check to inspect its details.</p></div>
      </div>
      <div class="pager">
        <button id="prev" type="button">Prev</button>
        <span id="pageInfo"></span>
        <button id="next" type="button">Next</button>
      </div>
    `;

    const q = document.getElementById('q');
    const kSel = document.getElementById('kindFilter');
    const runFilter = () => {
      state.page = 0;
      post({ type: 'filter', filter: { text: q.value, kind: kSel.value } });
    };
    document.getElementById('filterBtn').addEventListener('click', runFilter);
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') runFilter(); });
    kSel.addEventListener('change', runFilter);

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((b) => b.classList.remove('on'));
        btn.classList.add('on');
        state.tab = btn.dataset.tab;
        renderPane();
      });
    });

    document.getElementById('prev').addEventListener('click', () => {
      if (state.page > 0) { state.page -= 1; loadPage(); }
    });
    document.getElementById('next').addEventListener('click', () => {
      if ((state.page + 1) * state.pageSize < state.total) { state.page += 1; loadPage(); }
    });
  }

  function loadPage() {
    post({ type: 'page', from: state.page * state.pageSize, n: state.pageSize });
  }

  function bindRowClicks(left) {
    left.querySelectorAll('tbody tr[data-idx]').forEach((tr) => {
      tr.addEventListener('click', () => {
        const idx = Number(tr.dataset.idx);
        state.selected = idx;
        left.querySelectorAll('tbody tr').forEach((row) => row.classList.toggle('sel', Number(row.dataset.idx) === idx));
        post({ type: 'detail', index: idx });
      });
    });
  }

  function renderPane() {
    const left = document.getElementById('leftPane');
    const pager = document.querySelector('.pager');
    const s = state.summary;

    if (state.tab === 'rules') {
      pager.style.display = 'none';
      const rows = (s.ruleItems || []).map((it) => `<tr>
        <td class="num">${it.line}</td>
        <td><code>${esc(it.scope)}</code></td>
        <td><strong><code>${esc(it.name)}</code></strong></td>
        <td><code>${esc(it.severity)}</code></td>
        <td><code>${esc(it.source)}</code></td>
        <td class="${it.status === 'error' ? 'bad-text' : it.status === 'warning' ? 'warn-text' : 'ok'}"><code>${esc(it.status)}</code></td>
        <td>${esc(it.detail)}</td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th class="num">Line</th><th>Language</th><th>Rule</th><th>Severity</th><th>Source</th><th>Status</th><th>Detail</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="7" class="muted">No SAST rules parsed.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'exclusions') {
      pager.style.display = 'none';
      const rows = (s.exclusionItems || []).map((it) => `<tr>
        <td class="num">${it.line}</td>
        <td><code>${esc(it.group)}</code></td>
        <td><strong><code>${esc(it.name)}</code></strong></td>
        <td><code>${esc(it.pattern)}</code></td>
        <td class="${it.status === 'error' ? 'bad-text' : it.status === 'warning' ? 'warn-text' : 'ok'}"><code>${esc(it.status)}</code></td>
        <td>${esc(it.detail)}</td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th class="num">Line</th><th>Group</th><th>Entry</th><th>Pattern</th><th>Status</th><th>Detail</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="6" class="muted">No exclusions or ignores parsed.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'hygiene') {
      pager.style.display = 'none';
      const rows = (s.hygieneItems || []).map((it) => `<tr>
        <td class="num">${it.line}</td>
        <td><strong><code>${esc(it.check)}</code></strong></td>
        <td><code>${esc(it.target)}</code></td>
        <td class="${it.status === 'error' ? 'bad-text' : it.status === 'warning' ? 'warn-text' : 'ok'}"><code>${esc(it.status)}</code></td>
        <td>${esc(it.detail)}</td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th class="num">Line</th><th>Check</th><th>Target</th><th>Status</th><th>Detail</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5" class="muted">No hygiene checks recorded.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'findings') {
      pager.style.display = 'none';
      const rows = (s.findings || []).map((f) => `<tr class="${f.severity === 'error' ? 'bad-row' : 'warn-row'}">
        <td class="num">${f.line}</td>
        <td><strong>${esc(f.severity.toUpperCase())}</strong></td>
        <td><code>${esc(f.rule)}</code></td>
        <td><code>${esc(f.target)}</code></td>
        <td>${esc(f.message)}</td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th class="num">Line</th><th>Severity</th><th>Rule</th><th>Target</th><th>Message</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5" class="muted">No static findings.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    pager.style.display = 'flex';
    const body = state.rows.map((r) => {
      const cls = [
        state.selected === r.index ? 'sel' : '',
        r.errorCount > 0 ? 'bad-row' : r.warningCount > 0 ? 'warn-row' : '',
      ].filter(Boolean).join(' ');
      const fTxt = r.errorCount > 0 ? `${r.errorCount} err` : r.warningCount > 0 ? `${r.warningCount} warn` : 'ok';
      return `<tr data-idx="${r.index}" class="${cls}">
        <td class="num">${r.line}</td>
        <td><span class="pill">${esc(r.badge)}</span></td>
        <td><code>${esc(r.scope)}</code></td>
        <td><strong><code>${esc(r.name)}</code></strong></td>
        <td><code>${esc(r.value)}</code></td>
        <td class="${r.errorCount > 0 ? 'bad-text' : r.warningCount > 0 ? 'warn-text' : 'ok'}">${esc(fTxt)}</td>
      </tr>`;
    }).join('');
    left.innerHTML = `<table id="grid">
      <thead><tr><th class="num">Line</th><th>Type</th><th>Scope</th><th>Entry</th><th>Value</th><th>Status</th></tr></thead>
      <tbody>${body || '<tr><td colspan="6" class="muted">No matching entries.</td></tr>'}</tbody>
    </table>`;
    bindRowClicks(left);

    const start = state.total ? state.page * state.pageSize + 1 : 0;
    const end = Math.min(state.total, (state.page + 1) * state.pageSize);
    document.getElementById('pageInfo').textContent = `${start}-${end} of ${state.total}`;
    document.getElementById('prev').disabled = state.page === 0;
    document.getElementById('next').disabled = end >= state.total;
  }

  function renderDetail(d) {
    const box = document.getElementById('detail');
    if (!d) {
      box.innerHTML = '<p class="muted">No entry selected.</p>';
      return;
    }
    const fHtml = (d.findings && d.findings.length)
      ? `<div class="sec"><h4>Findings</h4><ul>${d.findings.map((f) => `<li><strong>${esc(f.rule)}</strong> (${esc(f.severity)}): ${esc(f.message)}</li>`).join('')}</ul></div>`
      : '<div class="sec"><h4>Findings</h4><p class="ok">No static findings on this entry.</p></div>';
    const kv = Object.entries(d.attrs || {}).map(([k, v]) => `<tr><th>${esc(k)}</th><td><code>${esc(typeof v === 'object' ? JSON.stringify(v) : String(v))}</code></td></tr>`).join('');
    box.innerHTML = `
      <h3>${esc(d.name)}</h3>
      <p class="muted">Line ${d.line} · Scope: <code>${esc(d.scope)}</code> · Category: <code>${esc(d.kind)}</code></p>
      ${fHtml}
      ${kv ? `<div class="sec"><h4>Attributes</h4><table class="kv">${kv}</table></div>` : ''}
      <div class="sec"><h4>Source</h4><pre>${esc(d.raw)}</pre></div>
    `;
  }

  window.addEventListener('message', (ev) => {
    const m = ev.data || {};
    if (m.type === 'init') {
      if (m.error) {
        app.innerHTML = `<div class="error"><h3>Could not parse ${esc(m.name || 'file')}</h3><p>${esc(m.error)}</p></div>`;
        return;
      }
      state.name = m.name;
      state.summary = m.summary;
      state.pageSize = m.pageSize || 100;
      state.total = m.summary.rowCount || 0;
      renderShell();
      loadPage();
    } else if (m.type === 'pageResult') {
      state.rows = m.rows || [];
      state.total = m.total || 0;
      renderPane();
      if (state.rows.length && state.selected == null) {
        state.selected = state.rows[0].index;
        post({ type: 'detail', index: state.selected });
      }
    } else if (m.type === 'filterResult') {
      state.total = m.count || 0;
      const hint = document.getElementById('hint');
      if (hint) hint.textContent = m.count === m.total ? '' : `Showing ${m.count} of ${m.total} entries`;
      loadPage();
    } else if (m.type === 'detailResult') {
      renderDetail(m.detail);
    } else if (m.type === 'hint') {
      const hint = document.getElementById('hint');
      if (hint) hint.textContent = m.text || '';
    }
  });

  post({ type: 'ready' });
}());
