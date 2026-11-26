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
    tab: 'services',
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
    const errChip = s.errorCount > 0 ? `<span class="chip bad"><b>Errors:</b> ${s.errorCount}</span>` : '<span class="chip"><b>Checks:</b> OK</span>';
    const warnChip = s.warningCount > 0 ? `<span class="chip warn"><b>Warnings:</b> ${s.warningCount}</span>` : '';
    const portChip = s.portCollisionCount > 0 ? `<span class="chip bad"><b>Port Collisions:</b> ${s.portCollisionCount}</span>` : '';

    app.innerHTML = `
      <div class="top">
        <div class="title">
          <span class="name">${esc(state.name)}</span>
          <span class="kind">Docker Compose (${esc(s.composeVersion)}) · ${fmtSize(s.fileSize)} · 100% offline</span>
        </div>
        <div class="summary">
          <span class="chip"><b>Services:</b> ${s.serviceCount}</span>
          <span class="chip"><b>Dependencies:</b> ${s.edgeCount}</span>
          <span class="chip"><b>Networks:</b> ${s.networkCount}</span>
          <span class="chip"><b>Volumes:</b> ${s.volumeCount}</span>
          ${portChip}${errChip}${warnChip}
        </div>
        <div class="toolbar">
          <input id="q" type="search" placeholder="Filter by service, image, port or network..." />
          <select id="statusFilter">
            <option value="">All statuses</option>
            <option value="error">Has errors</option>
            <option value="warning">Has warnings</option>
            <option value="ok">Clean</option>
          </select>
          <button id="filterBtn" type="button">Filter</button>
          <span class="sep"></span>
          <div id="protools"></div>
        </div>
        <div class="tabs">
          <button class="tab on" data-tab="services" type="button">Services (${s.serviceCount})</button>
          <button class="tab" data-tab="graph" type="button">Dependency Graph &amp; Matrix (${s.edgeCount})</button>
          <button class="tab" data-tab="findings" type="button">Security &amp; Ports (${s.errorCount + s.warningCount})</button>
        </div>
        <div id="hint" class="hint"></div>
      </div>
      <div class="main">
        <div id="leftPane" class="tablewrap"></div>
        <div id="detail" class="detail"><p class="muted">Select a service to inspect dependencies, ports, networks, volumes and security checks.</p></div>
      </div>
      <div class="pager">
        <button id="prev" type="button">Prev</button>
        <span id="pageInfo"></span>
        <button id="next" type="button">Next</button>
      </div>
    `;

    const q = document.getElementById('q');
    const stSel = document.getElementById('statusFilter');
    const runFilter = () => {
      state.page = 0;
      post({ type: 'filter', filter: { text: q.value, status: stSel.value } });
    };
    document.getElementById('filterBtn').addEventListener('click', runFilter);
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') runFilter(); });
    stSel.addEventListener('change', runFilter);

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

  function renderPane() {
    const left = document.getElementById('leftPane');
    const pager = document.querySelector('.pager');
    const s = state.summary;

    if (state.tab === 'graph') {
      pager.style.display = 'none';
      const edgeRows = (s.edges || []).map((e) => `<tr>
        <td><strong>${esc(e.from)}</strong></td>
        <td><code>${esc(e.condition)}</code></td>
        <td><strong>${esc(e.to)}</strong></td>
        <td class="${e.missing ? 'bad' : 'ok'}">${e.missing ? 'MISSING' : 'OK'}</td>
      </tr>`).join('');
      const netRows = (s.networkRows || []).map((n) => `<tr>
        <td><code>${esc(n.name)}</code></td>
        <td>${n.declared ? 'Declared' : 'Implicit'}</td>
        <td>${esc(n.services.join(', '))}</td>
      </tr>`).join('');
      const volRows = (s.volumeRows || []).map((v) => `<tr>
        <td><code>${esc(v.name)}</code></td>
        <td>${v.isBind ? 'Bind Mount' : (v.declared ? 'Named Volume' : 'Undeclared')}</td>
        <td>${esc(v.services.join(', '))}</td>
      </tr>`).join('');
      left.innerHTML = `
        <div class="attr-head" style="padding:8px 8px 0;"><strong>Service Dependencies (depends_on)</strong></div>
        <table id="grid">
          <thead><tr><th>Service</th><th>Condition</th><th>Depends On</th><th>Status</th></tr></thead>
          <tbody>${edgeRows || '<tr><td colspan="4" class="muted">No depends_on edges declared.</td></tr>'}</tbody>
        </table>
        <div class="attr-head" style="padding:12px 8px 0;"><strong>Network Matrix</strong></div>
        <table class="splits">
          <thead><tr><th>Network</th><th>Scope</th><th>Services</th></tr></thead>
          <tbody>${netRows || '<tr><td colspan="3" class="muted">No networks.</td></tr>'}</tbody>
        </table>
        <div class="attr-head" style="padding:12px 8px 0;"><strong>Volume Matrix</strong></div>
        <table class="splits">
          <thead><tr><th>Volume / Host Path</th><th>Type</th><th>Services</th></tr></thead>
          <tbody>${volRows || '<tr><td colspan="3" class="muted">No volumes.</td></tr>'}</tbody>
        </table>
      `;
      return;
    }

    if (state.tab === 'findings') {
      pager.style.display = 'none';
      const fRows = (s.findings || []).map((f) => `<tr>
        <td class="${f.severity === 'error' ? 'bad' : ''}">${esc(f.severity.toUpperCase())}</td>
        <td>${esc(f.category)}</td>
        <td>${esc(f.service)}</td>
        <td class="num">${f.line}</td>
        <td>${esc(f.finding)}</td>
      </tr>`).join('');
      left.innerHTML = fRows
        ? `<table id="grid"><thead><tr><th>Severity</th><th>Category</th><th>Service</th><th class="num">Line</th><th>Finding</th></tr></thead><tbody>${fRows}</tbody></table>`
        : '<p class="muted" style="padding:12px;">All Docker Compose security and port checks passed.</p>';
      return;
    }

    pager.style.display = 'flex';
    const body = state.rows.map((r) => {
      const sel = state.selected === r.index ? ' class="sel"' : '';
      const eBadge = r.errorCount ? `<span class="badge-mismatch">ERR (${r.errorCount})</span>` : '';
      const wBadge = r.warningCount ? `<span class="badge-muted">WARN (${r.warningCount})</span>` : '';
      const statusCls = r.status === 'error' ? 'bad' : (r.status === 'ok' ? 'ok' : '');
      return `<tr data-idx="${r.index}"${sel}>
        <td class="num">${r.index}</td>
        <td><strong>${esc(r.name)}</strong>${eBadge}${wBadge}</td>
        <td><code>${esc(r.image)}</code></td>
        <td>${esc(r.ports)}</td>
        <td>${esc(r.dependsOn)}</td>
        <td>${esc(r.networks)}</td>
        <td class="${statusCls}">${esc(r.status.toUpperCase())}</td>
      </tr>`;
    }).join('');
    left.innerHTML = `<table id="grid">
      <thead><tr><th class="num">#</th><th>Service</th><th>Image / Build</th><th>Ports</th><th>Depends On</th><th>Networks</th><th>Status</th></tr></thead>
      <tbody>${body || '<tr><td colspan="7" class="muted">No matching services.</td></tr>'}</tbody>
    </table>`;

    left.querySelectorAll('tbody tr[data-idx]').forEach((tr) => {
      tr.addEventListener('click', () => {
        const idx = Number(tr.dataset.idx);
        state.selected = idx;
        left.querySelectorAll('tbody tr').forEach((row) => row.classList.toggle('sel', Number(row.dataset.idx) === idx));
        post({ type: 'detail', index: idx });
      });
    });

    const pages = Math.max(1, Math.ceil(state.total / state.pageSize));
    document.getElementById('pageInfo').textContent = `Page ${state.page + 1} of ${pages} (${state.total} services)`;
    document.getElementById('prev').disabled = state.page <= 0;
    document.getElementById('next').disabled = (state.page + 1) * state.pageSize >= state.total;
  }

  function renderDetail(d) {
    const el = document.getElementById('detail');
    if (!d) {
      el.innerHTML = '<p class="muted">No service selected.</p>';
      return;
    }
    const pairs = [
      ['Service', d.name],
      ['Image', d.image],
      ['Restart', d.restart],
      ['User', d.user],
      ['Privileged', d.privileged ? 'true' : 'false'],
      ['Networks', (d.networks || []).join(', ') || '-'],
      ['Line', `L${d.line}`],
      ['Status', d.status.toUpperCase()],
    ];
    const rows = pairs.map(([k, v]) => `<tr><td><strong>${esc(k)}</strong></td><td><code>${esc(v)}</code></td></tr>`).join('');
    const pRows = (d.ports || []).map((p) => `<tr><td><code>${esc(p.raw)}</code></td><td>${esc(p.hostIp)}:${esc(p.hostPort || '-')}</td><td>${esc(p.containerPort)}/${esc(p.protocol)}</td></tr>`).join('');
    const fItems = (d.findings || []).map((f) => `<li class="${f.severity === 'error' ? 'bad' : ''}"><strong>[${esc(f.severity.toUpperCase())}] ${esc(f.category)}:</strong> ${esc(f.finding)}</li>`).join('');
    el.innerHTML = `
      <div class="dhead"><strong>${esc(d.name)}</strong><span class="muted">L${d.line}</span></div>
      <table class="splits"><thead><tr><th>Field</th><th>Value</th></tr></thead><tbody>${rows}</tbody></table>
      ${pRows ? `<div class="attr-head"><strong>Ports (${d.ports.length})</strong></div><table class="splits"><thead><tr><th>Mapping</th><th>Host</th><th>Container</th></tr></thead><tbody>${pRows}</tbody></table>` : ''}
      ${fItems ? `<div class="attr-head"><strong>Findings (${d.findings.length})</strong></div><ul class="findings-list">${fItems}</ul>` : ''}
      <div class="attr-head"><strong>Service YAML</strong></div>
      <pre class="attr-json">${esc(d.rawYaml || '')}</pre>
    `;
  }

  window.addEventListener('message', (ev) => {
    const m = ev.data;
    if (!m || typeof m !== 'object') return;
    switch (m.type) {
      case 'init':
        if (m.error) {
          app.innerHTML = `<div class="error"><strong>Could not open ${esc(m.name)}</strong><p>${esc(m.error)}</p></div>`;
          return;
        }
        state.name = m.name;
        state.summary = m.summary;
        state.pageSize = m.pageSize || 100;
        state.page = 0;
        renderShell();
        loadPage();
        return;
      case 'pageResult':
        state.total = m.total;
        state.rows = m.rows || [];
        renderPane();
        if (state.rows.length && state.selected == null) {
          state.selected = state.rows[0].index;
          post({ type: 'detail', index: state.selected });
        }
        return;
      case 'filterResult':
        state.total = m.count;
        document.getElementById('hint').textContent = m.count < m.total ? `Showing ${m.count} of ${m.total} services.` : '';
        loadPage();
        return;
      case 'detailResult':
        renderDetail(m.detail);
        return;
      case 'zovoAlso': {
        const anchor = m.anchor && document.getElementById(m.anchor);
        if (anchor && m.html) {
          const old = document.querySelector('.zovo-also');
          if (old) old.remove();
          anchor.insertAdjacentHTML('afterend', m.html);
        }
        return;
      }
      case 'hint':
        if (document.getElementById('hint')) document.getElementById('hint').textContent = m.text || '';
        return;
      default:
    }
  });

  post({ type: 'ready' });
})();
