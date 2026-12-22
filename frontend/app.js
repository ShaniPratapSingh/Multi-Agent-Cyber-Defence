const AGENTS_API = window.location.origin.includes(':8000')
  ? window.location.origin
  : 'http://127.0.0.1:8000';
const GRAPHRAG_API = 'http://127.0.0.1:8002';

const VIEW_META = {
  overview: {
    title: 'System Overview',
    subtitle: 'Real-time status of the Multi-Agent API, GraphRAG retrieval layer, and defensive pipeline.',
  },
  analyze: {
    title: 'Analyze Security Alert',
    subtitle: 'Run the full 5-agent + GraphRAG + ConflictHandler pipeline with Human-in-the-Loop guardrails.',
  },
  graphrag: {
    title: 'GraphRAG Explorer',
    subtitle: 'Search the MITRE ATT&CK knowledge base directly via ChromaDB and Neo4j (when online).',
  },
  feedback: {
    title: 'Adaptive Feedback & Policy',
    subtitle: 'Track analyst-confirmed outcomes and policy priority adjustments without retraining the LLM.',
  },
  results: {
    title: 'Saved Results & Evaluations',
    subtitle: 'Inspect historical JSON artifacts recorded in LLM integration/results/.',
  },
  ml: {
    title: 'ML Detection Benchmarks',
    subtitle: 'Sample outputs from CSE-CIC-IDS2018 & TON_IoT with documented leakage limitations.',
  },
};

const ALERT_PRESETS = {
  ssh: {
    incident_id: 'SOC-DEMO-SSH',
    event_type: 'suspicious_login',
    source_ip: '192.168.1.10',
    destination_ip: '10.0.0.5',
    protocol: 'SSH',
    failed_attempts: 8,
    description: 'Multiple failed SSH login attempts detected.',
  },
  scan: {
    incident_id: 'SOC-DEMO-SCAN',
    event_type: 'port_scanning',
    source_ip: '192.168.1.44',
    destination_ip: '10.0.0.12',
    protocol: 'TCP',
    failed_attempts: 0,
    description: 'Sequential connection attempts observed across multiple internal service ports.',
  },
  powershell: {
    incident_id: 'SOC-DEMO-PS',
    event_type: 'suspicious_command_execution',
    source_ip: '10.0.1.25',
    destination_ip: '10.0.1.25',
    protocol: 'LOCAL',
    failed_attempts: 0,
    description: 'Encoded PowerShell command execution flagged on workstation endpoint.',
  },
};

let lastAnalysis = null;

function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'className') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('data-') || k.startsWith('aria-') || k === 'role' || k === 'type' || k === 'open') {
      node.setAttribute(k, String(v));
    } else if (k in node) {
      node[k] = v;
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child == null) continue;
    node.append(typeof child === 'string' ? document.createTextNode(child) : child);
  }
  return node;
}

function setBadge(target, text, variant) {
  if (!target) return;
  target.textContent = text;
  target.className = `badge badge-${variant}`;
}

function switchView(view) {
  const meta = VIEW_META[view];
  if (!meta) return;

  document.getElementById('page-title').textContent = meta.title;
  document.getElementById('page-subtitle').textContent = meta.subtitle;

  document.querySelectorAll('.nav-item').forEach((btn) => {
    if (btn.dataset.view === view) {
      btn.setAttribute('aria-current', 'page');
    } else {
      btn.removeAttribute('aria-current');
    }
  });

  document.querySelectorAll('.view-section').forEach((sec) => {
    sec.hidden = sec.id !== `view-${view}`;
  });

  if (view === 'feedback') loadFeedback();
  if (view === 'results') loadResults();
  if (view === 'ml') loadMlSummary();
}

async function fetchJson(url, options = {}) {
  const resp = await fetch(url, options);
  const text = await resp.text();
  let data;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { detail: text };
  }
  if (!resp.ok) {
    throw new Error(data.detail || `HTTP ${resp.status}`);
  }
  return data;
}

async function refreshStatus() {
  // Multi-Agent API
  try {
    const h = await fetchJson(`${AGENTS_API}/health`);
    const llmOk = Boolean(h.llm_configured);
    setBadge(document.getElementById('side-status-agents'), 'Online', 'success');
    document.getElementById('kpi-agents-status').textContent = 'Online';
    document.getElementById('kpi-agents-meta').textContent = llmOk
      ? `LLM: ${h.llm_model}`
      : 'GEMINI_API_KEY missing';
    setBadge(
      document.getElementById('ready-llm'),
      llmOk ? `Configured (${h.llm_model})` : 'Key Missing',
      llmOk ? 'success' : 'danger',
    );
  } catch {
    setBadge(document.getElementById('side-status-agents'), 'Offline', 'danger');
    document.getElementById('kpi-agents-status').textContent = 'Offline';
    document.getElementById('kpi-agents-meta').textContent = `Unreachable at ${AGENTS_API}`;
    setBadge(document.getElementById('ready-llm'), 'Offline', 'danger');
  }

  // GraphRAG API
  try {
    const g = await fetchJson(`${GRAPHRAG_API}/health`);
    const vecCount = Number(g.vector_store_count || 0);
    const neo4jOk = Boolean(g.neo4j_connected);
    setBadge(document.getElementById('side-status-graph'), 'Online', 'success');
    setBadge(
      document.getElementById('side-status-neo4j'),
      neo4jOk ? 'Connected' : 'Fallback',
      neo4jOk ? 'success' : 'warning',
    );
    document.getElementById('kpi-graph-status').textContent = 'Online';
    document.getElementById('kpi-graph-meta').textContent = `Mode: ${g.retrieval_mode || 'vector-only'}`;
    document.getElementById('kpi-vector-count').textContent = vecCount.toLocaleString();
    document.getElementById('kpi-neo4j-status').textContent = neo4jOk ? 'Connected' : 'Offline';
    document.getElementById('kpi-neo4j-meta').textContent = neo4jOk
      ? 'Full hybrid graph + vector'
      : 'Using ChromaDB vector-only fallback';
    setBadge(
      document.getElementById('ready-chroma'),
      vecCount > 0 ? `${vecCount} vectors` : 'Empty',
      vecCount > 0 ? 'success' : 'warning',
    );
    setBadge(
      document.getElementById('ready-neo4j'),
      neo4jOk ? 'Connected' : 'Offline (Fallback)',
      neo4jOk ? 'success' : 'warning',
    );
  } catch {
    setBadge(document.getElementById('side-status-graph'), 'Offline', 'danger');
    setBadge(document.getElementById('side-status-neo4j'), 'Offline', 'danger');
    document.getElementById('kpi-graph-status').textContent = 'Offline';
    document.getElementById('kpi-graph-meta').textContent = `Unreachable at ${GRAPHRAG_API}`;
    document.getElementById('kpi-vector-count').textContent = '—';
    document.getElementById('kpi-neo4j-status').textContent = 'Offline';
    setBadge(document.getElementById('ready-chroma'), 'API Offline', 'danger');
    setBadge(document.getElementById('ready-neo4j'), 'Offline', 'danger');
  }
}

function renderAnalysisResult(data, elapsedSec) {
  lastAnalysis = data;
  document.getElementById('analyze-error').hidden = true;
  document.getElementById('analyze-result-container').hidden = false;

  const conf = Number(data.confidence || 0);
  const rr = data.recommended_response || {};
  const actions = Array.isArray(rr.recommended_actions) ? rr.recommended_actions : [];
  const techniques = Array.isArray(data.techniques) ? data.techniques : [];
  const chain = Array.isArray(data.attack_chain) ? data.attack_chain : [];
  const evidence = Array.isArray(data.evidence) ? data.evidence : [];
  const limits = Array.isArray(data.limitations) ? data.limitations : [];

  document.getElementById('res-incident-id').textContent = data.incident_id || '—';
  document.getElementById('res-confidence').textContent = `${Math.round(conf * 100)}% (${conf.toFixed(2)})`;
  document.getElementById('res-confidence-bar').style.inlineSize = `${Math.min(100, Math.max(0, conf * 100))}%`;
  document.getElementById('res-techniques-count').textContent = String(techniques.length);
  document.getElementById('res-actions-count').textContent = String(actions.length);
  document.getElementById('res-elapsed').textContent = `${elapsedSec}s`;
  document.getElementById('res-threat-summary').textContent = data.threat_summary || '';
  document.getElementById('res-explanation').textContent = data.explanation || '';

  const prio = String(rr.response_priority || rr.priority || 'unknown').toLowerCase();
  const prioVariant = prio === 'critical' || prio === 'high' ? 'danger' : prio === 'medium' ? 'warning' : 'info';
  setBadge(document.getElementById('res-priority-badge'), `priority: ${prio}`, prioVariant);

  // Actions
  const actionsList = document.getElementById('res-actions-list');
  actionsList.replaceChildren();
  if (!actions.length) {
    actionsList.append(el('p', { className: 'muted', text: 'No actions returned.' }));
  } else {
    actions.forEach((act) => {
      const card = el('div', { className: 'action-card' }, [
        el('div', { className: 'action-card-top' }, [
          el('strong', { text: act.action || String(act) }),
          el('div', { className: 'preset-bar' }, [
            el('span', { className: 'badge badge-info', text: act.type || 'defensive' }),
            el('span', { className: 'badge badge-warning', text: act.priority || prio }),
            el('span', { className: 'badge badge-success', text: act.reversible ? 'reversible' : 'review' }),
          ]),
        ]),
        act.reason ? el('p', { className: 'muted', text: act.reason }) : null,
      ]);
      actionsList.append(card);
    });
    document.getElementById('fb-recommendation').value = actions[0].action || '';
  }

  // Evidence separation
  const obsList = document.getElementById('res-observed-list');
  const retList = document.getElementById('res-retrieved-list');
  obsList.replaceChildren();
  retList.replaceChildren();
  evidence.forEach((ev) => {
    const content = ev.content;
    if (ev.source_type === 'observed_evidence') {
      obsList.append(el('li', { text: typeof content === 'string' ? content : JSON.stringify(content) }));
    } else {
      const label = typeof content === 'object' && content
        ? `[${content.source || 'KB'}] ${content.name || ''} ${content.mitre_id ? `(${content.mitre_id})` : ''}`.trim()
        : String(content);
      retList.append(el('li', { text: label }));
    }
  });
  if (!obsList.children.length) obsList.append(el('li', { className: 'muted', text: 'None recorded.' }));
  if (!retList.children.length) retList.append(el('li', { className: 'muted', text: 'None recorded.' }));

  // Techniques & chain
  const techList = document.getElementById('res-techniques-list');
  techList.replaceChildren();
  if (!techniques.length) {
    techList.append(el('span', { className: 'muted', text: 'No techniques returned.' }));
  } else {
    techniques.forEach((t) => {
      const label = typeof t === 'string' ? t : `${t.name || ''} ${t.mitre_id ? `(${t.mitre_id})` : ''}`.trim();
      techList.append(el('span', { className: 'badge badge-info', text: label }));
    });
  }
  const chainBox = document.getElementById('res-attack-chain');
  chainBox.textContent = chain.length
    ? chain.map((c) => (typeof c === 'string' ? c : JSON.stringify(c))).join(' → ')
    : 'No confirmed attack chain from observed evidence.';

  // Limitations
  const limitsList = document.getElementById('res-limitations-list');
  limitsList.replaceChildren();
  if (!limits.length) {
    limitsList.append(el('li', { className: 'muted', text: 'No limitations reported.' }));
  } else {
    limits.forEach((l) => limitsList.append(el('li', { text: l })));
  }

  // Raw JSON
  document.getElementById('res-raw-json').textContent = JSON.stringify(data, null, 2);
}

async function handleAnalyzeSubmit(event) {
  event.preventDefault();
  const btn = document.getElementById('btn-run-analysis');
  const statusEl = document.getElementById('analyze-status');
  const errCard = document.getElementById('analyze-error');
  errCard.hidden = true;

  const incidentId = document.getElementById('input-incident-id').value.trim();
  const alert = {
    event_type: document.getElementById('input-event-type').value.trim(),
    source_ip: document.getElementById('input-source-ip').value.trim(),
    destination_ip: document.getElementById('input-dest-ip').value.trim(),
    protocol: document.getElementById('input-protocol').value.trim(),
    failed_attempts: Number(document.getElementById('input-failed-attempts').value || 0),
    description: document.getElementById('input-description').value.trim(),
  };

  btn.disabled = true;
  const started = performance.now();
  const timer = setInterval(() => {
    const secs = ((performance.now() - started) / 1000).toFixed(0);
    statusEl.textContent = `Running 5 agents + GraphRAG + ConflictHandler... (${secs}s)`;
  }, 500);
  statusEl.textContent = 'Running multi-agent analysis...';

  try {
    const data = await fetchJson(`${AGENTS_API}/api/agents/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ incident_id: incidentId, alert }),
    });
    const elapsed = ((performance.now() - started) / 1000).toFixed(2);
    statusEl.textContent = `Completed in ${elapsed}s.`;
    renderAnalysisResult(data, elapsed);
  } catch (err) {
    statusEl.textContent = 'Failed.';
    errCard.hidden = false;
    document.getElementById('analyze-error-text').textContent = err.message;
  } finally {
    clearInterval(timer);
    btn.disabled = false;
  }
}

async function handleGraphragSubmit(event) {
  event.preventDefault();
  const btn = document.getElementById('btn-run-graphrag');
  const statusEl = document.getElementById('graphrag-status');
  const errCard = document.getElementById('graphrag-error');
  const resWrap = document.getElementById('graphrag-results');
  errCard.hidden = true;

  const query = document.getElementById('input-graphrag-query').value.trim();
  btn.disabled = true;
  statusEl.textContent = 'Querying GraphRAG API...';

  try {
    const data = await fetchJson(`${GRAPHRAG_API}/api/graphrag/query`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query }),
    });
    const stats = data.statistics || {};
    document.getElementById('gr-stat-vector').textContent = String(stats.vector_results ?? 0);
    document.getElementById('gr-stat-rels').textContent = String(stats.relationships ?? 0);
    document.getElementById('gr-stat-paths').textContent = String(stats.attack_paths ?? 0);
    document.getElementById('gr-stat-chars').textContent = Number(stats.llm_context_characters ?? 0).toLocaleString();

    const tbody = document.getElementById('gr-techniques-body');
    tbody.replaceChildren();
    (data.techniques || []).forEach((t, idx) => {
      const desc = (t.description || '').replace(/\s+/g, ' ').slice(0, 240);
      tbody.append(el('tr', {}, [
        el('td', { className: 'mono', text: String(t.retrieval_rank || idx + 1) }),
        el('td', {}, el('span', { className: 'badge badge-info mono', text: t.mitre_id || '—' })),
        el('td', {}, el('strong', { text: t.name || '—' })),
        el('td', { className: 'mono', text: t.distance != null ? Number(t.distance).toFixed(4) : '—' }),
        el('td', { className: 'desc-cell', text: desc + ((t.description || '').length > 240 ? '…' : '') }),
      ]));
    });

    document.getElementById('gr-llm-context').textContent = data.llm_context || '';
    resWrap.hidden = false;
    statusEl.textContent = `Returned ${(data.techniques || []).length} techniques.`;
  } catch (err) {
    resWrap.hidden = true;
    errCard.hidden = false;
    statusEl.textContent = 'Failed.';
    document.getElementById('graphrag-error-text').textContent = err.message;
  } finally {
    btn.disabled = false;
  }
}

async function loadFeedback() {
  const policyBody = document.getElementById('policy-body');
  const histBody = document.getElementById('history-body');
  policyBody.replaceChildren();
  histBody.replaceChildren();

  try {
    const data = await fetchJson(`${AGENTS_API}/api/feedback`);
    const entries = Object.entries(data.policy || {});
    if (!entries.length) {
      policyBody.append(el('tr', {}, el('td', { colSpan: 5, className: 'muted', text: 'No policy records yet.' })));
    } else {
      entries.forEach(([strategy, p]) => {
        const adj = Number(p.priority_adjustment || 0);
        const adjVariant = adj > 0 ? 'success' : adj < 0 ? 'danger' : 'muted';
        policyBody.append(el('tr', {}, [
          el('td', { text: strategy }),
          el('td', { className: 'mono', text: String(p.success_count ?? 0) }),
          el('td', { className: 'mono', text: String(p.failure_count ?? 0) }),
          el('td', { className: 'mono', text: `${Math.round(Number(p.success_rate || 0) * 100)}%` }),
          el('td', {}, el('span', { className: `badge badge-${adjVariant} mono`, text: adj > 0 ? `+${adj}` : String(adj) })),
        ]));
      });
    }

    const history = data.history || [];
    if (!history.length) {
      histBody.append(el('tr', {}, el('td', { colSpan: 5, className: 'muted', text: 'No analyst feedback recorded yet.' })));
    } else {
      [...history].reverse().forEach((h) => {
        histBody.append(el('tr', {}, [
          el('td', { className: 'mono', text: h.incident_id }),
          el('td', { text: h.recommendation }),
          el('td', { text: h.outcome }),
          el('td', {}, el('span', {
            className: `badge badge-${h.success ? 'success' : 'danger'}`,
            text: h.success ? 'Success' : 'Failure',
          })),
          el('td', { className: 'mono', text: Number(h.confidence || 0).toFixed(2) }),
        ]));
      });
    }
  } catch (err) {
    policyBody.append(el('tr', {}, el('td', { colSpan: 5, className: 'muted', text: `Error: ${err.message}` })));
  }
}

async function submitFeedbackRecord(payload, statusEl) {
  statusEl.textContent = 'Saving...';
  try {
    await fetchJson(`${AGENTS_API}/api/feedback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    statusEl.textContent = 'Feedback saved and policy updated.';
    loadFeedback();
  } catch (err) {
    statusEl.textContent = `Error: ${err.message}`;
  }
}

async function loadResults() {
  const wrap = document.getElementById('results-list');
  wrap.replaceChildren();
  try {
    const data = await fetchJson(`${AGENTS_API}/api/results`);
    const items = data.results || [];
    if (!items.length) {
      wrap.append(el('p', { className: 'muted', text: 'No saved JSON results found.' }));
      return;
    }
    items.forEach((item, idx) => {
      const details = el('details', { className: 'result-card', ...(idx === 0 ? { open: '' } : {}) }, [
        el('summary', {}, [
          el('span', { className: 'mono', text: item.filename }),
          el('span', {
            className: 'badge badge-info',
            text: item.data?.status || (item.data?.pipeline_complete ? 'pipeline_complete' : 'saved'),
          }),
        ]),
        el('pre', { className: 'code-block', text: JSON.stringify(item.data, null, 2) }),
      ]);
      wrap.append(details);
    });
  } catch (err) {
    wrap.append(el('p', { className: 'muted', text: `Error loading results: ${err.message}` }));
  }
}

async function loadMlSummary() {
  const warn = document.getElementById('ml-warnings');
  const tbody = document.getElementById('ml-body');
  warn.replaceChildren();
  tbody.replaceChildren();
  try {
    const data = await fetchJson(`${AGENTS_API}/api/ml-summary`);
    (data.known_limitations || []).forEach((w) => warn.append(el('li', { text: w })));
    (data.rows || []).forEach((r) => {
      const fmt = (v) => (v != null && v !== '' ? Number(v).toFixed(4) : '—');
      tbody.append(el('tr', {}, [
        el('td', { text: r.dataset }),
        el('td', {}, el('strong', { text: r.model })),
        el('td', { className: 'mono', text: r.train_time_s }),
        el('td', { className: 'mono', text: r.latency_ms }),
        el('td', { className: 'mono', text: fmt(r.accuracy) }),
        el('td', { className: 'mono', text: fmt(r.precision) }),
        el('td', { className: 'mono', text: fmt(r.recall) }),
        el('td', { className: 'mono', text: fmt(r.f1_macro) }),
      ]));
    });
  } catch (err) {
    warn.append(el('li', { text: `Error loading ML summary: ${err.message}` }));
  }
}

// Wire navigation
document.querySelectorAll('.nav-item').forEach((btn) => {
  btn.addEventListener('click', () => switchView(btn.dataset.view));
});
document.querySelectorAll('[data-goto]').forEach((btn) => {
  btn.addEventListener('click', () => switchView(btn.dataset.goto));
});
document.getElementById('btn-quick-analyze').addEventListener('click', () => switchView('analyze'));
document.getElementById('btn-refresh-status').addEventListener('click', refreshStatus);
document.getElementById('btn-refresh-feedback').addEventListener('click', loadFeedback);
document.getElementById('btn-refresh-results').addEventListener('click', loadResults);

// Wire presets
document.querySelectorAll('[data-preset]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const p = ALERT_PRESETS[btn.dataset.preset];
    if (!p) return;
    document.getElementById('input-incident-id').value = p.incident_id;
    document.getElementById('input-event-type').value = p.event_type;
    document.getElementById('input-source-ip').value = p.source_ip;
    document.getElementById('input-dest-ip').value = p.destination_ip;
    document.getElementById('input-protocol').value = p.protocol;
    document.getElementById('input-failed-attempts').value = p.failed_attempts;
    document.getElementById('input-description').value = p.description;
  });
});

document.querySelectorAll('[data-query]').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.getElementById('input-graphrag-query').value = btn.dataset.query;
    document.getElementById('graphrag-form').requestSubmit();
  });
});

// Wire in-panel tabs
const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
function selectTab(selected) {
  tabs.forEach((tab) => {
    const active = tab === selected;
    tab.setAttribute('aria-selected', String(active));
    tab.tabIndex = active ? 0 : -1;
    const panel = document.getElementById(tab.dataset.panel);
    if (panel) panel.hidden = !active;
  });
}
tabs.forEach((tab, idx) => {
  tab.addEventListener('click', () => selectTab(tab));
  tab.addEventListener('keydown', (e) => {
    let next = idx;
    if (e.key === 'ArrowRight') next = (idx + 1) % tabs.length;
    else if (e.key === 'ArrowLeft') next = (idx - 1 + tabs.length) % tabs.length;
    else return;
    e.preventDefault();
    selectTab(tabs[next]);
    tabs[next].focus();
  });
});

// Wire forms
document.getElementById('analyze-form').addEventListener('submit', handleAnalyzeSubmit);
document.getElementById('graphrag-form').addEventListener('submit', handleGraphragSubmit);

document.getElementById('inline-feedback-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const rec = document.getElementById('fb-recommendation').value.trim();
  submitFeedbackRecord(
    {
      incident_id: lastAnalysis?.incident_id || document.getElementById('input-incident-id').value.trim(),
      recommendation: rec,
      action: rec,
      outcome: document.getElementById('fb-outcome').value.trim(),
      success: document.getElementById('fb-success').value === 'true',
      analyst_feedback: document.getElementById('fb-notes').value.trim(),
      confidence: Number(lastAnalysis?.confidence || 0),
    },
    document.getElementById('inline-fb-status'),
  );
});

document.getElementById('feedback-form').addEventListener('submit', (e) => {
  e.preventDefault();
  submitFeedbackRecord(
    {
      incident_id: document.getElementById('f2-incident').value.trim(),
      recommendation: document.getElementById('f2-recommendation').value.trim(),
      action: document.getElementById('f2-action').value.trim(),
      outcome: document.getElementById('f2-outcome').value.trim(),
      success: document.getElementById('f2-success').value === 'true',
      analyst_feedback: document.getElementById('f2-notes').value.trim(),
      confidence: 0.8,
    },
    document.getElementById('f2-status'),
  );
});

// Initial load
refreshStatus();
