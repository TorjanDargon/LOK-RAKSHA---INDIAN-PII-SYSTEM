/* ── Config ───────────────────────────────────────────────────────────── */
const API = 'http://localhost:5000/api';

/* ── State ────────────────────────────────────────────────────────────── */
let state = {
  sessionId: null,
  status: 'idle',    // idle | uploaded | analyzing | redacted | downloaded
  filename: null,
  findings: [],
  summary: null,
};

// Conversation history for multi-turn context
let chatHistory = [];

/* ── Risk colors ─────────────────────────────────────────────────────── */
const RISK_COLORS = {
  CRITICAL: '#ef4444',
  HIGH:     '#f59e0b',
  MEDIUM:   '#fbbf24',
  LOW:      '#10b981',
  NONE:     '#10b981',
};

/* ═══════════════════════════════════════════════════════════════════════
   UPLOAD
═══════════════════════════════════════════════════════════════════════ */
const dropZone   = document.getElementById('drop-zone');
const fileInput  = document.getElementById('file-input');
const fileInfo   = document.getElementById('file-info');
const fileNameEl = document.getElementById('file-name');
const btnAnalyze = document.getElementById('btn-analyze');

// Drag & drop
dropZone.addEventListener('dragover', e => {
  e.preventDefault();
  dropZone.classList.add('drag-over');
});
dropZone.addEventListener('dragleave', () => dropZone.classList.remove('drag-over'));
dropZone.addEventListener('drop', e => {
  e.preventDefault();
  dropZone.classList.remove('drag-over');
  const file = e.dataTransfer.files[0];
  if (file) handleFile(file);
});
dropZone.addEventListener('click', e => {
  if (e.target === dropZone || e.target.classList.contains('drop-text') || e.target.classList.contains('drop-icon')) {
    fileInput.click();
  }
});
fileInput.addEventListener('change', () => {
  if (fileInput.files[0]) handleFile(fileInput.files[0]);
});

function handleFile(file) {
  const allowed = ['.pdf', '.png', '.jpg', '.jpeg', '.docx', '.txt'];
  const ext = '.' + file.name.split('.').pop().toLowerCase();
  if (!allowed.includes(ext)) {
    showToast('❌ Unsupported file type. Use PDF, PNG, JPG, DOCX, or TXT.', 'error');
    return;
  }
  state.filename = file.name;
  fileNameEl.textContent = file.name;
  fileInfo.style.display = 'flex';
  btnAnalyze.disabled = false;
  setStep(1);
  addBotMessage(
    `📄 *${file.name}* selected!\n\nReady to scan. Click **Analyze & Redact PII** to begin.\n\n` +
    `I'll check for Aadhaar numbers, PAN cards, phone numbers, emails, and more.`
  );
  // Upload immediately so user doesn't wait later
  uploadFile(file);
}

async function uploadFile(file) {
  const formData = new FormData();
  formData.append('file', file);
  try {
    const res = await fetch(`${API}/upload`, { method: 'POST', body: formData });
    const data = await res.json();
    if (data.session_id) {
      state.sessionId = data.session_id;
      state.status = 'uploaded';
    } else {
      showToast('Upload failed: ' + (data.error || 'Unknown error'), 'error');
    }
  } catch {
    showToast('Could not connect to server. Is the backend running?', 'error');
  }
}

function removeFile() {
  state.filename = null;
  state.sessionId = null;
  fileInput.value = '';
  fileInfo.style.display = 'none';
  btnAnalyze.disabled = true;
  setStep(1);
}

/* ═══════════════════════════════════════════════════════════════════════
   ANALYZE
═══════════════════════════════════════════════════════════════════════ */
async function analyzeDocument() {
  if (!state.sessionId) {
    showToast('No file uploaded yet.', 'error');
    return;
  }
  setStep(2);
  document.getElementById('panel-upload').style.display = 'none';
  document.getElementById('panel-results').style.display = 'none';
  document.getElementById('panel-report').style.display = 'none';
  document.getElementById('loading').style.display = 'block';

  const messages = [
    'Extracting text from document…',
    'Scanning for Aadhaar patterns…',
    'Checking for PAN card numbers…',
    'Detecting phone & email…',
    'Running deep PII analysis…',
    'Applying redactions…',
    'Generating privacy report…',
  ];
  let mi = 0;
  const msgEl = document.getElementById('loading-text');
  const ticker = setInterval(() => {
    msgEl.textContent = messages[mi % messages.length];
    mi++;
  }, 900);

  addBotMessage('🔍 Scanning your document now… I\'ll have the results in a moment.');

  try {
    const res = await fetch(`${API}/analyze/${state.sessionId}`);

    // Check content type before parsing — if not JSON, show raw error
    const contentType = res.headers.get('content-type') || '';
    if (!contentType.includes('application/json')) {
      const rawText = await res.text();
      console.error('Non-JSON response from /analyze:', rawText);
      clearInterval(ticker);
      showToast('Server error — check terminal for details', 'error');
      addBotMessage('❌ Server returned an unexpected response. Check your backend terminal for the full error message.');
      document.getElementById('loading').style.display = 'none';
      document.getElementById('panel-upload').style.display = 'block';
      return;
    }

    const data = await res.json();
    clearInterval(ticker);

    if (data.error) {
      showToast('Analysis error: ' + data.error, 'error');
      addBotMessage('❌ Error: ' + data.error);
      document.getElementById('loading').style.display = 'none';
      document.getElementById('panel-upload').style.display = 'block';
      return;
    }

    state.findings = data.findings || [];
    state.summary  = data.summary;
    state.status   = 'redacted';

    document.getElementById('loading').style.display = 'none';
    renderResults(data);
    renderReportVisual(data);
    setStep(3);

    // AI summary in chat
    const s = data.summary;
    const riskMsg = s.total === 0
      ? '✅ **No PII found!** Your document appears safe to share as-is.'
      : `🔴 Found **${s.total} PII items** across **${s.types.length} categories**.\n\nRisk level: **${s.risk_level}**\n\n${s.message}\n\n` +
        s.types.map(t => `• **${t.label}** (×${t.count}) — ${t.risk} risk`).join('\n');

    addBotMessage(
      `✅ Analysis complete!\n\n${riskMsg}\n\n` +
      `📥 Download the redacted document and privacy report below.\n\n` +
      `All files will be **permanently deleted** from the server within 60 seconds of download.`
    );

  } catch (err) {
    clearInterval(ticker);
    showToast('Analysis failed. Check server connection.', 'error');
    document.getElementById('loading').style.display = 'none';
    document.getElementById('panel-upload').style.display = 'block';
  }
}

/* ═══════════════════════════════════════════════════════════════════════
   RENDER RESULTS
═══════════════════════════════════════════════════════════════════════ */
function renderResults(data) {
  const s = data.summary;

  // Risk badge
  const badge = document.getElementById('risk-badge');
  badge.textContent = s.risk_level;
  badge.className = `risk-badge risk-${s.risk_level}`;

  // Summary message
  document.getElementById('summary-msg').textContent = s.message;

  // Stats
  const critical = s.types.filter(t => t.risk === 'CRITICAL').reduce((a, t) => a + t.count, 0);
  const high     = s.types.filter(t => t.risk === 'HIGH').reduce((a, t) => a + t.count, 0);
  const types    = s.types.length;

  const statsRow = document.getElementById('stats-row');
  statsRow.innerHTML = [
    { label: 'Total PII', value: s.total, color: '#00d4ff' },
    { label: 'Critical',  value: critical, color: '#ef4444' },
    { label: 'High Risk', value: high,     color: '#f59e0b' },
    { label: 'PII Types', value: types,    color: '#7c3aed' },
  ].map(c => `
    <div class="stat-card">
      <div class="stat-value" style="color:${c.color}">${c.value}</div>
      <div class="stat-label">${c.label}</div>
    </div>
  `).join('');

  // Findings
  const list = document.getElementById('findings-list');
  if (s.types.length === 0) {
    list.innerHTML = `<div class="finding-item">
      <span style="font-size:24px">✅</span>
      <div class="finding-content">
        <div class="finding-label">No PII Detected</div>
        <div class="finding-why">Your document is clean and safe to share.</div>
      </div>
    </div>`;
  } else {
    list.innerHTML = s.types.map(t => `
      <div class="finding-item">
        <div class="finding-risk-dot" style="background:${RISK_COLORS[t.risk] || '#94a3b8'}"></div>
        <div class="finding-content">
          <div class="finding-label">${t.label}</div>
          <div class="finding-count">×${t.count} instance${t.count > 1 ? 's' : ''} redacted</div>
          <div class="finding-why">${t.why}</div>
        </div>
        <span class="finding-risk-tag" style="background:${RISK_COLORS[t.risk]}22;color:${RISK_COLORS[t.risk]};border:1px solid ${RISK_COLORS[t.risk]}44">
          ${t.risk}
        </span>
      </div>
    `).join('');
  }

  document.getElementById('panel-results').style.display = 'block';
}

/* ═══════════════════════════════════════════════════════════════════════
   REPORT VISUAL
═══════════════════════════════════════════════════════════════════════ */
function renderReportVisual(data) {
  const s = data.summary;
  const now = new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' });
  const panel = document.getElementById('panel-report');
  const visual = document.getElementById('report-visual');

  const maxCount = Math.max(...s.types.map(t => t.count), 1);

  const bars = s.types.length === 0
    ? '<p style="color:var(--text3);font-size:13px;text-align:center;padding:20px">No PII detected — document is clean ✅</p>'
    : s.types.map(t => {
        const pct = Math.max((t.count / maxCount) * 100, 6);
        const c   = RISK_COLORS[t.risk] || '#94a3b8';
        return `
          <div class="bar-row">
            <div class="bar-label">${t.label}</div>
            <div class="bar-track">
              <div class="bar-fill" style="width:${pct}%;background:linear-gradient(90deg,${c},${c}88)">
                <span class="bar-count">×${t.count}</span>
              </div>
            </div>
          </div>
        `;
      }).join('');

  visual.innerHTML = `
    <div class="report-header-row">
      <div>
        <div style="font-size:13px;font-weight:700;color:var(--text)">${state.filename}</div>
        <div class="report-meta">Generated: <strong>${now} IST</strong></div>
      </div>
      <span class="risk-badge risk-${s.risk_level}">${s.risk_level} RISK</span>
    </div>

    <div class="chart-area">
      <div class="chart-title">📊 PII Distribution by Type</div>
      <div class="bar-chart">${bars}</div>
    </div>

    <div class="compliance-grid">
      <div class="compliance-card">
        <h4>📜 DPDP Act 2023</h4>
        <p>India's data protection law. Aadhaar & PAN are regulated personal data requiring explicit consent for processing.</p>
      </div>
      <div class="compliance-card">
        <h4>🏦 RBI Guidelines</h4>
        <p>RBI mandates masking of account numbers, UPI IDs, and financial identifiers in all shared documents.</p>
      </div>
      <div class="compliance-card">
        <h4>🔒 IT Act 2000 §43A</h4>
        <p>Requires reasonable security practices for sensitive personal data. Unmasked sharing is a violation.</p>
      </div>
      <div class="compliance-card">
        <h4>✅ Best Practice</h4>
        <p>Never share unredacted IDs via WhatsApp, email, or cloud. Always use a verified redaction tool.</p>
      </div>
    </div>
  `;

  panel.style.display = 'block';

  // Animate bars
  setTimeout(() => {
    document.querySelectorAll('.bar-fill').forEach(el => {
      const w = el.style.width;
      el.style.width = '0';
      setTimeout(() => el.style.width = w, 100);
    });
  }, 100);
}

/* ═══════════════════════════════════════════════════════════════════════
   DOWNLOAD
═══════════════════════════════════════════════════════════════════════ */
async function downloadFile(type) {
  if (!state.sessionId) {
    showToast('No session found.', 'error');
    return;
  }
  const btn = type === 'redacted' ? document.getElementById('btn-dl-doc') : document.getElementById('btn-dl-report');
  const orig = btn.innerHTML;
  btn.textContent = '⏳ Preparing…';
  btn.disabled = true;

  try {
    const res = await fetch(`${API}/download/${state.sessionId}/${type}`);
    if (!res.ok) {
      let errMsg = 'Unknown error';
      try { const e = await res.json(); errMsg = e.error || errMsg; } catch {}
      showToast('Download failed: ' + errMsg, 'error');
      btn.innerHTML = orig;
      btn.disabled = false;
      return;
    }

    const blob = await res.blob();
    const filename = type === 'redacted'
      ? `redacted_${state.filename}`
      : `pii_report_${state.sessionId.slice(0, 8)}.pdf`;

    // Force download — never open in browser
    const blobUrl = URL.createObjectURL(new Blob([blob], { type: 'application/octet-stream' }));
    const a = document.createElement('a');
    a.style.display = 'none';
    a.href = blobUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(blobUrl); a.remove(); }, 1000);

    showToast('✅ Download started! Files will be deleted from server shortly.', 'success');
    setStep(4);

    if (type === 'report') {
      addBotMessage(
        `📊 Report downloaded!\n\nYour privacy report includes:\n` +
        `• Full list of all redacted PII\n` +
        `• Risk assessment per category\n` +
        `• Compliance references (DPDP, RBI, IT Act)\n\n` +
        `🗑️ All server files are now being permanently deleted. Your privacy is protected.`
      );
    } else {
      addBotMessage(
        `📥 Redacted document downloaded!\n\nAll sensitive PII has been masked.\n\n` +
        `You can also download the **Privacy Report** for a detailed breakdown.`
      );
    }

  } catch {
    showToast('Download failed. Network error.', 'error');
  }
  btn.textContent = orig;
  btn.disabled = false;
}

/* ═══════════════════════════════════════════════════════════════════════
   CLEAR SESSION
═══════════════════════════════════════════════════════════════════════ */
async function clearSession() {
  if (state.sessionId) {
    await fetch(`${API}/session/${state.sessionId}`, { method: 'DELETE' }).catch(() => {});
  }
  state = { sessionId: null, status: 'idle', filename: null, findings: [], summary: null };
  fileInput.value = '';
  fileInfo.style.display = 'none';
  btnAnalyze.disabled = true;
  document.getElementById('panel-upload').style.display = 'block';
  document.getElementById('panel-results').style.display = 'none';
  document.getElementById('panel-report').style.display = 'none';
  document.getElementById('loading').style.display = 'none';
  setStep(1);
  showToast('🗑️ Session cleared. All files deleted.', 'info');
  addBotMessage('🗑️ Session cleared! All your files have been permanently deleted.\n\nUpload a new document whenever you\'re ready.');
}

/* ═══════════════════════════════════════════════════════════════════════
   STEPS
═══════════════════════════════════════════════════════════════════════ */
function setStep(n) {
  for (let i = 1; i <= 4; i++) {
    const el = document.getElementById(`step-${i}`);
    el.classList.remove('active', 'done');
    if (i < n)  el.classList.add('done');
    if (i === n) el.classList.add('active');
  }
}

/* ═══════════════════════════════════════════════════════════════════════
   TOAST
═══════════════════════════════════════════════════════════════════════ */
let toastTimer;
function showToast(msg, type = 'info') {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = `toast show ${type}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 3500);
}

/* ═══════════════════════════════════════════════════════════════════════
   CHAT / ASSISTANT
═══════════════════════════════════════════════════════════════════════ */
function addBotMessage(text) {
  const container = document.getElementById('chat-messages');
  const html = markdownLite(text);
  container.insertAdjacentHTML('beforeend', `
    <div class="msg msg-bot">
      <div class="msg-avatar">🤖</div>
      <div class="msg-bubble">${html}</div>
    </div>
  `);
  container.scrollTop = container.scrollHeight;
}

function addUserMessage(text) {
  const container = document.getElementById('chat-messages');
  container.insertAdjacentHTML('beforeend', `
    <div class="msg msg-user">
      <div class="msg-avatar">👤</div>
      <div class="msg-bubble">${escapeHtml(text)}</div>
    </div>
  `);
  container.scrollTop = container.scrollHeight;
}

async function sendChat() {
  const input = document.getElementById('chat-input');
  const msg = input.value.trim();
  if (!msg) return;
  input.value = '';
  addUserMessage(msg);

  // Show typing
  const container = document.getElementById('chat-messages');
  container.insertAdjacentHTML('beforeend', `
    <div class="msg msg-bot" id="typing">
      <div class="msg-avatar">🤖</div>
      <div class="msg-bubble" style="color:var(--text3)">●●●</div>
    </div>
  `);
  container.scrollTop = container.scrollHeight;

  // Add user message to history
  chatHistory.push({ role: 'user', content: msg });
  // Keep last 20 turns
  if (chatHistory.length > 20) chatHistory = chatHistory.slice(-20);

  try {
    const res = await fetch(`${API}/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        message: msg,
        history: chatHistory.slice(0, -1), // send history excluding current message
        context: {
          status: state.status,
          session_id: state.sessionId,
          filename: state.filename,
        }
      }),
    });
    const data = await res.json();
    document.getElementById('typing')?.remove();
    addBotMessage(data.reply);
    // Add assistant reply to history
    chatHistory.push({ role: 'assistant', content: data.reply });
  } catch (err) {
    document.getElementById('typing')?.remove();
    addBotMessage('Sorry, I could not connect to the server. Make sure the backend is running on port 5000.');
    chatHistory.pop(); // remove failed user message
  }
}

function quickAsk(text) {
  document.getElementById('chat-input').value = text;
  sendChat();
}

/* ── Simple markdown-lite renderer ──────────────────────────────────── */
function markdownLite(text) {
  return escapeHtml(text)
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/\*(.+?)\*/g, '<em>$1</em>')
    .replace(/\n/g, '<br/>');
}
function escapeHtml(t) {
  return t.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

/* ═══════════════════════════════════════════════════════════════════════
   INIT
═══════════════════════════════════════════════════════════════════════ */
window.addEventListener('DOMContentLoaded', () => {
  addBotMessage(
    `👋 Welcome to **PII Shield**! I'm Aria, your privacy assistant.\n\n` +
    `Here's how this works:\n` +
    `1️⃣ Upload your document (PDF, image, DOCX, TXT)\n` +
    `2️⃣ I'll scan it for sensitive PII\n` +
    `3️⃣ Download the redacted version + privacy report\n` +
    `4️⃣ All files auto-delete after download\n\n` +
    `Ask me anything about PII protection, or just upload your document! 🚀`
  );
});