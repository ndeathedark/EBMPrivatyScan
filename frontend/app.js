'use strict';
/* EBMPrivatyScan: lógica de la interfaz. Sin manejadores en línea ni innerHTML con
   datos externos: todo el contenido dinámico se inserta con textContent (evita XSS). */

const API = '/api/v1';
const STATUS_LABELS = {
  CUMPLE: 'Sin brechas observadas', BRECHA: 'Posible brecha', ALERTA: 'Revisar',
  NO_CONCLUYENTE: 'No concluyente', NO_APLICA: 'No aplica', INFORMATIVO: 'Informativo',
};
const state = { whatsapp: null, user: null, audit: null, tokens: new Map(), authMode: 'login', pendingEmail: null, resendTimer: null, resetToken: null };
const $ = (id) => document.getElementById(id);

// ------------------------------------------------------------------ API
async function api(path, { method = 'GET', body, token, raw = false } = {}) {
  const headers = {};
  if (method !== 'GET') headers['X-Requested-With'] = 'EBMPrivatyScan';   // protección CSRF
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (token) headers['X-Audit-Token'] = token;
  let response;
  try {
    response = await fetch(API + path, {
      method, headers, credentials: 'same-origin', cache: 'no-store',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch (err) {
    throw new Error('No se pudo conectar con el servidor. Revisa tu conexión e inténtalo de nuevo.');
  }
  if (!response.ok) {
    let message = `La solicitud no se completó (HTTP ${response.status}).`;
    try {
      const data = await response.json();
      if (typeof data.detail === 'string') message = data.detail;
    } catch (_) { /* respuesta sin JSON */ }
    if (response.status === 429) message += ' (límite de uso alcanzado)';
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }
  return raw ? response : response.json();
}

function show(el, visible = true) { el.hidden = !visible; }
function message(el, text, kind = '') {
  el.textContent = text;
  el.className = 'notice' + (kind ? ` notice-${kind}` : '');
  show(el, Boolean(text));
}
function formatDate(value) {
  try {
    return new Date(value).toLocaleString('es-CL', { timeZone: 'America/Santiago', dateStyle: 'medium', timeStyle: 'short' });
  } catch (_) { return String(value); }
}
// Nivel de seguridad = 100 - riesgo: más alto, más seguro.
function scoreOf(item) {
  if (Number.isFinite(item?.security_score)) return item.security_score;
  return 100 - (Number(item?.risk_percentage) || 0);
}

function scoreLevel(score) {
  if (score < 50) return 'high';      // riesgo alto
  if (score < 80) return 'medium';
  return 'low';
}

function securityColor(score) {
  if (score < 50) return 'var(--gap)';
  if (score < 80) return 'var(--warn)';
  return 'var(--ok)';
}

// ------------------------------------------------------------------ Vistas
const VIEWS = { evaluator: 'viewEvaluator', history: 'viewHistory', admin: 'viewAdmin' };

function isAdmin() { return state.user?.role === 'admin'; }

function setView(view) {
  for (const [name, id] of Object.entries(VIEWS)) show($(id), name === view);
  document.querySelectorAll('.nav-link').forEach((b) => {
    if (b.dataset.view === view) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
  });
  if (view === 'history') void loadHistory();
  if (view === 'admin') void loadAdmin();
}

function renderSession() {
  const logged = Boolean(state.user);
  show($('btnLogin'), !logged);
  show($('btnLogout'), logged);
  show($('navHistory'), logged);
  show($('whoami'), logged);
  show($('navAdmin'), isAdmin());
  $('whoami').textContent = logged ? state.user.email : '';
  const onPrivateView = !$('viewHistory').hidden || !$('viewAdmin').hidden;
  if (onPrivateView && (!logged || (!$('viewAdmin').hidden && !isAdmin()))) setView('evaluator');
}

async function refreshSession() {
  try {
    const data = await api('/auth/me');
    state.user = data.authenticated ? data.user : null;
  } catch (err) {
    // Sin sesión válida o API no disponible: la interfaz sigue funcionando en modo invitado.
    console.info('Sesión no disponible:', err.message);
    state.user = null;
  }
  renderSession();
}

// ------------------------------------------------------------------ Auditoría
function normaliseUrl(value) {
  const trimmed = value.trim();
  if (!trimmed) return '';
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
}

const prefersReducedMotion = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

// Pasos que se muestran mientras el servidor trabaja. Los tiempos son aproximados:
// el servidor no informa su avance, por eso la barra se acerca al 95 % y espera la respuesta.
const LOADING_STEPS = [
  [0, 'Verificando que el sitio sea público'],
  [2, 'Comprobando el certificado HTTPS'],
  [4, 'Abriendo el sitio en un navegador aislado'],
  [9, 'Buscando el aviso de cookies'],
  [13, 'Detectando rastreadores antes y después de rechazar'],
  [18, 'Revisando formularios y el canal de WhatsApp'],
  [22, 'Leyendo la política de privacidad'],
];
const loadingState = { timer: null, start: 0 };

function renderSteps(elapsed, done = false) {
  const items = LOADING_STEPS.map(([at, label], i) => {
    const next = LOADING_STEPS[i + 1]?.[0] ?? Infinity;
    const li = document.createElement('li');
    let stateName = 'pending';
    if (done || elapsed >= next) stateName = 'done';
    else if (elapsed >= at) stateName = 'active';
    li.className = `step step-${stateName}`;
    li.textContent = label;
    return li;
  });
  $('loadingSteps').replaceChildren(...items);
}

function setProgress(pct) {
  $('progressBar').value = Math.round(pct);
}

function startLoading(url) {
  let host = url;
  try { host = new URL(url).hostname; } catch (_) { /* se muestra tal cual */ }
  $('loadingHost').textContent = host;
  loadingState.start = performance.now();
  let lastStep = -1;
  const tick = () => {
    const elapsed = (performance.now() - loadingState.start) / 1000;
    $('loadingElapsed').textContent = `${Math.floor(elapsed)} s`;
    setProgress(95 * (1 - Math.exp(-elapsed / 12)));
    const step = LOADING_STEPS.filter(([at]) => elapsed >= at).length;
    if (step !== lastStep) { renderSteps(elapsed); lastStep = step; }
  };
  tick();
  loadingState.timer = setInterval(tick, 250);
  show($('loading'));
}

async function stopLoading(success) {
  clearInterval(loadingState.timer);
  if (success) {
    renderSteps(Infinity, true);
    setProgress(100);
    if (!prefersReducedMotion()) await new Promise((resolve) => setTimeout(resolve, 450));
  }
  show($('loading'), false);
  setProgress(0);
}

async function runAudit(event) {
  event.preventDefault();
  const errorBox = $('formError');
  message(errorBox, '');
  const url = normaliseUrl($('urlInput').value);
  if (!url) { message(errorBox, 'Escribe la dirección del sitio, por ejemplo https://tudominio.cl', 'error'); $('urlInput').focus(); return; }
  if (!$('authorized').checked) { message(errorBox, 'Marca la declaración de autorización para continuar.', 'error'); $('authorized').focus(); return; }

  $('btnAudit').disabled = true;
  show($('results'), false);
  startLoading(url);
  let data = null;
  try {
    data = await api('/audit/quick', { method: 'POST', body: { url, authorized: true } });
    if (data.access_token) state.tokens.set(data.id, data.access_token);
  } catch (err) {
    message(errorBox, 'No se pudo completar el análisis: ' + err.message, 'error');
  }
  await stopLoading(Boolean(data));
  $('btnAudit').disabled = false;
  if (data) renderResult(data);
}

function formatEvidenceValue(value) {
  if (typeof value === 'boolean') return value ? 'sí' : 'no';
  if (Array.isArray(value)) return value.join(', ');
  return String(value);
}

function isEmptyEvidence(value) {
  return value === null || value === '' || (Array.isArray(value) && value.length === 0);
}

function buildEvidenceList(evidence) {
  const dl = document.createElement('dl');
  dl.className = 'evidence';
  for (const [key, value] of Object.entries(evidence || {})) {
    if (isEmptyEvidence(value)) continue;
    const dt = document.createElement('dt');
    dt.textContent = key.replaceAll('_', ' ');
    const dd = document.createElement('dd');
    dd.textContent = formatEvidenceValue(value);
    dl.append(dt, dd);
  }
  return dl;
}

function buildFinding(f) {
  const li = document.createElement('li');
  li.className = `finding st-${f.status}`;

  const top = document.createElement('div');
  top.className = 'finding-top';
  const h3 = document.createElement('h3');
  h3.textContent = f.category;
  const badge = document.createElement('span');
  badge.className = 'status';
  badge.textContent = STATUS_LABELS[f.status] || f.status;
  top.append(h3, badge);

  const p = document.createElement('p');
  p.textContent = f.explanation;

  const details = document.createElement('details');
  const summary = document.createElement('summary');
  summary.textContent = 'Ver evidencia y limitaciones';
  details.append(summary, buildEvidenceList(f.evidence));
  if (f.limitation) {
    const lim = document.createElement('p');
    lim.className = 'limitation';
    lim.textContent = 'Limitación: ' + f.limitation;
    details.append(lim);
  }
  li.append(top, p, details);
  return li;
}

function renderGauge(score) {
  const target = Math.min(100, Math.max(0, score));
  const gauge = $('gauge');
  gauge.style.setProperty('--risk-color', securityColor(target));
  gauge.dataset.level = scoreLevel(target);
  $('scaleMarker').style.left = '0%';
  requestAnimationFrame(() => { $('scaleMarker').style.left = `${target}%`; });
  if (prefersReducedMotion()) { $('resScore').textContent = String(target); return; }
  // Cuenta animada desde 0 hasta el valor final (≈1 s, desacelerando al final).
  const start = performance.now();
  const duration = 1100;
  const frame = (now) => {
    const t = Math.min(1, (now - start) / duration);
    $('resScore').textContent = String(Math.round(target * (1 - Math.pow(1 - t, 3))));
    if (t < 1) requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}

function countsOf(data) {
  if (data.summary) return data.summary;
  const statuses = (data.findings || []).map((f) => f.status);
  return { brechas: statuses.filter((s) => s === 'BRECHA').length, alertas: statuses.filter((s) => s === 'ALERTA').length };
}

function plural(n, one, many) { return `${n} ${n === 1 ? one : many}`; }

const VERDICTS = {
  high: {
    icon: '!',
    title: 'Riesgo alto: tu sitio podría estar exponiendo datos de tus clientes',
    text: 'La Ley N° 21.719 entra en vigencia el 15 de octubre de 2027 (fecha fijada por la Ley N° 21.855) y contempla '
      + 'multas de hasta 20.000 UTM para las infracciones gravísimas. Los puntos marcados como «Posible brecha» '
      + 'deberían corregirse antes de esa fecha.',
  },
  medium: {
    icon: '!',
    title: 'Riesgo medio: hay puntos que conviene corregir pronto',
    text: 'Desde el 15 de octubre de 2027 la Ley N° 21.719 sancionará las infracciones leves con multas de hasta '
      + '5.000 UTM y las graves con hasta 10.000 UTM. Aprovecha el plazo para corregir los puntos marcados.',
  },
  low: {
    icon: '✓',
    title: 'Buen nivel de seguridad',
    text: 'No observamos problemas importantes en lo que se puede revisar desde un navegador. '
      + 'Mantén la política de privacidad actualizada y vuelve a revisar el sitio cuando hagas cambios.',
  },
};

function renderVerdict(data, score) {
  const level = scoreLevel(score);
  const verdict = VERDICTS[level];
  const box = $('verdict');
  box.className = `verdict verdict-${level}`;
  $('verdictIcon').textContent = verdict.icon;
  $('verdictTitle').textContent = verdict.title;
  $('verdictText').textContent = verdict.text;
  const counts = countsOf(data);
  const parts = [];
  if (counts.brechas) parts.push(plural(counts.brechas, 'posible brecha', 'posibles brechas'));
  if (counts.alertas) parts.push(plural(counts.alertas, 'punto por revisar', 'puntos por revisar'));
  let summary = parts.length ? `Encontramos ${parts.join(' y ')}.` : '';
  if (summary && data.details_locked) summary += ' Crea una cuenta gratuita para ver el detalle de cada punto y cómo corregirlo.';
  $('verdictCounts').textContent = summary;
  show($('verdictCounts'), Boolean(summary));
  show(box);
  // Reinicia la animación de entrada cada vez que se muestra un resultado.
  box.classList.remove('animate');
  // Dos cuadros de animación: el navegador aplica el cambio y vuelve a iniciar la animación.
  requestAnimationFrame(() => requestAnimationFrame(() => box.classList.add('animate')));
}

function resultTitle(data) {
  if (data.final_url && data.final_url !== data.url) return `${data.url} → ${data.final_url}`;
  return data.url;
}

function renderResult(data) {
  state.audit = data;
  const locked = Boolean(data.details_locked);
  $('resTitle').textContent = resultTitle(data);
  $('resMeta').textContent = `Analizado el ${formatDate(data.created_at)}; disponible hasta el ${formatDate(data.expires_at)}`;
  const score = scoreOf(data);
  renderGauge(score);
  renderVerdict(data, score);
  // Sin cuenta solo se muestra el porcentaje; el servidor tampoco envía los hallazgos.
  show($('lockedPanel'), locked);
  show($('findingsList'), !locked);
  show($('btnPdf'), !locked);
  show($('btnShowEmail'), !locked);
  // Las brechas se muestran primero y las tarjetas entran una tras otra.
  const order = { BRECHA: 0, ALERTA: 1, NO_CONCLUYENTE: 2, INFORMATIVO: 3, NO_APLICA: 4, CUMPLE: 5 };
  const findings = [...(data.findings || [])].sort((a, b) => (order[a.status] ?? 9) - (order[b.status] ?? 9));
  $('findingsList').replaceChildren(...findings.map((f, i) => {
    const li = buildFinding(f);
    li.style.setProperty('--i', String(i));
    return li;
  }));
  resetContactAsk();
  renderWhatsApp(data);

  show($('emailForm'), false);
  $('btnShowEmail').setAttribute('aria-expanded', 'false');
  message($('actionMsg'), '');
  show($('results'));
  $('resTitle').focus({ preventScroll: true });
  $('results').scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth', block: 'start' });
}

// ------------------------------------------------------------------ ¿Te contactamos?
const answeredContact = new Set();   // análisis ya respondidos en esta visita

function resetContactAsk() {
  const audit = state.audit;
  // No se pregunta a los administradores ni dos veces por el mismo análisis.
  show($('contactAsk'), Boolean(audit) && !answeredContact.has(audit.id) && !isAdmin());
  show($('contactButtons'), true);
  show($('contactForm'), false);
  message($('contactMsg'), '');
}

function openContactForm() {
  const user = state.user;
  const guest = !user;
  // Con cuenta se usan sus datos; solo se piden los que falten (cuentas antiguas sin nombre o celular).
  show($('contactGuestFields'), guest || !user.full_name);
  show($('contactAccountInfo'), !guest);
  if (!guest) {
    $('contactAccountInfo').textContent = `Te contactaremos con los datos de tu cuenta: ${user.full_name || ''} `
      + `${user.email}${user.phone ? ' · ' + user.phone : ''}.`;
    $('contactEmail').value = user.email;
  }
  show($('contactButtons'), false);
  show($('contactForm'), true);
  $('contactConsent').checked = false;
  (guest ? $('contactName') : $('contactConsent')).focus();
}

async function sendContactAnswer(body) {
  const audit = state.audit;
  return api(`/audit/${audit.id}/contact`, { method: 'POST', body, token: state.tokens.get(audit.id) });
}

async function onContactNo() {
  const audit = state.audit;
  try { await sendContactAnswer({ wants_contact: false }); } catch (_) { /* «No» no guarda nada */ }
  answeredContact.add(audit.id);
  show($('contactButtons'), false);
  message($('contactMsg'), 'Entendido, no te contactaremos. Puedes descargar el informe cuando quieras.');
}

async function onContactSubmit(event) {
  event.preventDefault();
  if (!$('contactConsent').checked) {
    message($('contactMsg'), 'Marca la autorización para que podamos contactarte.', 'error');
    return;
  }
  const body = {
    wants_contact: true, consent: true,
    full_name: $('contactName').value.trim(), email: $('contactEmail').value.trim(),
    phone: $('contactPhone').value.trim(), company: $('contactCompany').value.trim(),
  };
  if (!state.user && (!body.full_name || !body.email)) {
    message($('contactMsg'), 'Escribe tu nombre y tu correo para que podamos contactarte.', 'error');
    return;
  }
  if (body.phone && !phoneIsValid(body.phone)) {
    message($('contactMsg'), 'El celular debe ser chileno, de 9 dígitos y comenzar con 9.', 'error');
    return;
  }
  $('btnContactSend').disabled = true;
  try {
    const data = await sendContactAnswer(body);
    answeredContact.add(state.audit.id);
    show($('contactForm'), false);
    message($('contactMsg'), data.message, 'ok');
  } catch (err) {
    message($('contactMsg'), err.message, 'error');
  } finally {
    $('btnContactSend').disabled = false;
  }
}

// ------------------------------------------------------------------ WhatsApp de la empresa
async function loadPublicConfig() {
  try { state.whatsapp = (await api('/config')).whatsapp_number || null; } catch (_) { state.whatsapp = null; }
}

function whatsAppMessage(data) {
  const score = scoreOf(data);
  const lines = [`Hola, analicé el sitio ${data.url} con EBMPrivatyScan y obtuvo un nivel de seguridad de ${score}%.`];
  const gaps = (data.findings || []).filter((f) => f.status === 'BRECHA').map((f) => f.category);
  const review = (data.findings || []).filter((f) => f.status === 'ALERTA').map((f) => f.category);
  if (gaps.length) lines.push(`Posibles brechas: ${gaps.join(', ')}.`);
  if (review.length) lines.push(`Puntos por revisar: ${review.join(', ')}.`);
  if (!gaps.length && !review.length) {
    const counts = countsOf(data);
    if (counts.brechas || counts.alertas) {
      const parts = [];
      if (counts.brechas) parts.push(plural(counts.brechas, 'posible brecha', 'posibles brechas'));
      if (counts.alertas) parts.push(plural(counts.alertas, 'punto por revisar', 'puntos por revisar'));
      lines.push(`Encontré ${parts.join(' y ')}.`);
    }
  }
  lines.push('Me gustaría que me ayuden a corregir las fallas detectadas.');
  return lines.join('\n');
}

function renderWhatsApp(data) {
  const visible = Boolean(state.whatsapp) && Boolean(data) && !isAdmin();
  show($('waHelp'), visible);
  if (!visible) return;
  $('btnWhatsApp').href = `https://wa.me/${state.whatsapp}?text=${encodeURIComponent(whatsAppMessage(data))}`;
}

function onWhatsAppClick() {
  const audit = state.audit;
  if (!audit) return;
  // Solo se cuenta el clic (conversión); el enlace se abre igual aunque esto falle.
  api(`/audit/${audit.id}/whatsapp-click`, { method: 'POST', token: state.tokens.get(audit.id) })
    .catch(() => { /* sin efecto para la persona */ });
}

async function downloadPdf(auditId) {
  const response = await api(`/audit/${encodeURIComponent(auditId)}/pdf`, { raw: true, token: state.tokens.get(auditId) });
  const blob = await response.blob();
  if (blob.type !== 'application/pdf') throw new Error('El servidor no devolvió un PDF.');
  const href = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = href;
  link.download = `informe_ley21719_${auditId}.pdf`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(href), 10_000);
}

async function onPdf() {
  const btn = $('btnPdf');
  btn.disabled = true;
  try { await downloadPdf(state.audit.id); message($('actionMsg'), 'Informe descargado.', 'ok'); }
  catch (err) { message($('actionMsg'), 'No se pudo descargar el PDF: ' + err.message, 'error'); }
  finally { btn.disabled = false; }
}

async function onSendEmail(event) {
  event.preventDefault();
  const email = $('emailInput').value.trim();
  if (!$('emailInput').checkValidity() || !email) { message($('actionMsg'), 'Escribe un correo válido.', 'error'); return; }
  const btn = $('btnSendEmail');
  btn.disabled = true;
  message($('actionMsg'), 'Enviando…');
  try {
    // La confirmación solo se muestra si el servidor responde con éxito (RF13).
    const data = await api(`/audit/${state.audit.id}/email`, { method: 'POST', body: { email }, token: state.tokens.get(state.audit.id) });
    message($('actionMsg'), data.message, 'ok');
    $('emailInput').value = '';
  } catch (err) {
    message($('actionMsg'), 'El informe no se envió: ' + err.message, 'error');
  } finally { btn.disabled = false; }
}

async function deleteAudit(auditId) {
  if (!confirm('¿Eliminar este análisis de forma permanente?')) return false;
  await api(`/audit/${encodeURIComponent(auditId)}`, { method: 'DELETE', token: state.tokens.get(auditId) });
  state.tokens.delete(auditId);
  return true;
}

async function onDeleteCurrent() {
  try {
    if (await deleteAudit(state.audit.id)) {
      show($('results'), false);
      state.audit = null;
      message($('formError'), 'El análisis fue eliminado.', 'ok');
    }
  } catch (err) { message($('actionMsg'), 'No se pudo eliminar: ' + err.message, 'error'); }
}

// ------------------------------------------------------------------ Historial
function historyMessageRow(text, isError = false) {
  const tr = document.createElement('tr');
  const td = document.createElement('td');
  td.colSpan = 4;
  td.className = 'help';
  if (isError) td.style.color = 'var(--gap)';
  td.textContent = text;
  tr.append(td);
  return tr;
}

function renderAccountData() {
  const user = state.user || {};
  const names = user.first_names
    ? [['Nombres', user.first_names], ['Apellidos', user.last_names]]
    : [['Nombre', user.full_name]];          // cuentas creadas antes de separar nombres y apellidos
  const rows = [...names, ['Correo', user.email], ['RUT', user.rut], ['Celular', user.phone],
                ['Empresa', user.company]];
  $('accountData').replaceChildren(...rows.flatMap(([label, value]) => {
    const dt = document.createElement('dt'); dt.textContent = label;
    const dd = document.createElement('dd'); dd.textContent = value || '—';
    return [dt, dd];
  }));
}

async function loadHistory() {
  renderAccountData();
  const body = $('historyBody');
  body.replaceChildren(historyMessageRow('Cargando…'));
  try {
    const data = await api('/history?limit=50');
    body.replaceChildren();
    if (!data.items.length) { body.append(historyMessageRow('Aún no tienes análisis. Ve a “Analizar” para crear el primero.')); return; }
    for (const item of data.items) {
      const tr = document.createElement('tr');
      const urlTd = document.createElement('td'); urlTd.className = 'url-cell'; urlTd.textContent = item.url;
      const riskTd = document.createElement('td');
      const score = scoreOf(item);
      const pill = document.createElement('span'); pill.className = 'risk-pill'; pill.style.color = securityColor(score);
      pill.textContent = `${score}%`; riskTd.append(pill);
      const dateTd = document.createElement('td'); dateTd.textContent = formatDate(item.created_at);
      const actTd = document.createElement('td'); actTd.className = 'actions-cell';
      const actions = document.createElement('div'); actions.className = 'row-actions';
      const viewBtn = document.createElement('button'); viewBtn.type = 'button'; viewBtn.className = 'btn'; viewBtn.textContent = 'Ver';
      viewBtn.addEventListener('click', async () => {
        try { const detail = await api(`/audit/${item.id}`); setView('evaluator'); renderResult(detail); }
        catch (err) { alert(err.message); }
      });
      const pdfBtn = document.createElement('button'); pdfBtn.type = 'button'; pdfBtn.className = 'btn'; pdfBtn.textContent = 'PDF';
      pdfBtn.addEventListener('click', () => { downloadPdf(item.id).catch((err) => alert(err.message)); });
      const delBtn = document.createElement('button'); delBtn.type = 'button'; delBtn.className = 'btn btn-danger-quiet'; delBtn.textContent = 'Eliminar';
      delBtn.addEventListener('click', async () => {
        try { if (await deleteAudit(item.id)) await loadHistory(); } catch (err) { alert(err.message); }
      });
      actions.append(viewBtn, pdfBtn, delBtn);
      actTd.append(actions);
      tr.append(urlTd, riskTd, dateTd, actTd);
      body.append(tr);
    }
  } catch (err) {
    body.replaceChildren(historyMessageRow('No se pudo cargar el historial: ' + err.message, true));
  }
}

// Eliminar la cuenta en dos pasos: contraseña y luego el código enviado al correo.
const deleteState = { timer: null };

function stopDeleteTimer() {
  if (deleteState.timer) clearInterval(deleteState.timer);
  deleteState.timer = null;
  $('deleteResendTimer').textContent = '';
  $('btnDeleteResend').disabled = false;
}

function startDeleteTimer(seconds) {
  stopDeleteTimer();
  let left = Math.max(1, Math.round(seconds));
  const tick = () => { $('deleteResendTimer').textContent = `Podrás pedir otro código en ${left} s`; };
  $('btnDeleteResend').disabled = true;
  tick();
  deleteState.timer = setInterval(() => {
    left -= 1;
    if (left <= 0) { stopDeleteTimer(); return; }
    tick();
  }, 1000);
}

function setDeleteStep(step) {
  show($('deleteStep1'), step === 1);
  show($('deleteStep2'), step === 2);
  message($('deleteMsg'), '');
  $((step === 1) ? 'deletePassword' : 'deleteCode').focus();
}

function openDeleteForm() {
  show($('deleteAccountForm'), true);
  show($('btnStartDelete'), false);
  $('btnStartDelete').setAttribute('aria-expanded', 'true');
  $('deletePassword').value = '';
  $('deleteCode').value = '';
  setDeleteStep(1);
}

function closeDeleteForm() {
  stopDeleteTimer();
  $('deletePassword').value = '';
  $('deleteCode').value = '';
  hidePasswords();
  message($('deleteMsg'), '');
  show($('deleteAccountForm'), false);
  show($('btnStartDelete'), true);
  $('btnStartDelete').setAttribute('aria-expanded', 'false');
}

function showDeleteCodeStep(data) {
  $('deleteEmail').textContent = data.email;
  $('deleteMinutes').textContent = String(data.expires_in_minutes);
  $('deletePassword').value = '';
  hidePasswords();
  setDeleteStep(2);
  startDeleteTimer(data.resend_after_seconds);
}

async function requestDeleteCode() {
  const password = $('deletePassword').value;
  if (!password) { message($('deleteMsg'), 'Escribe tu contraseña.', 'error'); $('deletePassword').focus(); return; }
  showDeleteCodeStep(await api('/auth/me/delete-code', { method: 'POST', body: { password } }));
}

async function confirmDeleteAccount() {
  const code = $('deleteCode').value.replace(/\D/g, '');
  if (code.length !== 6) { message($('deleteMsg'), 'Ingresa los 6 dígitos del código.', 'error'); $('deleteCode').focus(); return; }
  try {
    await api('/auth/me', { method: 'DELETE', body: { code } });
  } catch (err) {
    // Código vencido o demasiados intentos: hay que volver a confirmar la contraseña.
    if (/solicita|primero/i.test(err.message)) { stopDeleteTimer(); setDeleteStep(1); }
    throw err;
  }
  closeDeleteForm();
  state.user = null;
  renderSession();
  setView('evaluator');
  message($('formError'), 'Tu cuenta y todos tus análisis fueron eliminados. Te enviamos una confirmación al correo.', 'ok');
}

async function onDeleteAccount(event) {
  event.preventDefault();
  const step2 = !$('deleteStep2').hidden;
  const button = $(step2 ? 'btnDeleteConfirm' : 'btnDeleteSendCode');
  button.disabled = true;
  try {
    await (step2 ? confirmDeleteAccount() : requestDeleteCode());
  } catch (err) {
    message($('deleteMsg'), err.message, 'error');
  } finally {
    button.disabled = false;
  }
}

async function onDeleteResend() {
  try {
    const data = await api('/auth/me/delete-code/resend', { method: 'POST' });
    $('deleteCode').value = '';
    startDeleteTimer(data.resend_after_seconds);
    message($('deleteMsg'), 'Te enviamos un código nuevo. El anterior ya no sirve.', 'ok');
  } catch (err) {
    if (/primero/i.test(err.message)) setDeleteStep(1);
    message($('deleteMsg'), err.message, 'error');
  }
}

// ------------------------------------------------------------------ Administración
const ADMIN_COLUMNS = {
  audits: ['Dirección analizada', 'Seguridad', 'Fecha', 'Usuario', 'Acciones'],
  users: ['Nombre', 'Correo', 'RUT', 'Celular', 'Empresa', 'Rol', 'Registrado', 'Análisis', 'Última actividad', 'Acciones'],
  sites: ['Sitio', 'Análisis', 'Última seguridad', 'Último análisis', 'Acciones'],
  contacts: ['Nombre', 'Correo', 'Celular', 'Empresa', 'Sitio', 'Seguridad', 'Fecha', 'Estado', 'Acciones'],
  whatsapp: ['Sitio', 'Clics en WhatsApp', 'Seguridad más baja', 'Con cuenta', 'Último clic'],
};
const EMPTY_MESSAGES = {
  audits: 'No hay análisis que coincidan.',
  users: 'No hay usuarios que coincidan.',
  sites: 'No hay páginas analizadas que coincidan.',
  contacts: 'No hay solicitudes de contacto.',
  whatsapp: 'Aún nadie ha usado el botón de WhatsApp.',
};
const adminState = { owner: null };   // { id, email } cuando se filtra el historial por usuario

function adminMode() {
  return document.querySelector('input[name="adminMode"]:checked')?.value || 'audits';
}

function setAdminMode(mode) {
  const radio = document.querySelector(`input[name="adminMode"][value="${mode}"]`);
  if (radio) radio.checked = true;
}

function cell(text, className = '') {
  const td = document.createElement('td');
  if (className) td.className = className;
  td.textContent = text;
  return td;
}

function scoreCell(score) {
  const td = document.createElement('td');
  const pill = document.createElement('span');
  pill.className = 'risk-pill';
  if (!Number.isFinite(score)) { pill.textContent = '–'; td.append(pill); return td; }
  pill.style.color = securityColor(score);
  pill.textContent = `${score}%`;
  td.append(pill);
  return td;
}

function rowButton(label, onClick) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'btn';
  btn.textContent = label;
  btn.addEventListener('click', onClick);
  return btn;
}

function actionsCell(...buttons) {
  const td = document.createElement('td');
  td.className = 'actions-cell';
  const actions = document.createElement('div');
  actions.className = 'row-actions';
  actions.append(...buttons);
  td.append(actions);
  return td;
}

function auditActions(auditId) {
  return actionsCell(
    rowButton('Ver detalle', () => { void openAuditDetail(auditId); }),
    rowButton('PDF', () => { downloadPdf(auditId).catch((err) => alert(err.message)); }),
  );
}

function showUserHistory(owner) {
  adminState.owner = owner;
  setAdminMode('audits');
  void loadAdmin();
}

function ownerCell(item) {
  if (!item.owner_id) return cell(item.owner, 'owner-guest');
  const td = document.createElement('td');
  const link = document.createElement('button');
  link.type = 'button';
  link.className = 'btn btn-link owner-link';
  link.textContent = item.owner;
  link.title = 'Ver todo el historial de este usuario';
  link.addEventListener('click', () => showUserHistory({ id: item.owner_id, email: item.owner }));
  td.append(link);
  return td;
}

function auditRow(item) {
  const tr = document.createElement('tr');
  tr.append(cell(item.url, 'url-cell'), scoreCell(scoreOf(item)), cell(formatDate(item.created_at)),
            ownerCell(item), auditActions(item.id));
  return tr;
}

function userRow(item) {
  const tr = document.createElement('tr');
  const role = cell(item.role === 'admin' ? 'Administrador' : 'Usuario', item.role === 'admin' ? 'role-admin' : '');
  const last = item.last_activity ? formatDate(item.last_activity) : 'Sin análisis';
  tr.append(cell(item.full_name || '—'), cell(item.email, 'email-cell'), cell(item.rut || '—'), cell(item.phone || '—'),
            cell(item.company || '—'), role, cell(formatDate(item.created_at)), cell(String(item.audits)),
            cell(last), actionsCell(rowButton('Ver historial', () => showUserHistory({ id: item.id, email: item.email }))));
  return tr;
}

function siteRow(item) {
  const tr = document.createElement('tr');
  tr.append(cell(item.site, 'url-cell'), cell(String(item.analyses)), scoreCell(Number.isFinite(item.last_security) ? item.last_security : 100 - item.last_risk),
            cell(formatDate(item.last_analysed_at)), auditActions(item.last_audit_id));
  return tr;
}

function contactRow(item) {
  const tr = document.createElement('tr');
  if (item.status === 'contactado') tr.className = 'row-done';
  const status = cell(item.status === 'contactado' ? 'Contactado' : 'Pendiente',
                      item.status === 'contactado' ? 'status-done' : 'status-pending');
  const toggle = rowButton(item.status === 'contactado' ? 'Marcar pendiente' : 'Marcar contactado', async () => {
    try {
      await api(`/admin/contacts/${item.id}`, { method: 'PATCH',
        body: { status: item.status === 'contactado' ? 'pendiente' : 'contactado' } });
      await loadAdmin();
    } catch (err) { alert(err.message); }
  });
  const remove = rowButton('Eliminar', async () => {
    if (!confirm('¿Eliminar esta solicitud de contacto?')) return;
    try { await api(`/admin/contacts/${item.id}`, { method: 'DELETE' }); await loadAdmin(); } catch (err) { alert(err.message); }
  });
  const buttons = [toggle, remove];
  if (item.audit_id) buttons.unshift(rowButton('Ver análisis', () => { void openAuditDetail(item.audit_id); }));
  tr.append(cell(item.full_name), cell(item.email, 'email-cell'), cell(item.phone || '—'), cell(item.company || '—'),
            cell(item.site, 'url-cell'), scoreCell(item.security_score), cell(formatDate(item.created_at)), status,
            actionsCell(...buttons));
  return tr;
}

function whatsAppRow(item) {
  const tr = document.createElement('tr');
  tr.append(cell(item.site, 'url-cell'), cell(String(item.clicks)), scoreCell(item.security_score),
            cell(item.has_account ? 'Sí' : 'Invitado'), cell(formatDate(item.last_click)));
  return tr;
}

const ADMIN_ROWS = { audits: auditRow, users: userRow, sites: siteRow, contacts: contactRow, whatsapp: whatsAppRow };

function adminPath(mode) {
  const q = encodeURIComponent($('adminQuery').value.trim());
  if (mode === 'users') return `/admin/users?q=${q}`;
  if (mode === 'sites') return `/admin/sites?q=${q}`;
  if (mode === 'contacts') return `/admin/contacts?q=${q}`;
  if (mode === 'whatsapp') return '/admin/whatsapp';
  const owner = adminState.owner ? `&owner=${encodeURIComponent(adminState.owner.id)}` : '';
  return `/admin/audits?limit=500&q=${q}${owner}`;
}

function adminMessageRow(text, columns, isError = false) {
  const row = historyMessageRow(text, isError);
  row.firstChild.colSpan = columns;
  return row;
}

async function loadAdminStats() {
  try {
    const stats = await api('/admin/stats');
    $('statSites').textContent = String(stats.sites);
    $('statAudits').textContent = String(stats.audits);
    $('statGuests').textContent = String(stats.guest_audits);
    $('statUsers').textContent = String(stats.users);
    $('statContacts').textContent = String(stats.pending_contacts ?? 0);
    $('statWhatsApp').textContent = String(stats.whatsapp_clicks ?? 0);
  } catch (err) {
    console.info('No se pudieron cargar las estadísticas:', err.message);
  }
}

function renderAdminHead(columns) {
  const head = document.createElement('tr');
  for (const title of columns) {
    const th = document.createElement('th');
    th.scope = 'col';
    th.textContent = title;
    head.append(th);
  }
  $('adminHead').replaceChildren(head);
}

async function loadAdmin() {
  const mode = adminMode();
  if (mode !== 'audits') adminState.owner = null;
  const columns = ADMIN_COLUMNS[mode];
  renderAdminHead(columns);
  show($('adminFilter'), Boolean(adminState.owner));
  $('adminFilterName').textContent = adminState.owner ? adminState.owner.email : '';
  const body = $('adminBody');
  body.replaceChildren(adminMessageRow('Cargando…', columns.length));
  $('adminFoot').textContent = '';
  void loadAdminStats();

  try {
    const data = await api(adminPath(mode));
    if (data.items.length) body.replaceChildren(...data.items.map(ADMIN_ROWS[mode]));
    else body.replaceChildren(adminMessageRow(EMPTY_MESSAGES[mode], columns.length));
    const partial = data.items.length < data.total;
    $('adminFoot').textContent = partial ? `Mostrando ${data.items.length} de ${data.total}.` : `${data.total} en total.`;
  } catch (err) {
    body.replaceChildren(adminMessageRow('No se pudo cargar la administración: ' + err.message, columns.length, true));
  }
}

async function openAuditDetail(auditId) {
  try {
    const detail = await api(`/audit/${encodeURIComponent(auditId)}`);
    setView('evaluator');
    renderResult(detail);
  } catch (err) {
    alert(err.message);
  }
}

// ------------------------------------------------------------------ Acceso
const AUTH_MODES = {
  login: { title: 'Ingresar', submit: 'Ingresar', switch: 'Crear una cuenta', help: 'Con una cuenta, tus análisis quedan en un historial privado.' },
  register: { title: 'Crear cuenta', submit: 'Enviar código', switch: 'Ya tengo cuenta', help: 'Te enviaremos un código a tu correo para confirmar que es tuyo.' },
  verify: { title: 'Confirma tu correo', submit: 'Verificar', switch: 'Cambiar correo', help: '' },
  forgot: { title: 'Recuperar contraseña', submit: 'Enviar código', switch: 'Volver a ingresar', help: 'Escribe el correo de tu cuenta y te enviaremos un código de 6 dígitos para elegir una contraseña nueva.' },
  reset: { title: 'Verifica el código', submit: 'Verificar código', switch: 'Cambiar correo', help: '' },
  newpass: { title: 'Elige una contraseña nueva', submit: 'Cambiar contraseña', switch: 'Pedir otro código', help: '' },
};

function setAuthMode(mode) {
  const cfg = AUTH_MODES[mode];
  const codeStep = mode === 'verify' || mode === 'reset';
  state.authMode = mode;
  $('authTitle').textContent = cfg.title;
  $('authSubmit').textContent = cfg.submit;
  $('authSwitch').textContent = cfg.switch;
  $('authHelp').textContent = cfg.help;
  show($('authHelp'), Boolean(cfg.help));
  show($('passwordWrap'), mode === 'login' || mode === 'register');
  show($('forgotWrap'), mode === 'login');
  show($('verifyStep'), mode === 'verify');
  show($('resetStep'), mode === 'reset');
  show($('newPasswordStep'), mode === 'newpass');
  show($('credentialsStep'), !codeStep && mode !== 'newpass');
  show($('resendRow'), codeStep);
  $('authPassword').autocomplete = mode === 'register' ? 'new-password' : 'current-password';
  show($('pwHelp'), mode === 'register');
  show($('privacyWrap'), mode === 'register');
  show($('profileFields'), mode === 'register');
  message($('authError'), '');
  if (!codeStep) stopResendTimer();
  if (mode !== 'newpass') state.resetToken = null;
  hidePasswords();
}

// Botón del ojo: muestra u oculta la contraseña escrita para que la persona la revise.
function togglePassword(button) {
  const input = $(button.getAttribute('aria-controls'));
  const visible = input.type === 'password';
  input.type = visible ? 'text' : 'password';
  button.setAttribute('aria-pressed', String(visible));
  button.setAttribute('aria-label', visible ? 'Ocultar contraseña' : 'Mostrar contraseña');
  input.focus();
}

function hidePasswords() {
  document.querySelectorAll('.pw-toggle').forEach((button) => {
    $(button.getAttribute('aria-controls')).type = 'password';
    button.setAttribute('aria-pressed', 'false');
    button.setAttribute('aria-label', 'Mostrar contraseña');
  });
}

function openAuth(mode = 'login') {
  $('authForm').reset();
  state.pendingEmail = null;
  state.resetToken = null;
  setAuthMode(mode);
  $('authDialog').showModal();
  $('authEmail').focus();
}

function stopResendTimer() {
  if (state.resendTimer) clearInterval(state.resendTimer);
  state.resendTimer = null;
  $('resendTimer').textContent = '';
  $('btnResendCode').disabled = false;
}

// Evita pedir códigos seguidos: el botón se habilita cuando el servidor lo permite.
function startResendTimer(seconds) {
  stopResendTimer();
  let left = Math.max(1, Math.round(seconds));
  $('btnResendCode').disabled = true;
  $('resendTimer').textContent = `Podrás pedir otro en ${left} s`;
  state.resendTimer = setInterval(() => {
    left -= 1;
    if (left <= 0) { stopResendTimer(); return; }
    $('resendTimer').textContent = `Podrás pedir otro en ${left} s`;
  }, 1000);
}

function showCodeStep(mode, data) {
  state.pendingEmail = data.email;
  const prefix = mode === 'verify' ? 'verify' : 'reset';
  $(`${prefix}Email`).textContent = data.email;
  $(`${prefix}Minutes`).textContent = String(data.expires_in_minutes);
  $(`${prefix}Code`).value = '';
  $('resetPassword').value = '';
  setAuthMode(mode);
  startResendTimer(data.resend_after_seconds);
  $(`${prefix}Code`).focus();
}

async function finishLogin(user) {
  state.user = user;
  state.pendingEmail = null;
  state.resetToken = null;
  stopResendTimer();
  hidePasswords();
  $('authDialog').close();
  renderSession();
  await unlockCurrentAudit();
}

async function submitCredentials(mode) {
  const email = $('authEmail').value.trim();
  const password = $('authPassword').value;
  if (mode === 'forgot') {
    if (!email) { message($('authError'), 'Escribe el correo de tu cuenta.', 'error'); return; }
    showCodeStep('reset', await api('/auth/password/forgot', { method: 'POST', body: { email } }));
    return;
  }
  if (!email || !password) { message($('authError'), 'Completa el correo y la contraseña.', 'error'); return; }
  let profile = {};
  if (mode === 'register') {
    const [data, error, field] = readProfile();
    if (error) { message($('authError'), error, 'error'); $(field).focus(); return; }
    profile = data;
    if (!$('acceptPrivacy').checked) { message($('authError'), 'Debes aceptar la política de privacidad.', 'error'); return; }
  }
  try {
    if (mode === 'register') {
      showCodeStep('verify', await api('/auth/register', {
        method: 'POST', body: { email, password, accept_privacy: true, ...profile },
      }));
    } else {
      await finishLogin(await api('/auth/login', { method: 'POST', body: { email, password } }));
    }
  } finally {
    $('authPassword').value = '';
  }
}

// RUT chileno: módulo 11 (la misma validación se repite en el servidor).
function rutIsValid(value) {
  const clean = value.replace(/[.\s]/g, '').toUpperCase();
  const match = /^(\d{7,8})-?([\dK])$/.exec(clean);
  if (!match) return false;
  let total = 0; let factor = 2;
  for (const digit of [...match[1]].reverse()) {
    total += Number(digit) * factor;
    factor = factor === 7 ? 2 : factor + 1;
  }
  const expected = 11 - (total % 11);
  const specialDv = { 11: '0', 10: 'K' };
  const dv = specialDv[expected] ?? String(expected);
  return dv === match[2];
}

function formatRut(value) {
  const clean = value.replace(/[^\dkK]/g, '').toUpperCase().slice(0, 9);
  if (clean.length < 2) return clean;
  // Puntos cada tres dígitos desde la derecha (sin expresiones regulares con retroceso).
  const digits = clean.slice(0, -1);
  let body = '';
  for (let i = 0; i < digits.length; i++) {
    if (i > 0 && (digits.length - i) % 3 === 0) body += '.';
    body += digits[i];
  }
  return `${body}-${clean.slice(-1)}`;
}

function phoneIsValid(value) {
  let digits = value.replace(/[\s().+-]/g, '');
  if (digits.startsWith('56') && digits.length === 11) digits = digits.slice(2);
  return /^9\d{8}$/.test(digits);
}

const NAME_RE = /^[A-Za-zÁÉÍÓÚÜÑáéíóúüñ'’. -]{2,60}$/;

function readProfile() {
  const profile = {
    first_names: $('regFirstNames').value.trim(), last_names: $('regLastNames').value.trim(),
    rut: $('regRut').value.trim(), phone: $('regPhone').value.trim(), company: $('regCompany').value.trim(),
  };
  if (!NAME_RE.test(profile.first_names)) return [null, 'Escribe tus nombres (solo letras).', 'regFirstNames'];
  if (!NAME_RE.test(profile.last_names)) return [null, 'Escribe tus apellidos (solo letras).', 'regLastNames'];
  if (!rutIsValid(profile.rut)) return [null, 'El RUT no es válido: revisa el número y el dígito verificador.', 'regRut'];
  if (!phoneIsValid(profile.phone)) return [null, 'El celular debe ser chileno, de 9 dígitos y comenzar con 9.', 'regPhone'];
  return [profile, null, null];
}

function readCode(inputId) {
  const code = $(inputId).value.replace(/\D/g, '');
  if (code.length !== 6) {
    message($('authError'), 'Ingresa los 6 dígitos del código.', 'error');
    $(inputId).focus();
    return null;
  }
  return code;
}

async function submitCode() {
  const code = readCode('verifyCode');
  if (!code) return;
  try {
    await finishLogin(await api('/auth/verify', { method: 'POST', body: { email: state.pendingEmail, code } }));
  } catch (err) {
    // Si el registro se anuló (código vencido o demasiados intentos) se vuelve al formulario.
    if (/vuelve a crear|venci/i.test(err.message)) {
      setAuthMode('register');
      $('authEmail').value = state.pendingEmail || '';
    }
    throw err;
  }
}

function backToForgot() {
  setAuthMode('forgot');
  $('authEmail').value = state.pendingEmail || '';
}

// Paso 2 de la recuperación: primero se comprueba el código; recién entonces se pide la contraseña.
async function submitResetCode() {
  const code = readCode('resetCode');
  if (!code) return;
  try {
    const data = await api('/auth/password/verify-code', { method: 'POST', body: { email: state.pendingEmail, code } });
    stopResendTimer();
    setAuthMode('newpass');
    state.resetToken = data.reset_token;
    $('newPasswordEmail').textContent = state.pendingEmail;
    $('resetPassword').value = '';
    $('resetPassword').focus();
  } catch (err) {
    // Código vencido o demasiados intentos: se vuelve a pedir el correo.
    if (/solicita|venci/i.test(err.message)) backToForgot();
    throw err;
  }
}

// Paso 3: con el permiso que entregó el servidor al verificar el código, se guarda la contraseña.
async function submitNewPassword() {
  const newPassword = $('resetPassword').value;
  if (!newPassword) { message($('authError'), 'Escribe tu contraseña nueva.', 'error'); $('resetPassword').focus(); return; }
  try {
    await finishLogin(await api('/auth/password/reset', {
      method: 'POST', body: { email: state.pendingEmail, reset_token: state.resetToken, new_password: newPassword },
    }));
    $('resetPassword').value = '';
  } catch (err) {
    if (/venci/i.test(err.message)) { $('resetPassword').value = ''; backToForgot(); }
    throw err;
  }
}

async function onAuthSubmit(event) {
  event.preventDefault();
  $('authSubmit').disabled = true;
  try {
    if (state.authMode === 'verify') await submitCode();
    else if (state.authMode === 'reset') await submitResetCode();
    else if (state.authMode === 'newpass') await submitNewPassword();
    else await submitCredentials(state.authMode);
  } catch (err) {
    message($('authError'), err.message, 'error');
  } finally {
    $('authSubmit').disabled = false;
  }
}

async function onResendCode() {
  if (!state.pendingEmail) return;
  const resetting = state.authMode === 'reset';
  $('btnResendCode').disabled = true;
  try {
    const data = resetting
      ? await api('/auth/password/forgot', { method: 'POST', body: { email: state.pendingEmail } })
      : await api('/auth/resend-code', { method: 'POST', body: { email: state.pendingEmail } });
    message($('authError'), resetting
      ? 'Si el correo tiene una cuenta, te enviamos un código nuevo.'
      : 'Te enviamos un código nuevo. El anterior ya no sirve.', 'ok');
    startResendTimer(data.resend_after_seconds);
  } catch (err) {
    message($('authError'), err.message, 'error');
    $('btnResendCode').disabled = false;
  }
}

function onAuthSwitch() {
  const back = { verify: 'register', reset: 'forgot', newpass: 'forgot', forgot: 'login', login: 'register', register: 'login' };
  const next = back[state.authMode];
  const keepEmail = ['verify', 'reset', 'newpass'].includes(state.authMode);
  setAuthMode(next);
  if (keepEmail) $('authEmail').value = state.pendingEmail || '';
  $('authEmail').focus();
}

function onForgot() {
  setAuthMode('forgot');
  $('authEmail').focus();
}

function onlyDigits(input) {
  input.value = input.value.replace(/\D/g, '').slice(0, 6);
}

// Tras registrarse o iniciar sesión, el análisis hecho como invitado pasa a la cuenta
// y se muestran sus detalles sin tener que repetirlo.
async function unlockCurrentAudit() {
  const audit = state.audit;
  if (!audit?.details_locked) return;
  const token = state.tokens.get(audit.id);
  try {
    // Un administrador ve el detalle sin apropiarse del análisis del invitado.
    const claim = Boolean(token) && !isAdmin();
    const data = claim
      ? await api(`/audit/${audit.id}/claim`, { method: 'POST', token })
      : await api(`/audit/${audit.id}`, { token });
    renderResult(data);
  } catch (err) {
    message($('formError'), 'No se pudo abrir el detalle del análisis: ' + err.message, 'error');
  }
}

async function onLogout() {
  try { await api('/auth/logout', { method: 'POST' }); } catch (_) { /* se limpia igual */ }
  state.user = null;
  renderSession();
  if (state.audit?.details_locked === false) {
    // Al cerrar sesión no deben quedar a la vista detalles de la cuenta.
    show($('results'), false);
    state.audit = null;
  }
}

// ------------------------------------------------------------------ Inicio
document.addEventListener('DOMContentLoaded', () => {
  $('auditForm').addEventListener('submit', (event) => { void runAudit(event); });
  $('btnPdf').addEventListener('click', () => { void onPdf(); });
  $('btnShowEmail').addEventListener('click', () => {
    const open = $('emailForm').hidden;
    show($('emailForm'), open);
    $('btnShowEmail').setAttribute('aria-expanded', String(open));
    if (open) $('emailInput').focus();
  });
  $('emailForm').addEventListener('submit', (event) => { void onSendEmail(event); });
  $('btnDeleteAudit').addEventListener('click', () => { void onDeleteCurrent(); });
  document.querySelectorAll('.nav-link').forEach((b) => b.addEventListener('click', () => setView(b.dataset.view)));
  $('btnRefresh').addEventListener('click', () => { void loadHistory(); });
  $('btnAdminRefresh').addEventListener('click', () => { void loadAdmin(); });
  $('btnClearFilter').addEventListener('click', () => { adminState.owner = null; void loadAdmin(); });
  $('adminSearch').addEventListener('submit', (event) => { event.preventDefault(); void loadAdmin(); });
  document.querySelectorAll('input[name="adminMode"]').forEach((r) => r.addEventListener('change', () => { void loadAdmin(); }));
  $('btnUnlockRegister').addEventListener('click', () => openAuth('register'));
  $('btnUnlockLogin').addEventListener('click', () => openAuth('login'));
  $('deleteAccountForm').addEventListener('submit', (event) => { void onDeleteAccount(event); });
  $('btnStartDelete').addEventListener('click', openDeleteForm);
  $('btnDeleteResend').addEventListener('click', () => { void onDeleteResend(); });
  document.querySelectorAll('[data-delete-cancel]').forEach((b) => b.addEventListener('click', closeDeleteForm));
  $('btnLogin').addEventListener('click', () => openAuth('login'));
  $('btnLogout').addEventListener('click', () => { void onLogout(); });
  $('authSwitch').addEventListener('click', onAuthSwitch);
  $('btnResendCode').addEventListener('click', () => { void onResendCode(); });
  $('authDialog').addEventListener('close', stopResendTimer);
  $('verifyCode').addEventListener('input', () => onlyDigits($('verifyCode')));
  $('resetCode').addEventListener('input', () => onlyDigits($('resetCode')));
  $('btnForgot').addEventListener('click', onForgot);
  $('regRut').addEventListener('input', () => { $('regRut').value = formatRut($('regRut').value); });
  $('btnContactYes').addEventListener('click', openContactForm);
  $('btnWhatsApp').addEventListener('click', onWhatsAppClick);
  $('btnContactNo').addEventListener('click', () => { void onContactNo(); });
  $('btnContactCancel').addEventListener('click', () => { show($('contactForm'), false); show($('contactButtons'), true); });
  $('contactForm').addEventListener('submit', (event) => { void onContactSubmit(event); });
  $('authCancel').addEventListener('click', () => { stopResendTimer(); hidePasswords(); $('authDialog').close(); });
  document.querySelectorAll('.pw-toggle').forEach((b) => b.addEventListener('click', () => togglePassword(b)));
  $('authForm').addEventListener('submit', (event) => { void onAuthSubmit(event); });
  void refreshSession();
  void loadPublicConfig();
});
