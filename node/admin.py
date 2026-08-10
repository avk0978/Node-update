"""
Nevod Admin — production admin panel.

HTTP Basic Auth (NEVOD_ADMIN_PASSWORD).
Port: NEVOD_ADMIN_PORT (default 8766).
Aliases: data/aliases.json  (cell_id → display name).
"""

import base64
import logging
import time
from collections import deque
from pathlib import Path
from typing import TYPE_CHECKING

from aiohttp import web

if TYPE_CHECKING:
    from .node import Node

log = logging.getLogger(__name__)


def _repo_root() -> Path:
    """This file lives at <repo>/node/admin.py, so its grandparent is the repo
    root — where RELEASE.json/RELEASE.sig live (see update_checker.py)."""
    return Path(__file__).resolve().parent.parent


# ─── In-memory log ring buffer ────────────────────────────────────────────────

class _RingHandler(logging.Handler):
    def __init__(self, capacity=300):
        super().__init__()
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)-5s %(name)s — %(message)s",
                                            datefmt="%H:%M:%S"))
        self._buf: deque[str] = deque(maxlen=capacity)

    def emit(self, record):
        try:
            self._buf.append(self.format(record))
        except Exception:
            pass

    def lines(self) -> list[str]:
        return list(self._buf)


_ring = _RingHandler()
logging.getLogger().addHandler(_ring)


# ─── HTML ─────────────────────────────────────────────────────────────────────

_HTML = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Nevod Admin</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:monospace;background:#0d1117;color:#c9d1d9;min-height:100vh}
header{background:#161b22;border-bottom:1px solid #30363d;padding:14px 24px;
  display:flex;align-items:center;justify-content:space-between}
header h1{font-size:16px;color:#58a6ff;letter-spacing:1px}
#node-info{font-size:11px;color:#8b949e}
main{padding:24px;display:flex;flex-direction:column;gap:24px}
section{background:#161b22;border:1px solid #21262d;border-radius:8px;overflow:hidden}
section h2{font-size:12px;text-transform:uppercase;letter-spacing:1px;color:#8b949e;
  padding:12px 16px;border-bottom:1px solid #21262d;display:flex;align-items:center;gap:12px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;padding:10px 16px;color:#8b949e;font-size:11px;
  border-bottom:1px solid #21262d;font-weight:normal}
td{padding:10px 16px;border-bottom:1px solid #161b22;vertical-align:middle}
tr:last-child td{border-bottom:none}
tr:hover td{background:#1c2128}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}
.online .dot{background:#3fb950}
.offline .dot{background:#6e3030}
.cell-id{color:#484f58;font-size:11px}
.alias-inp{background:#0d1117;border:1px solid #30363d;color:#c9d1d9;
  padding:4px 8px;border-radius:4px;font-family:monospace;font-size:12px;width:140px}
.alias-inp:focus{border-color:#58a6ff;outline:none}
button{font-family:monospace;font-size:12px;border:none;border-radius:4px;
  padding:4px 12px;cursor:pointer;transition:opacity .15s}
button:hover{opacity:.8}
.btn-save{background:#1a4a1a;color:#3fb950}
.btn-del{background:#4a1a1a;color:#f85149}
.btn-danger{background:#6e3030;color:#f85149;font-size:12px;padding:6px 14px}
.btn-warn{background:#4a3a00;color:#d29922;font-size:12px;padding:6px 14px}
.buf{color:#d29922;font-size:11px}
#logs-box{background:#0d1117;padding:14px 16px;font-size:11px;line-height:1.6;
  max-height:400px;overflow-y:auto;color:#8b949e;white-space:pre-wrap;word-break:break-all}
.err{color:#f85149;font-size:11px;padding:6px 16px}
.stat{color:#3fb950}
.code-badge{display:inline-block;background:#0d1117;border:1px solid #30363d;
  border-radius:4px;padding:2px 8px;font-size:13px;letter-spacing:2px;color:#58a6ff;
  cursor:pointer;user-select:all}
.code-badge:hover{border-color:#58a6ff}
.used{opacity:.4;text-decoration:line-through}
.tag-ok{color:#3fb950;font-size:11px}
.tag-no{color:#f85149;font-size:11px}
.tag-warn{color:#d29922;font-size:11px}
#diag-body .dot{margin-right:8px}
#diag-body .ok .dot{background:#3fb950}
#diag-body .warn .dot{background:#d29922}
#diag-body .fail .dot{background:#f85149}
#diag-body .diag-row{padding:10px 16px;border-bottom:1px solid #161b22;font-size:13px}
#diag-body .diag-row:last-child{border-bottom:none}
#diag-body .diag-detail{color:#8b949e;font-size:11px;margin-top:4px;margin-left:16px}
.qr-wrap{text-align:center;padding:12px 16px}
#qr-overlay{display:none;position:fixed;inset:0;background:rgba(0,0,0,.85);
  z-index:100;align-items:center;justify-content:center;flex-direction:column;gap:16px}
#qr-overlay.open{display:flex}
#qr-box{background:#161b22;border:1px solid #30363d;border-radius:12px;
  padding:24px;text-align:center;max-width:340px;width:90%}
#qr-canvas{border-radius:8px;background:#fff;padding:8px}
#qr-code-text{font-size:22px;letter-spacing:4px;color:#58a6ff;margin:12px 0 4px}
#qr-exp{color:#8b949e;font-size:11px}
#qr-close{background:#2d333b;border:1px solid #444;color:#c9d1d9;border-radius:6px;
  padding:6px 20px;cursor:pointer;font-family:monospace;font-size:13px;margin-top:8px}
</style>
</head>
<body>
<header>
  <h1>◈ NEVOD ADMIN</h1>
  <span id="node-info">загрузка...</span>
</header>

<!-- QR overlay -->
<div id="qr-overlay" onclick="closeQR()">
  <div id="qr-box" onclick="event.stopPropagation()">
    <div style="color:#8b949e;font-size:11px;margin-bottom:8px">Покажи экран новому участнику</div>
    <canvas id="qr-canvas" width="220" height="220"></canvas>
    <div id="qr-code-text">—</div>
    <div id="qr-exp" style="color:#8b949e;font-size:11px"></div>
    <button id="qr-close" onclick="closeQR()">Закрыть</button>
  </div>
</div>

<main>
  <!-- Ячейки -->
  <section>
    <h2>Ячейки <span id="cell-stat" class="stat"></span>
      <span style="margin-left:auto;display:flex;gap:8px">
        <button class="btn-warn" onclick="resetRegs()" title="Очистить регистрации — участники войдут снова без нового кода">Сбросить регистрации</button>
        <button class="btn-danger" onclick="fullReset()" title="Полный сброс — все должны заново ввести код приглашения">Полный сброс</button>
      </span>
    </h2>
    <table>
      <thead><tr><th>Имя</th><th>cell_id</th><th>Статус</th><th>Буфер</th><th>Регистрация</th><th></th></tr></thead>
      <tbody id="cells-body"></tbody>
    </table>
    <div id="cells-err" class="err"></div>
  </section>

  <!-- Приглашения -->
  <section>
    <h2>Приглашения
      <button onclick="createInvite()" style="background:#1a3a1a;color:#3fb950;margin-left:8px">+ Создать код</button>
      <button onclick="loadInvites()" style="background:#1a2a3a;color:#58a6ff;margin-left:4px">обновить</button>
    </h2>
    <div id="inv-token" style="display:none;padding:10px 16px;font-size:11px;color:#8b949e">
      QR ниже уже содержит адрес узла — новому пользователю достаточно отсканировать его, вводить адрес вручную не нужно.
      Короткий код (на случай без камеры): <span id="inv-token-text" class="code-badge" style="letter-spacing:0;font-size:12px" onclick="copyInviteToken()"></span>
    </div>
    <table>
      <thead><tr><th>Код</th><th>Создан</th><th>Действует до</th><th>Статус</th><th>Использован</th></tr></thead>
      <tbody id="inv-body"></tbody>
    </table>
    <div id="inv-err" class="err"></div>
  </section>

  <!-- Известные узлы -->
  <section>
    <h2>Известные узлы <span id="nodes-stat" class="stat"></span>
      <button onclick="loadNodes()" style="background:#1a2a3a;color:#58a6ff;margin-left:auto">обновить</button>
    </h2>
    <table>
      <thead><tr><th>Название</th><th>node_id</th><th>Адрес</th><th>Статус</th><th>Тип</th><th>Последний раз на связи</th></tr></thead>
      <tbody id="nodes-body"></tbody>
    </table>
    <div id="nodes-err" class="err"></div>
  </section>

  <!-- Приглашения нод -->
  <section>
    <h2>Приглашения нод
      <button onclick="createNodeInvite()" style="background:#1a3a1a;color:#3fb950;margin-left:8px">+ Создать инвайт ноды</button>
      <button onclick="loadNodeInvites()" style="background:#1a2a3a;color:#58a6ff;margin-left:4px">обновить</button>
    </h2>
    <div id="node-inv-token" style="display:none;padding:10px 16px;font-size:11px;color:#8b949e">
      Токен для нового узла (передать администратору лично, не публично):
      <div style="margin-top:6px">
        <span id="node-inv-token-text" class="code-badge" style="letter-spacing:0;font-size:12px" onclick="copyNodeToken()"></span>
      </div>
    </div>
    <table>
      <thead><tr><th>Код</th><th>Создан</th><th>Действует до</th><th>Статус</th><th>Кем использован</th></tr></thead>
      <tbody id="node-inv-body"></tbody>
    </table>
    <div id="node-inv-err" class="err"></div>
  </section>

  <!-- Допущенные ячейки -->
  <section>
    <h2>Допущенные ячейки <span id="allowed-stat" class="stat"></span>
      <button onclick="loadAllowed()" style="background:#1a2a3a;color:#58a6ff;margin-left:auto">обновить</button>
    </h2>
    <table>
      <thead><tr><th>cell_id</th><th>Кем приглашён</th><th>Вошёл</th><th>Может приглашать</th><th></th></tr></thead>
      <tbody id="allowed-body"></tbody>
    </table>
  </section>

  <!-- Самодиагностика -->
  <section>
    <h2>Самодиагностика
      <button id="diag-btn" onclick="runDiagnostics()" style="background:#1a2a3a;color:#58a6ff;margin-left:auto">Проверить</button>
    </h2>
    <div id="diag-body">
      <div class="diag-row" style="color:#484f58">Нажмите «Проверить» — займёт до ~10 секунд (проверка внешней доступности ждёт ответ пира).</div>
    </div>
    <div id="diag-err" class="err"></div>
  </section>

  <!-- Логи -->
  <section>
    <h2>Логи <button onclick="loadLogs()" style="background:#1a2a3a;color:#58a6ff;margin-left:8px">обновить</button></h2>
    <div id="logs-box">...</div>
  </section>
</main>

<script>
// ── tiny QR encoder (data-URL via canvas) ────────────────────────────
// We use a public CDN lib embedded via dynamic import, fallback to text only
let _qrlib = null;
async function _getQR(){
  if(_qrlib) return _qrlib;
  try{
    // qrcode-generator (UMD, no dependencies)
    await new Promise((res,rej)=>{
      const s=document.createElement('script');
      s.src='https://cdn.jsdelivr.net/npm/qrcode-generator@1.4.4/qrcode.min.js';
      s.onload=res; s.onerror=rej; document.head.appendChild(s);
    });
    _qrlib=window.qrcode; return _qrlib;
  }catch(e){return null;}
}
async function drawQR(text){
  const canvas=document.getElementById('qr-canvas');
  const ctx=canvas.getContext('2d');
  ctx.clearRect(0,0,220,220);
  const lib=await _getQR();
  if(!lib){ctx.fillStyle='#888';ctx.font='14px monospace';ctx.fillText('QR недоступен',10,110);return;}
  const qr=lib(0,'M'); qr.addData(text); qr.make();
  const n=qr.getModuleCount(), cell=Math.floor(220/n);
  ctx.fillStyle='#fff'; ctx.fillRect(0,0,220,220);
  ctx.fillStyle='#000';
  for(let r=0;r<n;r++) for(let c=0;c<n;c++)
    if(qr.isDark(r,c)) ctx.fillRect(c*cell,r*cell,cell,cell);
}

function showQR(code, expiresAt){
  document.getElementById('qr-code-text').textContent=code;
  const rem=Math.round((expiresAt-Date.now()/1000)/60);
  document.getElementById('qr-exp').textContent='Действует ещё ~'+rem+' мин';
  drawQR(code);
  document.getElementById('qr-overlay').classList.add('open');
}
function closeQR(){ document.getElementById('qr-overlay').classList.remove('open'); }

// ── helpers ──────────────────────────────────────────────────────────
function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')}
function ts(sec){return new Date(sec*1000).toLocaleString('ru-RU')}
function shortId(id){return esc(id.slice(0,16))+'…'}

// ── cells ────────────────────────────────────────────────────────────
async function loadCells(){
  const r = await fetch('/nevod-admin/api/cells');
  const data = await r.json();
  document.getElementById('node-info').textContent =
    (data.node_name ? data.node_name + '  |  ' : '') +
    'node: ' + data.node_id.slice(0,16) + '…  |  ' + data.address +
    '  |  режим: ' + (data.invite_mode || 'open');
  const cells = data.cells;
  const online = cells.filter(c=>c.online).length;
  document.getElementById('cell-stat').textContent =
    online + ' онлайн / ' + cells.length + ' всего';
  const tbody = document.getElementById('cells-body');
  tbody.innerHTML = '';
  for(const c of cells){
    const tr = document.createElement('tr');
    tr.className = c.online ? 'online' : 'offline';
    tr.innerHTML = `
      <td><input class="alias-inp" value="${esc(c.alias)}" data-id="${esc(c.cell_id)}"
          onkeydown="if(event.key==='Enter')saveAlias(this)"></td>
      <td class="cell-id" title="${esc(c.cell_id)}">${shortId(c.cell_id)}</td>
      <td><span class="dot"></span>${c.online ? 'онлайн' : 'офлайн'}</td>
      <td class="buf">${c.buffered > 0 ? c.buffered + ' msg' : '—'}</td>
      <td>${ts(c.registered_at)}</td>
      <td><button class="btn-save" onclick="saveAlias(this.closest('tr').querySelector('.alias-inp'))">✓</button>
          <button class="btn-del" onclick="delCell('${esc(c.cell_id)}',this.closest('tr'))">✕</button></td>`;
    tbody.appendChild(tr);
  }
}

async function saveAlias(inp){
  const cell_id = inp.dataset.id;
  const alias = inp.value.trim();
  await fetch('/nevod-admin/api/cells/' + encodeURIComponent(cell_id) + '/alias', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({alias})
  });
  inp.style.borderColor='#3fb950';
  setTimeout(()=>inp.style.borderColor='',1000);
}

async function delCell(cell_id, tr){
  if(!confirm('Удалить ячейку ' + cell_id.slice(0,16) + '…?')) return;
  const r = await fetch('/nevod-admin/api/cells/' + encodeURIComponent(cell_id), {method:'DELETE'});
  if(r.ok) tr.remove(); else alert('Ошибка: ' + await r.text());
}

async function resetRegs(){
  if(!confirm('Сбросить регистрации?\\nЯчейки войдут снова без повторного ввода кода.')) return;
  const r = await fetch('/nevod-admin/api/reset/registrations', {method:'POST'});
  if(r.ok) loadCells(); else alert('Ошибка: ' + await r.text());
}

async function fullReset(){
  if(!confirm('ПОЛНЫЙ СБРОС?\\nВсе участники должны будут заново ввести код приглашения.\\nЭто необратимо.')) return;
  const r = await fetch('/nevod-admin/api/reset/full', {method:'POST'});
  if(r.ok){ loadCells(); loadInvites(); loadAllowed(); }
  else alert('Ошибка: ' + await r.text());
}

// ── invites ──────────────────────────────────────────────────────────
let _lastInviteToken = '';
async function createInvite(){
  const r = await fetch('/nevod-admin/api/invites', {method:'POST'});
  const data = await r.json();
  if(!data.ok){ alert('Ошибка: ' + data.error); return; }
  await loadInvites();
  _lastInviteToken = data.token;
  document.getElementById('inv-token-text').textContent = data.code;
  document.getElementById('inv-token').style.display = 'block';
  showQR(data.token, data.expires_at);
}
function copyInviteToken(){
  if(!_lastInviteToken) return;
  navigator.clipboard?.writeText(_lastInviteToken);
}

async function loadInvites(){
  const r = await fetch('/nevod-admin/api/invites');
  const data = await r.json();
  const tbody = document.getElementById('inv-body');
  tbody.innerHTML = '';
  for(const inv of data.invites){
    const tr = document.createElement('tr');
    tr.className = inv.used ? 'used' : '';
    tr.innerHTML = `
      <td><span class="code-badge" onclick="showQR('${esc(inv.code)}',${inv.expires_at})" title="Показать QR">${esc(inv.code)}</span></td>
      <td>${ts(inv.created_at)}</td>
      <td>${ts(inv.expires_at)}</td>
      <td>${inv.used ? '<span class="tag-no">использован</span>' : '<span class="tag-ok">активен</span>'}</td>
      <td class="cell-id">${inv.used_by ? shortId(inv.used_by) : '—'}</td>`;
    tbody.appendChild(tr);
  }
  if(!data.invites.length) tbody.innerHTML='<tr><td colspan="5" style="color:#484f58;padding:12px 16px">нет кодов</td></tr>';
}

// ── known nodes ──────────────────────────────────────────────────────
async function loadNodes(){
  const r = await fetch('/nevod-admin/api/nodes');
  const data = await r.json();
  document.getElementById('nodes-stat').textContent = data.nodes.length + ' шт';
  const tbody = document.getElementById('nodes-body');
  tbody.innerHTML = '';
  for(const n of data.nodes){
    const tr = document.createElement('tr');
    tr.className = n.status === 'online' ? 'online' : 'offline';
    tr.innerHTML = `
      <td>${n.name ? esc(n.name) : '<span class="cell-id">—</span>'}</td>
      <td class="cell-id" title="${esc(n.node_id)}">${shortId(n.node_id)}</td>
      <td>${esc(n.address)}</td>
      <td><span class="dot"></span>${n.status === 'online' ? 'онлайн' : 'офлайн'}</td>
      <td>${esc(n.type)}</td>
      <td>${ts(n.last_seen)}</td>`;
    tbody.appendChild(tr);
  }
  if(!data.nodes.length) tbody.innerHTML='<tr><td colspan="6" style="color:#484f58;padding:12px 16px">нет известных узлов</td></tr>';
}

// ── node invites ─────────────────────────────────────────────────────
let _lastNodeToken = '';
async function createNodeInvite(){
  const r = await fetch('/nevod-admin/api/node-invites', {method:'POST'});
  const data = await r.json();
  if(!data.ok){ alert('Ошибка: ' + data.error); return; }
  await loadNodeInvites();
  _lastNodeToken = data.token;
  document.getElementById('node-inv-token-text').textContent = data.token;
  document.getElementById('node-inv-token').style.display = 'block';
  showQR(data.token, data.expires_at);
}
function copyNodeToken(){
  if(!_lastNodeToken) return;
  navigator.clipboard?.writeText(_lastNodeToken);
}
async function loadNodeInvites(){
  const r = await fetch('/nevod-admin/api/node-invites');
  const data = await r.json();
  const tbody = document.getElementById('node-inv-body');
  tbody.innerHTML = '';
  for(const inv of data.invites){
    const tr = document.createElement('tr');
    tr.className = inv.used ? 'used' : '';
    tr.innerHTML = `
      <td><span class="code-badge">${esc(inv.code)}</span></td>
      <td>${ts(inv.created_at)}</td>
      <td>${ts(inv.expires_at)}</td>
      <td>${inv.used ? '<span class="tag-no">использован</span>' : '<span class="tag-ok">активен</span>'}</td>
      <td class="cell-id">${inv.used_by ? shortId(inv.used_by) : '—'}</td>`;
    tbody.appendChild(tr);
  }
  if(!data.invites.length) tbody.innerHTML='<tr><td colspan="5" style="color:#484f58;padding:12px 16px">нет кодов</td></tr>';
}

// ── allowed cells ────────────────────────────────────────────────────
async function loadAllowed(){
  const r = await fetch('/nevod-admin/api/allowed');
  const data = await r.json();
  document.getElementById('allowed-stat').textContent = data.cells.length + ' шт';
  const tbody = document.getElementById('allowed-body');
  tbody.innerHTML = '';
  for(const c of data.cells){
    const cid=esc(c.cell_id);
    const label=c.display_name||shortId(c.cell_id);
    tr=document.createElement('tr');
    tr.innerHTML=`
      <td title="${cid}" style="cursor:default">
        ${c.display_name
          ? `<span style="color:#c9d1d9;font-weight:500">${esc(c.display_name)}</span>
             <span class="cell-id" style="margin-left:6px;font-size:10px">${shortId(c.cell_id)}</span>`
          : `<span class="cell-id">${shortId(c.cell_id)}</span>`}
      </td>
      <td>${c.invited_by==='admin'
            ? '<span style="color:#d29922">admin</span>'
            : c.invited_by_name
              ? `<span style="color:#c9d1d9">${esc(c.invited_by_name)}</span>`
              : `<span class="cell-id">${shortId(c.invited_by)}</span>`
          }</td>
      <td>${ts(c.joined_at)}</td>
      <td>${c.can_invite
        ? '<span class="tag-ok">да</span>'
        : '<span class="tag-no">нет</span>'}</td>
      <td><button style="background:#1a2a3a;color:#58a6ff;font-family:monospace;font-size:11px;border:none;border-radius:4px;padding:3px 8px;cursor:pointer"
          onclick="toggleInvite('${cid}',${c.can_invite})">${c.can_invite?'Забрать право':'Дать право'}</button></td>`;
    tbody.appendChild(tr);
  }
  if(!data.cells.length) tbody.innerHTML='<tr><td colspan="5" style="color:#484f58;padding:12px 16px">нет допущенных ячеек</td></tr>';
}

async function toggleInvite(cell_id, current){
  const action = current ? 'revoke' : 'grant';
  await fetch('/nevod-admin/api/allowed/'+encodeURIComponent(cell_id)+'/invite-right',
    {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({action})});
  loadAllowed();
}

// ── self-diagnostics ────────────────────────────────────────────────
async function runDiagnostics(){
  const btn = document.getElementById('diag-btn');
  const body = document.getElementById('diag-body');
  const err = document.getElementById('diag-err');
  err.textContent = '';
  btn.disabled = true;
  body.innerHTML = '<div class="diag-row" style="color:#484f58">Проверяю…</div>';
  try{
    const r = await fetch('/nevod-admin/api/diagnostics');
    const data = await r.json();
    body.innerHTML = '';
    for(const c of data.checks){
      const row = document.createElement('div');
      row.className = 'diag-row ' + c.status;
      row.innerHTML = `<span class="dot"></span><b>${esc(c.label)}</b>
        <div class="diag-detail">${esc(c.detail)}</div>`;
      body.appendChild(row);
    }
  }catch(e){
    err.textContent = 'Не удалось получить результаты: ' + e;
    body.innerHTML = '';
  }finally{
    btn.disabled = false;
  }
}

// ── logs ─────────────────────────────────────────────────────────────
async function loadLogs(){
  const r = await fetch('/nevod-admin/api/logs');
  const data = await r.json();
  const box = document.getElementById('logs-box');
  box.textContent = data.lines.join('\\n');
  box.scrollTop = box.scrollHeight;
}

loadCells(); loadInvites(); loadNodeInvites(); loadNodes(); loadAllowed(); loadLogs();
setInterval(loadCells, 5000);
setInterval(loadInvites, 15000);
setInterval(loadNodeInvites, 15000);
setInterval(loadNodes, 15000);
setInterval(loadAllowed, 15000);
setInterval(loadLogs, 10000);
</script>
</body>
</html>"""


# ─── Admin server ─────────────────────────────────────────────────────────────

class AdminServer:
    def __init__(self, node: "Node", password: str, username: str | None = None):
        self._node = node
        self._password = password
        # None preserves the historical password-only check (production VPS
        # deployment via NEVOD_ADMIN_PASSWORD has no username concept) — only
        # the installer-driven local node supplies both and gets both checked.
        self._username = username or None
        self._runner = None

    def _check_auth(self, request: web.Request) -> bool:
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Basic "):
            return False
        try:
            decoded = base64.b64decode(auth[6:]).decode()
            user, pwd = decoded.split(":", 1)
            if self._username is not None and user != self._username:
                return False
            return pwd == self._password
        except Exception:
            return False

    @web.middleware
    async def _auth_middleware(self, request: web.Request, handler):
        if request.path.startswith("/nevod-card") or request.path.startswith("/nevod-update"):
            return await handler(request)
        if not self._check_auth(request):
            return web.Response(
                status=401,
                headers={"WWW-Authenticate": 'Basic realm="Nevod Admin"'},
                text="Unauthorized",
            )
        return await handler(request)

    async def _handle_index(self, _req):
        return web.Response(text=_HTML, content_type="text/html")

    async def _handle_cells(self, _req):
        storage = self._node.storage
        cells = await storage.list_cells()
        buf_counts = await storage.buffer_count()
        connected_ids = {c.peer_node_id for c in await self._node.transport.connections.all()}

        return web.json_response({
            "node_id":     self._node.identity.node_id,
            "node_name":   self._node.identity.name,
            "address":     self._node.identity.address,
            "invite_mode": self._node.identity.invite_mode,
            "cells": [
                {
                    "cell_id":       c.cell_id,
                    "alias":         c.display_name,
                    "online":        c.cell_id in connected_ids,
                    "buffered":      buf_counts.get(c.cell_id, 0),
                    "registered_at": c.registered_at,
                    "is_home":       c.is_home,
                }
                for c in cells
            ],
        })

    async def _handle_set_alias(self, request: web.Request):
        cell_id = request.match_info["cell_id"]
        data = await request.json()
        alias = str(data.get("alias", "")).strip()
        await self._node.storage.set_display_name(cell_id, alias)
        return web.json_response({"ok": True})

    async def _handle_delete_cell(self, request: web.Request):
        from .protocol import Packet, T, encode_payload, sign_packet
        cell_id = request.match_info["cell_id"]
        await self._node.storage.delete_cell(cell_id)
        conn = await self._node.transport.connections.get(cell_id)
        if conn:
            try:
                pkt = Packet(type=T.CELL_REMOVED,
                             payload=encode_payload({"reason": "admin_deleted"}),
                             from_addr=self._node.identity.node_id, to_addr=cell_id)
                sign_packet(pkt, self._node.identity.signing)
                await self._node.transport.send_via(conn, pkt)
            except Exception:
                pass
            await conn.close()
        log.info("admin: deleted cell %s", cell_id[:16])
        return web.json_response({"ok": True})

    async def _handle_wipe_all(self, _req):
        await self._node.storage.wipe_all()
        for conn in await self._node.transport.connections.all():
            try:
                await conn.close()
            except Exception:
                pass
        log.warning("admin: wiped all cells and buffers")
        return web.json_response({"ok": True})

    async def _handle_reset_registrations(self, _req):
        """Close all WSs and wipe cells/presence/buffers but keep allowed_cells."""
        for conn in await self._node.transport.connections.all():
            try:
                await conn.close()
            except Exception:
                pass
        await self._node.storage.wipe_registrations()
        log.warning("admin: reset registrations (allowed_cells preserved)")
        return web.json_response({"ok": True})

    async def _handle_full_reset(self, _req):
        """Wipe everything including allowed_cells — all users must re-invite."""
        for conn in await self._node.transport.connections.all():
            try:
                await conn.close()
            except Exception:
                pass
        await self._node.storage.full_reset()
        log.warning("admin: full reset — all registrations and invites cleared")
        return web.json_response({"ok": True})

    async def _handle_create_invite(self, _req):
        from .protocol import make_cell_invite_token
        code = await self._node.storage.create_invite(created_by="admin")
        expires_at = int(time.time()) + 600
        address, fingerprint = self._node._public_client_endpoint()
        token = make_cell_invite_token(address, fingerprint, code)
        log.info("admin: created invite code %s", code)
        return web.json_response({"ok": True, "code": code, "token": token, "expires_at": expires_at})

    async def _handle_list_invites(self, _req):
        invites = await self._node.storage.list_invites()
        return web.json_response({
            "invites": [
                {
                    "code":       inv.code,
                    "created_by": inv.created_by,
                    "created_at": inv.created_at,
                    "expires_at": inv.expires_at,
                    "used":       inv.used,
                    "used_by":    inv.used_by,
                }
                for inv in invites
            ]
        })

    async def _handle_list_nodes(self, _req):
        nodes = await self._node.storage.get_all_nodes()
        return web.json_response({
            "nodes": [
                {
                    "node_id":   n.node_id,
                    "name":      n.name,
                    "address":   n.address,
                    "status":    n.status,
                    "type":      n.type,
                    "last_seen": n.last_seen,
                }
                for n in nodes
            ]
        })

    async def _handle_diagnostics(self, _req):
        from .diagnostics import run_diagnostics
        checks = await run_diagnostics(self._node)
        return web.json_response({"checks": checks})

    async def _handle_join_node(self, request: web.Request):
        """Join this already-running node to another network by invite token —
        node.join() was previously only ever called once, at initial startup
        (nevod.py join / the installer wizard); there was no way to introduce
        two nodes that were both already up and running to each other."""
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"ok": False, "error": "invalid JSON body"}, status=400)
        token = str(body.get("token", "")).strip()
        bootstrap = str(body.get("address", "")).strip()
        fingerprint = str(body.get("fingerprint", "")).strip() or None
        invite_code = None
        if token:
            from .protocol import parse_node_invite_token
            try:
                bootstrap, fingerprint, invite_code = parse_node_invite_token(token)
            except ValueError as e:
                return web.json_response({"ok": False, "error": str(e)}, status=400)
        if not bootstrap:
            return web.json_response({"ok": False, "error": "address or token required"}, status=400)
        try:
            reachable = await self._node.join(bootstrap, expected_fingerprint=fingerprint,
                                              invite_code=invite_code)
        except Exception as e:
            return web.json_response({"ok": False, "error": str(e)}, status=400)
        return web.json_response({"ok": True, "reachable": reachable})

    async def _handle_create_node_invite(self, _req):
        from .protocol import make_node_invite_token
        code = await self._node.storage.create_node_invite(created_by=self._node.identity.node_id)
        expires_at = int(time.time()) + 600
        token = make_node_invite_token(
            self._node.identity.address, self._node.identity.tls_fingerprint, code,
        )
        log.info("admin: created node invite code %s", code)
        return web.json_response({"ok": True, "code": code, "token": token, "expires_at": expires_at})

    async def _handle_list_node_invites(self, _req):
        invites = await self._node.storage.list_node_invites()
        return web.json_response({
            "invites": [
                {
                    "code":       inv.code,
                    "created_by": inv.created_by,
                    "created_at": inv.created_at,
                    "expires_at": inv.expires_at,
                    "used":       inv.used,
                    "used_by":    inv.used_by,
                }
                for inv in invites
            ]
        })

    async def _handle_list_allowed(self, _req):
        cells = await self._node.storage.list_allowed_cells()
        return web.json_response({
            "cells": [
                {
                    "cell_id":        c.cell_id,
                    "display_name":   c.display_name,
                    "invited_by":     c.invited_by,
                    "invited_by_name": c.invited_by_name,
                    "joined_at":      c.joined_at,
                    "can_invite":     c.can_invite,
                }
                for c in cells
            ]
        })

    async def _handle_toggle_invite_right(self, request: web.Request):
        cell_id = request.match_info["cell_id"]
        data = await request.json()
        action = data.get("action", "grant")
        if action == "grant":
            await self._node.storage.grant_invite_right(cell_id)
        else:
            await self._node.storage.revoke_invite_right(cell_id)
        log.info("admin: %s invite right for %s", action, cell_id[:16])
        return web.json_response({"ok": True})

    async def _handle_logs(self, _req):
        return web.json_response({"lines": _ring.lines()})

    async def _handle_card_lookup(self, request: web.Request):
        """Public endpoint (no auth) — resolve short card code to cell_id + enc_pub."""
        code = request.match_info["code"].strip().upper()
        card = await self._node.storage.lookup_contact_card(code)
        if not card:
            return web.json_response({"error": "not_found"}, status=404)
        return web.json_response(card)

    # Public (no auth) fallback transport for update_checker.py — hands out THIS
    # node's own local copy of RELEASE.json/RELEASE.sig, whatever that currently
    # is (could itself be behind). No auth needed: the requester independently
    # verifies the Ed25519 signature against the hardcoded maintainer public key
    # before trusting anything, so serving this to anyone who asks reveals
    # nothing sensitive and can't be used to push a fake update — a forged or
    # stale response just fails verification on the requester's side.
    async def _handle_release_json(self, _req):
        path = _repo_root() / "RELEASE.json"
        if not path.exists():
            return web.json_response({"error": "not_found"}, status=404)
        return web.Response(body=path.read_bytes(), content_type="application/json")

    async def _handle_release_sig(self, _req):
        path = _repo_root() / "RELEASE.sig"
        if not path.exists():
            return web.json_response({"error": "not_found"}, status=404)
        return web.Response(body=path.read_bytes(), content_type="text/plain")

    def _make_app(self) -> web.Application:
        app = web.Application(middlewares=[self._auth_middleware])
        app.router.add_get("/nevod-admin",                                          self._handle_index)
        app.router.add_get("/nevod-admin/",                                         self._handle_index)
        app.router.add_get("/nevod-admin/api/cells",                                self._handle_cells)
        app.router.add_post("/nevod-admin/api/cells/{cell_id}/alias",               self._handle_set_alias)
        app.router.add_delete("/nevod-admin/api/cells/{cell_id}",                   self._handle_delete_cell)
        app.router.add_delete("/nevod-admin/api/cells",                             self._handle_wipe_all)
        app.router.add_post("/nevod-admin/api/reset/registrations",                 self._handle_reset_registrations)
        app.router.add_post("/nevod-admin/api/reset/full",                          self._handle_full_reset)
        app.router.add_post("/nevod-admin/api/invites",                             self._handle_create_invite)
        app.router.add_get("/nevod-admin/api/invites",                              self._handle_list_invites)
        app.router.add_post("/nevod-admin/api/node-invites",                        self._handle_create_node_invite)
        app.router.add_get("/nevod-admin/api/node-invites",                         self._handle_list_node_invites)
        app.router.add_get("/nevod-admin/api/nodes",                                self._handle_list_nodes)
        app.router.add_post("/nevod-admin/api/join-node",                           self._handle_join_node)
        app.router.add_get("/nevod-admin/api/diagnostics",                          self._handle_diagnostics)
        app.router.add_get("/nevod-admin/api/allowed",                              self._handle_list_allowed)
        app.router.add_post("/nevod-admin/api/allowed/{cell_id}/invite-right",      self._handle_toggle_invite_right)
        app.router.add_get("/nevod-admin/api/logs",                                 self._handle_logs)
        app.router.add_get("/nevod-card/{code}",                                    self._handle_card_lookup)
        app.router.add_get("/nevod-update/release.json",                            self._handle_release_json)
        app.router.add_get("/nevod-update/release.sig",                             self._handle_release_sig)
        return app

    async def start(self, port: int = 8766):
        self._runner = web.AppRunner(self._make_app())
        await self._runner.setup()
        await web.TCPSite(self._runner, "0.0.0.0", port).start()
        log.info("admin panel started on port %d", port)

    async def stop(self):
        if self._runner:
            await self._runner.cleanup()
