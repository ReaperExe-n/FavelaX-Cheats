/* ─────────────────────────────────────────────────────────────
   reaper control — client logic
   ───────────────────────────────────────────────────────────── */

// ═══════════════════════════════════════════════════════════════
// CONFIG  — change these for VPS deployment
// ═══════════════════════════════════════════════════════════════
const RELAY_URL = 'ws://localhost:8443';
const PHONE_ID  = 'ph-' + Math.random().toString(16).slice(2, 7);
const PC_ID     = 'pc-00001';
const SHARED_KEY_HEX = '0000000000000000000000000000000000000000000000000000000000000000';

const OP = {
  ESP_ON:0x01, ESP_OFF:0x02, ESP_BOX:0x03, ESP_SKELETON:0x04,
  ESP_NAME:0x05, ESP_HP:0x06, ESP_LINE:0x07, ESP_ALL_OFF:0x08,
  AIM_ON:0x10, AIM_OFF:0x11, AIM_TARGET:0x12,
  SPEED_SET:0x20, SPEED_RESET:0x21,
  SESSION_START:0x30, SESSION_STOP:0x31,
  MODE_SET:0x40,
  STATUS:0x80, ERROR:0x81, LOG:0x82,

  CFG_AIM_LEVEL:    0x50,
  CFG_AIM_HEADSHOT: 0x51,
  CFG_AIM_REACTION: 0x52,
  CFG_AIM_FOV:      0x53,
  CFG_ESP_DISTANCE: 0x54,
  CFG_ESP_REDRAW:   0x55,
  CFG_SPEED:        0x57,
  CFG_PCBYPASS:     0x60,
  CFG_PCBYPASS_CONT:0x61,
  CFG_PRESET:       0x59,
};

// ═══════════════════════════════════════════════════════════════
// STATE
// ═══════════════════════════════════════════════════════════════
let ws = null;
let keyBytes = null;
let isConnected = false;

let featureState = {
  box: false, skeleton: false, name: false,
  hp: false, line: false, aim: false,
};
let speedValue = 1.00;
let pcbypassContinuous = false;

// ═══════════════════════════════════════════════════════════════
// LOG
// ═══════════════════════════════════════════════════════════════
const logEl = document.getElementById('log');
const stamp = () => new Date().toTimeString().slice(0, 8);

function logLine(cls, text) {
  const line = document.createElement('div');
  line.innerHTML = `<span class="ts">${stamp()}</span><span class="${cls}">${text}</span>`;
  logEl.appendChild(line);
  logEl.scrollTop = logEl.scrollHeight;
  while (logEl.children.length > 250) logEl.removeChild(logEl.firstChild);
}
const logTx  = m => logLine('tx',  '→ ' + m);
const logRx  = m => logLine('rx',  '← ' + m);
const logErr = m => logLine('err', '✕ ' + m);
const logSys = m => logLine('sys', '• ' + m);

// ═══════════════════════════════════════════════════════════════
// HMAC
// ═══════════════════════════════════════════════════════════════
async function initKey() {
  const bytes = new Uint8Array(SHARED_KEY_HEX.length / 2);
  for (let i = 0; i < bytes.length; i++)
    bytes[i] = parseInt(SHARED_KEY_HEX.substr(i * 2, 2), 16);
  keyBytes = await crypto.subtle.importKey(
    'raw', bytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
}

async function hmac4(data) {
  const sig = await crypto.subtle.sign('HMAC', keyBytes, data);
  return new Uint8Array(sig).slice(0, 4);
}

// ═══════════════════════════════════════════════════════════════
// FRAMES
// ═══════════════════════════════════════════════════════════════
async function buildFrame(opcode, payload) {
  const inner = new Uint8Array(1 + 2 + payload.length);
  inner[0] = opcode;
  inner[1] = payload.length & 0xff;
  inner[2] = (payload.length >> 8) & 0xff;
  inner.set(payload, 3);
  const hmac = await hmac4(inner);

  const frame = new Uint8Array(9 + inner.length + 4);
  frame[0] = 0x01;
  frame.set(new TextEncoder().encode(PC_ID.padEnd(8, ' ').slice(0, 8)), 1);
  frame.set(inner, 9);
  frame.set(hmac, 9 + inner.length);
  return frame;
}

function decodeFrame(bytes) {
  if (bytes.length < 7) return null;
  const opcode = bytes[0];
  const len = bytes[1] | (bytes[2] << 8);
  if (bytes.length < 3 + len + 4) return null;
  return { opcode, payload: bytes.slice(3, 3 + len) };
}

// ═══════════════════════════════════════════════════════════════
// WEBSOCKET
// ═══════════════════════════════════════════════════════════════
async function connect() {
  await initKey();
  logSys(`connecting to ${RELAY_URL}`);
  logSys(`id: ${PHONE_ID}`);

  ws = new WebSocket(`${RELAY_URL}/?role=phone&id=${PHONE_ID}`);
  ws.binaryType = 'arraybuffer';

  ws.onopen = () => {
    isConnected = true;
    setConnStatus(true);
    logSys('connected');
  };
  ws.onclose = () => {
    isConnected = false;
    setConnStatus(false);
    logErr('disconnected');
  };
  ws.onerror = () => logErr('websocket error');
  ws.onmessage = (ev) => {
    if (!(ev.data instanceof ArrayBuffer)) return;
    const frame = decodeFrame(new Uint8Array(ev.data));
    if (frame) handleIncoming(frame);
  };
}

function disconnect() {
  if (ws) { ws.close(); ws = null; }
}

async function send(opcode, payload = new Uint8Array(0), label = '') {
  if (!isConnected || !ws) return logErr('not connected');
  const frame = await buildFrame(opcode, payload);
  ws.send(frame);
  logTx(`${label || opcodeToName(opcode)} (${frame.length}B)`);
}

function opcodeToName(op) {
  for (const [k, v] of Object.entries(OP)) if (v === op) return k;
  return `op:0x${op.toString(16)}`;
}

// ═══════════════════════════════════════════════════════════════
// INCOMING
// ═══════════════════════════════════════════════════════════════
function handleIncoming({ opcode, payload }) {
  if (opcode === OP.STATUS) {
    if (payload.length < 1) return;
    const mask = payload[0];
    featureState.box      = !!(mask & 0x01);
    featureState.skeleton = !!(mask & 0x02);
    featureState.name     = !!(mask & 0x04);
    featureState.hp       = !!(mask & 0x08);
    featureState.line     = !!(mask & 0x10);
    featureState.aim      = !!(mask & 0x20);
    updateUI();
    logRx(`status mask=0x${mask.toString(16).padStart(2, '0')}`);
  } else if (opcode === OP.ERROR) {
    logErr(`pc error 0x${(payload[0] ?? 0).toString(16)}`);
  } else if (opcode === OP.LOG) {
    logRx(`pc: ${new TextDecoder().decode(payload)}`);
  } else {
    logRx(`${opcodeToName(opcode)} (${payload.length}B)`);
  }
}

// ═══════════════════════════════════════════════════════════════
// UI STATE
// ═══════════════════════════════════════════════════════════════
function setConnStatus(c) {
  const pill  = document.getElementById('conn-pill');
  const label = document.getElementById('conn-label');
  const meta  = document.getElementById('conn-meta');
  pill.classList.toggle('online', c);
  label.textContent = c ? 'Online' : 'Offline';
  meta.textContent  = c ? '· v1.0' : '—';
  document.querySelectorAll('button[data-op], button[data-cfg]')
    .forEach(b => b.disabled = !c);
}

function updateUI() {
  document.querySelectorAll('[data-op="esp"]').forEach(b => {
    if (b.dataset.arg !== 'all_off')
      b.classList.toggle('active', !!featureState[b.dataset.arg]);
  });
  const espOn = ['box','skeleton','name','hp','line'].filter(k => featureState[k]);
  document.getElementById('esp-meta').textContent = espOn.length ? espOn.join(' · ') : 'off';

  document.querySelectorAll('[data-op="aim"]').forEach(b => {
    b.classList.toggle('active', (b.dataset.arg === 'on') === featureState.aim);
  });
  document.getElementById('aim-meta').textContent = featureState.aim ? 'on' : 'off';

  document.getElementById('speedcfg-meta').textContent = speedValue.toFixed(2) + 'x';

  const pbMeta = document.getElementById('pcbypass-meta');
  if (pbMeta) pbMeta.textContent = pcbypassContinuous ? 'continuous · 30s' : 'idle';
}

// ═══════════════════════════════════════════════════════════════
// CONFIG SLIDERS
// ═══════════════════════════════════════════════════════════════
function bindSlider(id, valId, fmt, opcode, encode) {
  const slider = document.getElementById(id);
  const label  = document.getElementById(valId);
  if (!slider) return;

  const update = () => { label.textContent = fmt(slider.value); };
  update();

  let debounce = null;
  slider.addEventListener('input', () => {
    update();
    clearTimeout(debounce);
    debounce = setTimeout(async () => {
      const payload = encode(slider.value);
      await send(opcode, payload, `${id}:${slider.value}`);
    }, 60);
  });
}

function bindConfigs() {
  bindSlider('hs-slider', 'hs-val',
    v => v + '%',
    OP.CFG_AIM_HEADSHOT,
    v => { const b = new Uint8Array(4); new DataView(b.buffer).setFloat32(0, v/100, true); return b; });

  bindSlider('rt-slider', 'rt-val',
    v => v + ' ms',
    OP.CFG_AIM_REACTION,
    v => { const b = new Uint8Array(4); new DataView(b.buffer).setInt32(0, parseInt(v), true); return b; });

  bindSlider('fov-slider', 'fov-val',
    v => v + '°',
    OP.CFG_AIM_FOV,
    v => { const b = new Uint8Array(4); new DataView(b.buffer).setFloat32(0, parseFloat(v), true); return b; });

  bindSlider('spmul-slider', 'spmul-val',
    v => {
      speedValue = v / 100;
      return speedValue.toFixed(2) + 'x';
    },
    OP.CFG_SPEED,
    v => { const b = new Uint8Array(4); new DataView(b.buffer).setFloat32(0, v/100, true); return b; });

  bindSlider('pcbypass-slider', 'pcbypass-int',
    v => v + 's',
    OP.CFG_PCBYPASS_CONT,
    v => {
      const b = new Uint8Array(2);
      b[0] = pcbypassContinuous ? 1 : 0;
      b[1] = Math.min(255, parseInt(v));
      return b;
    });

  document.querySelectorAll('button[data-cfg="aim-level"]').forEach(btn => {
    btn.addEventListener('click', async () => {
      document.querySelectorAll('button[data-cfg="aim-level"]')
        .forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      const lvl = parseInt(btn.dataset.val);
      const payload = new Uint8Array([lvl]);
      await send(OP.CFG_AIM_LEVEL, payload, `aim-level:${btn.textContent}`);
      document.getElementById('aimcfg-meta').textContent = 'level: ' + btn.textContent;
    });
  });
}

// ═══════════════════════════════════════════════════════════════
// EVENTS
// ═══════════════════════════════════════════════════════════════
document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('conn-pill').addEventListener('click', () => {
    isConnected ? disconnect() : connect();
  });

  document.getElementById('notice-x').addEventListener('click', () => {
    document.getElementById('notice').style.display = 'none';
  });

  document.getElementById('clear-log').addEventListener('click', () => {
    logEl.innerHTML = '';
  });

  document.querySelectorAll('button[data-op]').forEach(btn => {
    btn.addEventListener('click', async () => {
      const op = btn.dataset.op;
      const arg = btn.dataset.arg;
      let opcode = null;
      let payload = new Uint8Array(0);

      if (op === 'esp') {
        opcode = {
          box: OP.ESP_BOX,
          skeleton: OP.ESP_SKELETON,
          name: OP.ESP_NAME,
          hp: OP.ESP_HP,
          line: OP.ESP_LINE,
          all_off: OP.ESP_ALL_OFF,
        }[arg];

        if (arg === 'all_off') {
          featureState.box = false;
          featureState.skeleton = false;
          featureState.name = false;
          featureState.hp = false;
          featureState.line = false;
        } else {
          featureState[arg] = !featureState[arg];
        }
        updateUI();
      }
      else if (op === 'pcbypass') {
        if (arg === 'once') {
          opcode = OP.CFG_PCBYPASS;
          payload = new Uint8Array(0);
          logSys('pcbypass: wipe now');
        } else if (arg === 'continuous') {
          pcbypassContinuous = !pcbypassContinuous;
          btn.classList.toggle('active', pcbypassContinuous);
          opcode = OP.CFG_PCBYPASS_CONT;
          payload = new Uint8Array([pcbypassContinuous ? 1 : 0]);
          logSys('pcbypass: continuous ' + (pcbypassContinuous ? 'ON' : 'OFF'));
          updateUI();
        }
      }
      else if (op === 'aim') {
        opcode = arg === 'on' ? OP.AIM_ON : OP.AIM_OFF;
        featureState.aim = (arg === 'on');
        updateUI();
      }

      if (opcode !== null) await send(opcode, payload, `${op}:${arg}`);
    });
  });

  bindConfigs();

  setConnStatus(false);
  updateUI();
  logSys('reaper control ready');
  logSys('tap status pill to connect');
});