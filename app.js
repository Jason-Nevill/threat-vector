import {
  DEFAULT_TOPOLOGY,
  SAMPLE_FLAT_XML,
  SAMPLE_SEGMENTED_XML,
  SCENARIOS,
  formatStepNarration,
  isShellBlocked,
  maskIpAddress,
  maskSubnetCidr,
  maskTextAddresses,
  resolveSharedSubnet,
} from './scenario.js';
import { parseOrreryInput } from './nmap-parser.js';
import { getAudioMode, playMorph, playStep, setAudioMode, setClips, speak, stopVoice } from './audio.js';

const $ = (id) => document.getElementById(id);
let canvas = $('map'), ctx = canvas.getContext('2d'); // let: leave() drops them
const still = matchMedia('(prefers-reduced-motion: reduce)');
const FLAT_R = 0.72, CAM_D = 4.6;
let topology = DEFAULT_TOPOLOGY, scenario = SCENARIOS[0], step = 0, viewMode = 'segmented', dragToTurn = false, maskSubnets = true;
let yaw = 0.35, pitch = 0.42, zoom = 1, morph = 0, flatBlend = 0, time = 0;
let timer = 0, width = 0, height = 0, dragging = false, moved = false, lastX = 0, lastY = 0;
let onScreen = true, raf = 0, lastNow = performance.now(), selectedId = null, hoveredId = null, hits = [];

const STARS = (() => { let s = 0x5f3759df; const r = () => ((s = (s * 1664525 + 1013904223) >>> 0) / 4294967296); return Array.from({ length: 90 }, () => ({ x: r(), y: r(), sz: 0.5 + r(), a: 0.15 + r() * 0.4, d: 0.25 + r() * 0.75 })); })();
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
const lerp = (a, b, t) => a + (b - a) * t;
const rgba = (hex, a) => { const n = parseInt(hex.replace('#', ''), 16); return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`; };

function ringRadius(ring, fb, offset) {
  if (offset && offset > 1.05) return lerp(offset, 1.03, fb * 0.55);
  return lerp(offset ?? ring.radius, FLAT_R, fb);
}
function ringPt(ring, angle, radius, m, fb) {
  const inc = ring.inclination * m * (1 - fb * 0.75), asc = ring.ascendingNode;
  const cx = Math.cos(angle) * radius, cz = Math.sin(angle) * radius;
  const y1 = -cz * Math.sin(inc), z1 = cz * Math.cos(inc);
  return { x: cx * Math.cos(asc) + z1 * Math.sin(asc), y: y1, z: -cx * Math.sin(asc) + z1 * Math.cos(asc) };
}
function proj(p, cx, cy, scale, m) {
  const x1 = p.x * Math.cos(yaw) + p.z * Math.sin(yaw), z1 = -p.x * Math.sin(yaw) + p.z * Math.cos(yaw);
  const ep = lerp(Math.PI * 0.455, pitch, m);
  const y2 = p.y * Math.cos(ep) - z1 * Math.sin(ep), z2 = p.y * Math.sin(ep) + z1 * Math.cos(ep);
  const dist = lerp(CAM_D * 1.9, CAM_D, m), k = dist / Math.max(0.8, dist + z2);
  return { x: cx + x1 * scale * k, y: cy - y2 * scale * k, z: z2, k };
}
function pill(text, cx, y, col) {
  ctx.font = '600 10px ui-monospace,monospace';
  const w = ctx.measureText(text).width + 18;
  ctx.fillStyle = 'rgba(6,13,25,.82)'; ctx.strokeStyle = rgba(col, 0.55); ctx.lineWidth = 1;
  ctx.beginPath(); ctx.roundRect(cx - w / 2, y, w, 22, 11); ctx.fill(); ctx.stroke();
  ctx.fillStyle = col; ctx.textAlign = 'center'; ctx.fillText(text, cx, y + 14.5);
}

function drawShell(sh, cx, cy, scale, fb, blocked, side) {
  const vis = (1 - fb * 0.88) * clamp((morph - 0.04) / 0.55, 0, 1);
  if (vis < 0.03) return;
  const col = blocked ? '#34d399' : sh.color;
  ctx.strokeStyle = rgba(col, (side === 'back' ? 0.08 : 0.24) * vis * (blocked ? 1.8 : 1));
  ctx.lineWidth = blocked && side === 'front' ? 1.6 : 0.85;
  ctx.setLineDash(fb > 0.3 ? [4, 6] : []);
  for (const lat of [-0.52, 0, 0.52]) {
    const ry = Math.sin(lat) * sh.radius, rr = Math.cos(lat) * sh.radius; let open = false;
    ctx.beginPath();
    for (let i = 0; i <= 48; i++) {
      const a = (i / 48) * Math.PI * 2, p = proj({ x: Math.cos(a) * rr, y: ry, z: Math.sin(a) * rr }, cx, cy, scale, morph);
      if ((side === 'back' && p.z > 0) || (side === 'front' && p.z <= 0)) { open ? ctx.lineTo(p.x, p.y) : (ctx.moveTo(p.x, p.y), open = true); } else open = false;
    }
    ctx.stroke();
  }
  for (let m = 0; m < 6; m++) {
    const lon = (m / 6) * Math.PI; let open = false;
    ctx.beginPath();
    for (let i = 0; i <= 32; i++) {
      const th = (i / 32) * Math.PI * 2;
      const p = proj({ x: Math.cos(th) * Math.cos(lon) * sh.radius, y: Math.sin(th) * sh.radius, z: Math.cos(th) * Math.sin(lon) * sh.radius }, cx, cy, scale, morph);
      if ((side === 'back' && p.z > 0) || (side === 'front' && p.z <= 0)) { open ? ctx.lineTo(p.x, p.y) : (ctx.moveTo(p.x, p.y), open = true); } else open = false;
    }
    ctx.stroke();
  }
  ctx.setLineDash([]);
}

function drawViewport(vx, vy, vw, vh, fb, segLogic, compact) {
  const cx = vx + vw / 2, cy = vy + vh * 0.53, scale = Math.min(vw * 0.42, vh * 0.415) * zoom;
  const steps = topology.steps && topology.steps.length ? topology.steps : scenario.steps;
  const st = steps[Math.min(step, steps.length - 1)];
  const reached = new Set(segLogic ? st.reachedOn : st.reachedOff);
  const alerting = new Set((segLogic ? st.alertOn : st.alertOff).nodes || []);
  const attackKeys = new Set((st.attackEdges || []).map(([a, b]) => `${a}>${b}`));
  const ringMap = new Map(topology.rings.map((r) => [r.id, r]));
  const real = topology.nodes.filter((n) => n.kind !== 'attacker');

  ctx.save(); ctx.beginPath(); ctx.rect(vx, vy, vw, vh); ctx.clip();
  // astrolabe ticks
  ctx.strokeStyle = 'rgba(56,189,248,.16)'; ctx.lineWidth = 1; ctx.beginPath();
  for (let i = 0; i <= 90; i++) { const a = (i / 90) * Math.PI * 2, p = proj({ x: Math.cos(a) * 1.09, y: 0, z: Math.sin(a) * 1.09 }, cx, cy, scale, morph); i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y); }
  ctx.stroke();

  if (fb > 0.65 && reached.size > 1) {
    const g = ctx.createRadialGradient(cx, cy, 8, cx, cy, FLAT_R * scale * 1.15);
    g.addColorStop(0, 'rgba(255,83,112,.24)'); g.addColorStop(1, 'rgba(255,83,112,0)');
    ctx.fillStyle = g; ctx.beginPath(); ctx.arc(cx, cy, FLAT_R * scale * 1.15, 0, Math.PI * 2); ctx.fill();
  }

  for (const sh of topology.firewallShells) drawShell(sh, cx, cy, scale, fb, isShellBlocked(topology, st, sh.id, segLogic), 'back');

  for (const r of topology.rings) {
    const rad = ringRadius(r, fb), col = fb > 0.75 ? '#ff5370' : r.color;
    ctx.beginPath();
    for (let i = 0; i <= 84; i++) { const a = (i / 84) * Math.PI * 2, p = proj(ringPt(r, a, rad, morph, fb), cx, cy, scale, morph); i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y); }
    ctx.strokeStyle = rgba(col, fb > 0.75 ? 0.25 : 0.52); ctx.lineWidth = r.id === 'core' ? 1.8 : 1.2;
    ctx.setLineDash(fb > 0.55 ? [6, 6] : r.id === 'edge' ? [10, 5] : []); ctx.stroke(); ctx.setLineDash([]);
    if (!compact && fb < 0.45) {
      const lp = proj(ringPt(r, -Math.PI * 0.5 + (r.rank % 2 === 0 ? 0.08 : -0.08), rad, morph, fb), cx, cy, scale, morph);
      ctx.font = '600 9px ui-monospace,monospace'; ctx.textAlign = 'center'; ctx.fillStyle = rgba(col, 0.9);
      ctx.fillText(r.shortLabel, lp.x, lp.y - 3);
      if (r.subnetHint) {
        const sp = proj(ringPt(r, Math.PI * 0.5 + (r.rank % 2 === 0 ? 0.22 : -0.22), rad, morph, fb), cx, cy, scale, morph);
        const subText = maskSubnets ? `▪ ${maskSubnetCidr(r.subnetHint, true)}` : r.subnetHint;
        ctx.font = '500 8px ui-monospace,monospace';
        const sw = ctx.measureText(subText).width + 8;
        ctx.fillStyle = 'rgba(4,10,20,.84)'; ctx.strokeStyle = rgba(col, maskSubnets ? 0.34 : 0.52); ctx.lineWidth = 0.7;
        ctx.beginPath(); ctx.roundRect(sp.x - sw / 2, sp.y - 6, sw, 12, 3); ctx.fill(); ctx.stroke();
        ctx.fillStyle = maskSubnets ? 'rgba(203,213,225,.82)' : rgba(col, 0.95);
        ctx.fillText(subText, sp.x, sp.y + 2.8);
      }
    }
  }
  if (fb > 0.55) {
    const shared = resolveSharedSubnet(topology);
    if (shared) {
      const fp = proj(ringPt(topology.rings[0], Math.PI * 0.5, FLAT_R, morph, fb), cx, cy, scale, morph);
      const label = `SHARED SUBNET · ${maskSubnetCidr(shared, maskSubnets)}`;
      ctx.font = '600 8.5px ui-monospace,monospace';
      const lw = ctx.measureText(label).width + 12;
      ctx.fillStyle = 'rgba(28,8,16,.88)'; ctx.strokeStyle = 'rgba(255,83,112,.55)'; ctx.lineWidth = 0.9;
      ctx.beginPath(); ctx.roundRect(fp.x - lw / 2, fp.y - 8, lw, 16, 4); ctx.fill(); ctx.stroke();
      ctx.fillStyle = '#fda4af'; ctx.textAlign = 'center'; ctx.fillText(label, fp.x, fp.y + 3);
    }
  }

  const p3 = new Map(), pt = new Map();
  for (const n of topology.nodes) {
    const r = ringMap.get(n.ring) || topology.rings[0];
    const drift = !still.matches && timer ? time * r.orbitSpeed * (n.kind === 'attacker' ? 0 : 0.45) : 0;
    const v = ringPt(r, n.angle + drift, ringRadius(r, fb, n.orbitOffset), morph, fb);
    p3.set(n.id, v); pt.set(n.id, proj(v, cx, cy, scale, morph));
  }

  const edges = [...topology.edges, ...(st.attackEdges || []).filter(([a, b]) => !topology.edges.some((e) => e.a === a && e.b === b)).map(([a, b]) => ({ a, b, kind: 'flow', policy: 'deny' }))];
  for (const e of edges) {
    const va = p3.get(e.a), vb = p3.get(e.b), pa = pt.get(e.a), pb = pt.get(e.b);
    if (!va || !vb) continue;
    const isAtk = attackKeys.has(`${e.a}>${e.b}`), blocked = segLogic && st.blockedOn && isAtk && (e.a !== 'attacker' || e.b !== 'edge');
    const hot = isAtk && (reached.has(e.b) || blocked);
    const pm = proj({ x: (va.x + vb.x) / 2, y: (va.y + vb.y) / 2 + 0.14 * morph, z: (va.z + vb.z) / 2 }, cx, cy, scale, morph);
    ctx.beginPath(); ctx.moveTo(pa.x, pa.y); ctx.quadraticCurveTo(pm.x, pm.y, pb.x, pb.y);
    ctx.strokeStyle = hot ? 'rgba(255,83,112,.9)' : e.kind === 'mirror' ? 'rgba(251,191,36,.35)' : e.policy === 'deny' && fb < 0.5 ? 'rgba(52,211,153,.24)' : 'rgba(56,189,248,.26)';
    ctx.lineWidth = hot ? 2.2 : 1.1; ctx.setLineDash(e.kind === 'mirror' ? [3, 5] : e.policy === 'deny' && !hot ? [2, 5] : []); ctx.stroke(); ctx.setLineDash([]);
    if (!still.matches && (timer || hot)) {
      const cnt = hot ? 4 : e.kind === 'mirror' ? 1 : 2;
      for (let i = 0; i < cnt; i++) {
        const f = ((time * (hot ? 0.52 : 0.2) + i / cnt) % 1) * (blocked ? 0.52 : 1), it = 1 - f;
        ctx.fillStyle = hot ? '#ff5370' : e.kind === 'mirror' ? '#fbbf24' : '#38bdf8';
        ctx.beginPath(); ctx.arc(it * it * pa.x + 2 * it * f * pm.x + f * f * pb.x, it * it * pa.y + 2 * it * f * pm.y + f * f * pb.y, hot ? 3 : 1.8, 0, Math.PI * 2); ctx.fill();
      }
    }
    if (blocked && fb < 0.6) {
      const f = 0.52, it = 1 - f, gx = it * it * pa.x + 2 * it * f * pm.x + f * f * pb.x, gy = it * it * pa.y + 2 * it * f * pm.y + f * f * pb.y;
      if (topology.source !== 'builtin') {
        ctx.fillStyle = '#fbbf24'; ctx.font = '700 12px ui-monospace,monospace'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
        ctx.fillText('?', gx, gy); ctx.textBaseline = 'alphabetic';
      } else {
        ctx.strokeStyle = '#34d399'; ctx.lineWidth = 2.6;
        ctx.beginPath(); ctx.moveTo(gx - 7, gy - 7); ctx.lineTo(gx + 7, gy + 7); ctx.moveTo(gx + 7, gy - 7); ctx.lineTo(gx - 7, gy + 7); ctx.stroke();
      }
    }
  }

  for (const sh of topology.firewallShells) drawShell(sh, cx, cy, scale, fb, isShellBlocked(topology, st, sh.id, segLogic), 'front');

  const sorted = [...topology.nodes].sort((a, b) => (pt.get(b.id)?.z ?? 0) - (pt.get(a.id)?.z ?? 0));
  for (const n of sorted) {
    const p = pt.get(n.id), rDef = ringMap.get(n.ring) || topology.rings[0], hit = reached.has(n.id) && n.kind !== 'attacker';
    const col = n.kind === 'attacker' || hit ? '#ff5370' : n.kind === 'monitor' ? '#fbbf24' : fb > 0.7 ? '#fb923c' : rDef.color;
    const rad = Math.max(5.5, (n.ring === 'core' || n.kind === 'attacker' ? 9.5 : 7.5) * p.k * (compact ? 0.8 : 1));
    if (hit) { const rg = ctx.createRadialGradient(p.x, p.y, 2, p.x, p.y, 32 * p.k); rg.addColorStop(0, 'rgba(255,83,112,.4)'); rg.addColorStop(1, 'rgba(255,83,112,0)'); ctx.fillStyle = rg; ctx.beginPath(); ctx.arc(p.x, p.y, 32 * p.k, 0, Math.PI * 2); ctx.fill(); }
    if (alerting.has(n.id)) { const pulse = still.matches ? 0.35 : (time * 1.4) % 1; ctx.strokeStyle = `rgba(52,211,153,${1 - pulse})`; ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(p.x, p.y, rad * (1.8 + pulse * 1.5), 0, Math.PI * 2); ctx.stroke(); }
    if (selectedId === n.id || hoveredId === n.id) { ctx.strokeStyle = '#fff'; ctx.lineWidth = 1.6; ctx.beginPath(); ctx.arc(p.x, p.y, rad + 4, 0, Math.PI * 2); ctx.stroke(); }
    ctx.fillStyle = col;
    if (n.kind === 'attacker') { ctx.save(); ctx.translate(p.x, p.y); ctx.rotate(Math.PI / 4); ctx.fillRect(-rad * 0.8, -rad * 0.8, rad * 1.6, rad * 1.6); ctx.restore(); }
    else { ctx.beginPath(); ctx.arc(p.x, p.y, rad, 0, Math.PI * 2); ctx.fill(); }
    hits.push({ id: n.id, x: p.x, y: p.y, node: n });
    if (!compact || hit || n.ring === 'core' || n.kind === 'attacker' || selectedId === n.id) {
      ctx.font = `${Math.max(9, 10.5 * p.k)}px system-ui,sans-serif`; ctx.textAlign = 'center';
      ctx.fillStyle = hit ? '#ffc2cc' : 'rgba(226,238,255,.88)'; ctx.fillText(maskTextAddresses(n.label, maskSubnets), p.x, p.y + rad + 13);
    }
  }
  const isImp = topology.source !== 'builtin';
  const listed = topology.simulated === false; // an imported list of devices without attack steps
  const pillLabel = listed ? 'IMPORTED NETWORK · NOTHING SIMULATED' : isImp
    ? (compact ? (fb > 0.55 ? 'HYPOTHETICAL · FLAT' : 'HYPOTHETICAL · LAYERED') : (fb > 0.55 ? 'HYPOTHETICAL · FLAT MODEL · ACLs UNVERIFIED' : morph > 0.55 ? 'HYPOTHETICAL · 3D MODEL · ACLs UNVERIFIED' : 'HYPOTHETICAL · LAYERED MODEL · ACLs UNVERIFIED'))
    : (compact ? (fb > 0.55 ? 'FLAT NETWORK · NO FIREWALLS' : 'SEGMENTED · 6 LAYERS') : (fb > 0.55 ? 'FLAT NETWORK · SINGLE CIRCLE' : morph > 0.55 ? '3D SPHERICAL ORRERY · FIREWALL SHELLS' : 'SEGMENTED ORRERY · 6 LAYERS + EDGE'));
  pill(pillLabel, cx, vy + 12, fb > 0.55 ? '#ff5370' : isImp ? '#fbbf24' : '#34d399');
  const coreHit = real.some((n) => n.ring === 'core' && reached.has(n.id));
  ctx.font = '500 10px ui-monospace,monospace'; ctx.fillStyle = isImp ? '#fde68a' : coreHit ? '#ff8ca1' : 'rgba(148,197,255,.8)';
  ctx.textAlign = 'center'; ctx.fillText(listed ? `${real.length} devices · no attack simulated` : isImp ? `Hypothetical · ${reached.size}/${real.length} modeled · ACLs unverified` : `${reached.size}/${real.length} reached${coreHit ? ' · Core Exposed' : ' · Core Safe'}`, cx, vy + vh - 10);
  ctx.restore();
}

function draw() {
  hits = [];
  const bg = ctx.createRadialGradient(width / 2, height / 2, 20, width / 2, height / 2, Math.max(width, height) * 0.72);
  bg.addColorStop(0, '#0f223d'); bg.addColorStop(0.5, '#091426'); bg.addColorStop(1, '#040812');
  ctx.fillStyle = bg; ctx.fillRect(0, 0, width, height);
  for (const s of STARS) {
    ctx.fillStyle = `rgba(186,225,255,${s.a})`;
    ctx.beginPath(); ctx.arc(((s.x * width + yaw * 24 * s.d) % width + width) % width, ((s.y * height + pitch * 18 * s.d) % height + height) % height, s.sz, 0, Math.PI * 2); ctx.fill();
  }
  if (viewMode === 'compare') {
    drawViewport(0, 0, width / 2, height, 0, true, true);
    drawViewport(width / 2, 0, width / 2, height, 1, false, true);
    ctx.strokeStyle = 'rgba(125,211,252,.3)'; ctx.beginPath(); ctx.moveTo(width / 2, 10); ctx.lineTo(width / 2, height - 10); ctx.stroke();
  } else {
    drawViewport(0, 0, width, height, flatBlend, viewMode !== 'flat', width < 440);
  }
}

function tick(now) {
  raf = 0;
  const dt = Math.min((now - lastNow) / 1000, 0.05); lastNow = now;
  const tm = dragToTurn ? 1 : 0, tf = viewMode === 'flat' ? 1 : 0;
  if (still.matches) { morph = tm; flatBlend = tf; }
  else {
    const k = 1 - Math.exp(-dt * 5.2);
    morph += (tm - morph) * k; flatBlend += (tf - flatBlend) * k;
    if (Math.abs(tm - morph) < 0.002) morph = tm;
    if (Math.abs(tf - flatBlend) < 0.002) flatBlend = tf;
    if (timer && !dragging && dragToTurn) yaw += dt * 0.16;
    time += dt;
  }
  draw();
  const steps = topology.steps && topology.steps.length ? topology.steps : scenario.steps;
  const st = steps[Math.min(step, steps.length - 1)];
  if (onScreen && !document.hidden && (Math.abs(tm - morph) > 0.002 || Math.abs(tf - flatBlend) > 0.002 || (!still.matches && timer))) {
    raf = requestAnimationFrame(tick);
  }
}
const kick = () => { if (!raf && onScreen && !document.hidden) { lastNow = performance.now(); raf = requestAnimationFrame(tick); } };

function show() {
  const steps = topology.steps && topology.steps.length ? topology.steps : scenario.steps;
  step = Math.max(0, Math.min(steps.length - 1, step));
  const s = steps[step], seg = viewMode !== 'flat', a = seg ? s.alertOn : s.alertOff;
  $('technique').textContent = s.attack; $('title').textContent = s.title; $('what').textContent = maskTextAddresses(s.what, maskSubnets);
  $('result').textContent = maskTextAddresses(a.text, maskSubnets); $('result').className = a.missed ? 'missed' : '';
  $('back').disabled = step === 0; $('next').disabled = step === steps.length - 1; $('play').textContent = timer ? 'Pause' : 'Play';
  $('segmentation').checked = seg;
  $('turn3d').setAttribute('aria-pressed', String(dragToTurn));
  $('turn3d').textContent = dragToTurn ? '3D Sphere Active · Drag to Turn' : 'Drag to Turn · 3D Sphere';
  $('maskSubnets').setAttribute('aria-pressed', String(maskSubnets));
  $('maskSubnets').textContent = maskSubnets ? 'Mask Subnets: ON' : 'Mask Subnets: OFF';
  for (const id of ['segmented', 'flat', 'compare']) $(`mode-${id}`).setAttribute('aria-pressed', String(viewMode === id));
  const node = topology.nodes.find((n) => n.id === selectedId);
  $('inspector').textContent = node ? `${maskTextAddresses(node.label, maskSubnets)} (${node.ring}${node.ip ? ` · ${maskIpAddress(node.ip, maskSubnets)}` : ''}) — ${node.role || ''}` : 'Click any node in the orrery to inspect it.';
  stopVoice();
  if (getAudioMode() !== 'off') {
    playStep(seg && s.blockedOn ? 'blocked' : !seg && s.blockedOn ? 'breach' : 'scan');
    // Recordings exist for the first built-in scenario only. Everything else is read aloud by the browser.
    speak(formatStepNarration(s, seg, maskSubnets), topology.source === 'builtin' && scenario.id === 'edge-to-core' ? `edge-to-core-${step + 1}-${seg ? 'on' : 'off'}` : '');
  }
  draw(); kick();
}
function stop() { clearInterval(timer); timer = 0; stopVoice(); }
function go(n) { const len = (topology.steps || scenario.steps).length; step = clamp(n, 0, len - 1); if (step === len - 1) stop(); show(); }

$('back').onclick = () => { stop(); go(step - 1); };
$('next').onclick = () => { stop(); go(step + 1); };
$('restart').onclick = () => { stop(); go(0); };
$('play').onclick = () => { if (timer) stop(); else { if (step === (topology.steps || scenario.steps).length - 1) step = 0; timer = setInterval(() => go(step + 1), 4400); } show(); };
$('segmentation').onchange = (e) => { viewMode = e.target.checked ? 'segmented' : 'flat'; show(); };
for (const id of ['segmented', 'flat', 'compare']) $(`mode-${id}`).onclick = () => { viewMode = id; show(); };
$('turn3d').onclick = () => { dragToTurn = !dragToTurn; playMorph(dragToTurn); show(); };
$('maskSubnets').onclick = () => { maskSubnets = !maskSubnets; show(); };
$('audio').onclick = () => { const n = getAudioMode() === 'off' ? 'sfx' : getAudioMode() === 'sfx' ? 'voice' : 'off'; setAudioMode(n); $('audio').textContent = n === 'off' ? 'Audio: Off' : n === 'sfx' ? 'Audio: Sound' : 'Audio: Voice'; };
$('scenario').onchange = (e) => { stop(); topology = DEFAULT_TOPOLOGY; scenario = SCENARIOS.find((s) => s.id === e.target.value) || SCENARIOS[0]; step = 0; selectedId = null; $('importStatus').textContent = ''; show(); };

function loadScan(text, label) {
  try {
    const next = parseOrreryInput(text, label);
    topology = next;
    stop(); step = 0; selectedId = null;
    if (topology.summary?.singleSubnetScope) viewMode = 'compare';
    $('importStatus').textContent = maskTextAddresses(`Mapped ${topology.title}${topology.summary?.singleSubnetScope ? ' — single subnet seen in this scan.' : ''}${topology.warnings?.length ? ` ${topology.warnings.join(' ')}` : ''}`, maskSubnets);
    show();
  } catch (err) { $('importStatus').textContent = `Error: ${err.message}`; }
}
$('scanFile').onchange = async (e) => {
  const f = e.target.files?.[0];
  if (!f) return;
  let text = null;
  try { text = await f.text(); } catch { /* said below */ }
  if (life.signal.aborted) return; // the visitor left while the file was read
  if (text === null) $('importStatus').textContent = 'Error: could not read file.'; else loadScan(text, f.name);
  e.target.value = '';
};
$('sampleSeg').onclick = () => loadScan(SAMPLE_SEGMENTED_XML, 'Sample Segmented');
$('sampleFlat').onclick = () => loadScan(SAMPLE_FLAT_XML, 'Sample Flat');

canvas.addEventListener('pointerdown', (e) => { dragging = true; moved = false; lastX = e.clientX; lastY = e.clientY; canvas.setPointerCapture(e.pointerId); });
canvas.addEventListener('pointermove', (e) => {
  const rect = canvas.getBoundingClientRect(), mx = e.clientX - rect.left, my = e.clientY - rect.top;
  if (dragging) {
    const dx = e.clientX - lastX, dy = e.clientY - lastY;
    if (Math.abs(dx) + Math.abs(dy) > 2) moved = true;
    lastX = e.clientX; lastY = e.clientY;
    yaw += dx * 0.007; if (dragToTurn) pitch = clamp(pitch + dy * 0.006, -1.25, 1.25);
    draw(); return;
  }
  const hit = hits.find((h) => Math.hypot(mx - h.x, my - h.y) < 16);
  hoveredId = hit ? hit.id : null; draw();
});
for (const t of ['pointerup', 'pointercancel']) canvas.addEventListener(t, (e) => {
  if (dragging && !moved) { const rect = canvas.getBoundingClientRect(), mx = e.clientX - rect.left, my = e.clientY - rect.top; const hit = hits.find((h) => Math.hypot(mx - h.x, my - h.y) < 18); selectedId = hit ? hit.id : null; show(); }
  dragging = false;
});
canvas.addEventListener('wheel', (e) => { if (!dragToTurn && !e.ctrlKey) return; e.preventDefault(); zoom = clamp(zoom - e.deltaY * 0.0008, 0.65, 1.85); draw(); }, { passive: false });
const life = new AbortController();
document.addEventListener('visibilitychange', kick, { signal: life.signal });
still.addEventListener('change', () => { draw(); kick(); }, { signal: life.signal });
const seen = new IntersectionObserver(([e]) => { onScreen = e.isIntersecting; kick(); });
seen.observe(canvas);
const sized = new ResizeObserver(() => { const r = Math.min(devicePixelRatio || 1, 2); width = canvas.clientWidth; height = canvas.clientHeight; canvas.width = Math.max(1, width * r); canvas.height = Math.max(1, height * r); ctx.setTransform(r, 0, 0, r, 0, 0); draw(); });
sized.observe(canvas);
show();

// For a page that embeds this one: recorded sound, and a way to end everything when the visitor moves on.
// The browser keeps every loaded module, so the page's elements must not hang on this one: without them it is only code.
function leave() { stop(); onScreen = false; cancelAnimationFrame(raf); raf = 0; life.abort(); seen.disconnect(); sized.disconnect(); canvas = ctx = null; hits = []; }
export { leave, setClips };
