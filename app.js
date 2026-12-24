import { EDGES, NODES, STEPS } from './scenario.js';

const $ = (id) => document.getElementById(id);
const COLOR = { flow: '#00d4ff', attack: '#ff5370', ok: '#51e6a3', warn: '#ffc857' };
const DISTANCE = 18, TILT = 0.32, INDEX = Object.fromEntries(NODES.map((n, i) => [n.id, i]));
const canvas = $('map'), g = canvas.getContext('2d'), still = matchMedia('(prefers-reduced-motion: reduce)');
let step = 0, segmented = true, timer = 0, angle = 0.25, width = 0, height = 0, dragX = null, onScreen = true, queued = false;

function project([x, y, z]) {
  const x1 = x * Math.cos(angle) + z * Math.sin(angle), z1 = z * Math.cos(angle) - x * Math.sin(angle);
  const y2 = y * Math.cos(TILT) - z1 * Math.sin(TILT), z2 = y * Math.sin(TILT) + z1 * Math.cos(TILT);
  const k = DISTANCE / (DISTANCE + z2), unit = Math.min(width / 17, 44);
  return { x: width / 2 + x1 * k * unit, y: height / 2 - y2 * k * unit, k, z: z2 };
}
const between = (a, b, f) => ({ x: a.x + (b.x - a.x) * f, y: a.y + (b.y - a.y) * f });
const circle = (p, r) => { g.beginPath(); g.arc(p.x, p.y, r, 0, Math.PI * 2); };
const line = (x1, y1, x2, y2) => { g.beginPath(); g.moveTo(x1, y1); g.lineTo(x2, y2); g.stroke(); };

function draw(ms) {
  const t = still.matches ? 0 : ms / 1000, s = STEPS[step], points = NODES.map((n) => project(n.pos)), at = (id) => points[INDEX[id]];
  const reached = new Set(segmented ? s.reachedOn : s.reachedOff), alerting = new Set((segmented ? s.alertOn : s.alertOff).nodes);
  const attack = new Set(s.attackEdges.map(([a, b]) => `${a}>${b}`));
  g.clearRect(0, 0, width, height);
  g.textAlign = 'center';

  // the zone boundary sits between the app server and the core services
  const wall = between(at('api'), at('core'), 0.5);
  g.strokeStyle = segmented ? COLOR.ok : 'rgba(255,255,255,.2)'; g.lineWidth = 1.5; g.setLineDash([5, 5]);
  line(wall.x, wall.y - 70, wall.x, wall.y + 70);
  g.fillStyle = segmented ? COLOR.ok : 'rgba(255,255,255,.5)'; g.font = '12px system-ui,sans-serif';
  g.fillText(segmented ? 'zone boundary: denied by default' : 'flat network: no boundary', wall.x, wall.y - 78);

  for (const e of EDGES) {
    const a = at(e.a), b = at(e.b), mirror = e.kind === 'mirror', stopped = segmented && s.blockedOn && e.a === 'api' && e.b === 'core';
    const hot = attack.has(`${e.a}>${e.b}`) && (reached.has(e.b) || stopped);
    g.setLineDash(mirror ? [3, 5] : []); g.lineWidth = hot ? 2.2 : 1.2;
    g.strokeStyle = hot ? COLOR.attack : mirror ? 'rgba(255,200,87,.35)' : 'rgba(0,212,255,.28)';
    line(a.x, a.y, b.x, b.y);
    if (still.matches) continue;
    const count = hot ? 4 : mirror ? 1 : 2;
    for (let i = 0; i < count; i++) {
      const f = ((t * (hot ? 0.45 : 0.18) + i / count) % 1) * (stopped ? 0.5 : 1);
      g.fillStyle = hot ? COLOR.attack : mirror ? COLOR.warn : COLOR.flow; circle(between(a, b, f), hot ? 3 : 2); g.fill();
    }
  }
  g.setLineDash([]);
  if (segmented && s.blockedOn) { g.strokeStyle = COLOR.ok; g.lineWidth = 3; line(wall.x - 7, wall.y - 7, wall.x + 7, wall.y + 7); line(wall.x + 7, wall.y - 7, wall.x - 7, wall.y + 7); }

  for (const i of NODES.map((_, i) => i).sort((a, b) => points[b].z - points[a].z)) {
    const n = NODES[i], p = points[i], hit = reached.has(n.id) && n.kind !== 'attacker', r = (n.kind === 'monitor' ? 7 : 9) * p.k;
    if (hit) {
      const R = 44 * p.k * (1 + Math.sin(t * 2.2) * 0.06), glow = g.createRadialGradient(p.x, p.y, 2, p.x, p.y, R);
      glow.addColorStop(0, 'rgba(255,83,112,.35)'); glow.addColorStop(1, 'rgba(255,83,112,0)'); g.fillStyle = glow; circle(p, R); g.fill();
    }
    if (alerting.has(n.id)) {
      const pulse = still.matches ? 0.3 : (t * 1.6) % 1;
      g.strokeStyle = `rgba(81,230,163,${1 - pulse})`; g.lineWidth = 2; circle(p, r * (2.4 + pulse)); g.stroke();
    }
    g.fillStyle = hit || n.kind === 'attacker' ? COLOR.attack : n.kind === 'monitor' ? COLOR.warn : COLOR.flow; circle(p, r); g.fill();
    g.fillStyle = 'rgba(255,255,255,.85)'; g.font = `${Math.max(11, 12 * p.k)}px system-ui,sans-serif`; g.fillText(n.label, p.x, p.y + r + 15);
  }
}

// One loop. It stops by itself when nothing moves: paused, off screen, in a hidden tab, or reduced motion.
function frame(ms) {
  queued = false;
  const moving = timer && !still.matches && onScreen && !document.hidden;
  if (moving && dragX === null) angle += 0.0018;
  draw(ms);
  if (moving) redraw();
}
function redraw() { if (!queued) { queued = true; requestAnimationFrame(frame); } }

function show() {
  const s = STEPS[step], a = segmented ? s.alertOn : s.alertOff;
  $('technique').textContent = s.attack; $('title').textContent = s.title; $('what').textContent = s.what;
  $('result').textContent = a.text; $('result').className = a.missed ? 'missed' : '';
  $('back').disabled = step === 0; $('next').disabled = step === STEPS.length - 1; $('play').textContent = timer ? 'Pause' : 'Play';
  redraw();
}
function stop() { clearInterval(timer); timer = 0; }
function go(n) { step = Math.max(0, Math.min(STEPS.length - 1, n)); if (step === STEPS.length - 1) stop(); show(); }
$('back').onclick = () => { stop(); go(step - 1); };
$('next').onclick = () => { stop(); go(step + 1); };
$('restart').onclick = () => { stop(); go(0); };
$('play').onclick = () => { if (timer) stop(); else { if (step === STEPS.length - 1) step = 0; timer = setInterval(() => go(step + 1), 4200); } show(); };
$('segmentation').onchange = (e) => { segmented = e.target.checked; show(); };
document.querySelector('.buttons').addEventListener('keydown', (e) => { const d = { ArrowLeft: -0.12, ArrowRight: 0.12 }[e.key]; if (d) { angle += d; redraw(); } });

canvas.addEventListener('pointerdown', (e) => { dragX = e.clientX; canvas.setPointerCapture(e.pointerId); });
canvas.addEventListener('pointermove', (e) => { if (dragX === null) return; angle += (e.clientX - dragX) * 0.008; dragX = e.clientX; redraw(); });
for (const type of ['pointerup', 'pointercancel']) canvas.addEventListener(type, () => { dragX = null; });
document.addEventListener('visibilitychange', redraw);
still.addEventListener('change', redraw);
new IntersectionObserver(([e]) => { onScreen = e.isIntersecting; redraw(); }).observe(canvas);
new ResizeObserver(() => {
  const ratio = Math.min(devicePixelRatio || 1, 2);
  width = canvas.clientWidth; height = canvas.clientHeight; canvas.width = width * ratio; canvas.height = height * ratio;
  g.setTransform(ratio, 0, 0, ratio, 0, 0); redraw();
}).observe(canvas);
show();
