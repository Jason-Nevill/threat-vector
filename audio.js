// Muted-by-default procedural Web Audio cues + optional voice guide hook.

let ctx = null;
let mode = 'off';
let clips = ''; // folder with recorded sounds and voice, when the page around this has one
let cue = null, voice = null;

function getCtx() {
  if (typeof window === 'undefined') return null;
  const Ctor = window.AudioContext || window.webkitAudioContext;
  if (!Ctor) return null;
  if (!ctx) { try { ctx = new Ctor(); } catch { return null; } }
  if (ctx.state === 'suspended') ctx.resume().catch(() => {});
  return ctx;
}

function tone(c, f0, f1, dur, type, peak, delay = 0) {
  const t = c.currentTime + delay;
  const o = c.createOscillator(), g = c.createGain();
  o.type = type; o.frequency.setValueAtTime(f0, t);
  if (f1 !== f0) o.frequency.exponentialRampToValueAtTime(Math.max(40, f1), t + dur);
  g.gain.setValueAtTime(0.0001, t);
  g.gain.linearRampToValueAtTime(peak, t + 0.02);
  g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
  o.connect(g); g.connect(c.destination); o.start(t); o.stop(t + dur + 0.04);
}

export function setClips(folder) { clips = folder; }

function halt(el) { if (el) { el.onerror = null; el.pause(); } return null; }

// Plays a recording. Whatever goes wrong with it, the built-in sound or voice takes over once.
function record(name, volume, isCurrent, fallback) {
  const el = new Audio(`${clips}/${name}.mp3`);
  let done = false;
  const instead = () => { if (!done && isCurrent(el)) { done = true; fallback(); } };
  el.volume = volume; el.onerror = instead;
  Promise.resolve().then(() => el.play()).catch(instead);
  return el;
}

function sound(name, fallback) {
  cue = halt(cue);
  if (clips) cue = record(name, mode === 'voice' ? 0.35 : 0.55, (el) => el === cue, fallback); else fallback();
}

export function setAudioMode(next) { mode = next; if (mode === 'off') stopVoice(); }
export function getAudioMode() { return mode; }

export function playMorph(toSphere) {
  if (mode !== 'off') sound('sfx-morph-3d', () => morphTone(toSphere));
}
function morphTone(toSphere) {
  const c = getCtx(); if (!c) return;
  if (toSphere) { tone(c, 220, 330, 0.35, 'sine', 0.05); tone(c, 330, 495, 0.4, 'triangle', 0.03, 0.06); }
  else { tone(c, 440, 260, 0.32, 'sine', 0.04); tone(c, 330, 220, 0.36, 'triangle', 0.03, 0.05); }
}

export function playStep(kind) {
  if (mode !== 'off') sound({ blocked: 'sfx-shield-block', breach: 'sfx-flat-breach' }[kind] || 'sfx-scan-ping', () => stepTone(kind));
}
function stepTone(kind) {
  const c = getCtx(); if (!c) return;
  if (kind === 'blocked') { tone(c, 523, 523, 0.24, 'triangle', 0.05); tone(c, 784, 1046, 0.32, 'sine', 0.04, 0.05); }
  else if (kind === 'breach') { tone(c, 165, 92, 0.46, 'sawtooth', 0.03); }
  else { tone(c, 880, 620, 0.2, 'sine', 0.035); }
}

export function stopVoice() {
  voice = halt(voice); cue = halt(cue);
  if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
    try { window.speechSynthesis.cancel(); } catch {}
  }
}

export function speak(text, clip) {
  if (mode !== 'voice' || !text) return;
  if (clips && clip) voice = record(clip, 0.88, (el) => el === voice, () => say(text)); else say(text);
}

function say(text) {
  if (!('speechSynthesis' in window)) return;
  try { const u = new SpeechSynthesisUtterance(text); u.rate = 1.02; window.speechSynthesis.speak(u); } catch {}
}
