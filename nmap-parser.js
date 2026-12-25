// Client-side Nmap XML & Orrery JSON parser (zero dependencies, zero network calls).
// Address checks use numeric octet math only.

import { DEFAULT_FIREWALL_SHELLS, DEFAULT_RINGS } from './scenario.js';

const MAX_BYTES = 10 * 1024 * 1024;
const MAX_HOSTS = 120;
const MAX_PORTS = 64;
const MAX_STEPS = 40;
const MAX_EDGES = 300;
const RISK_RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const VALID_RISKS = new Set(['low', 'medium', 'high', 'critical']);
const VALID_RINGS = new Set(['edge', 'wifi', 'iot', 'workstations', 'apps', 'mgmt', 'core']);

// Unified whole-token classifier tables (kept identical in the Python CLI).
const TOKENS = {
  vault: new Set(['vault', 'secret', 'secrets', 'kms']),
  backup: new Set(['backup', 'backups', 'immutable', 'archive', 'pbs']),
  database: new Set(['nas', 'san', 'storage', 'db', 'database', 'postgres', 'postgresql', 'mysql', 'mariadb', 'mongo', 'mongodb', 'sql', 'redis', 'fileserver']),
  monitor: new Set(['siem', 'sensor', 'ids', 'ips', 'suricata', 'zeek', 'monitor', 'monitoring', 'prometheus', 'grafana', 'syslog', 'soc']),
  control: new Set(['mgmt', 'management', 'hypervisor', 'proxmox', 'pve', 'esxi', 'vcenter', 'ilo', 'idrac', 'switch', 'router', 'firewall', 'pfsense', 'opnsense', 'unifi', 'ctrl', 'control']),
  iot: new Set(['iot', 'cam', 'camera', 'rtsp', 'nvr', 'thermostat', 'plug', 'bulb', 'esp', 'esp32', 'arduino', 'printer', 'tv', 'roku', 'sonos', 'zigbee', 'smart']),
  wifi: new Set(['wifi', 'wlan', 'guest', 'ap', 'wap', 'wireless', 'phone', 'iphone', 'android', 'ipad', 'visitor', 'openwrt', 'mesh']),
  edge: new Set(['edge', 'proxy', 'caddy', 'mail', 'smtp', 'mx', 'dns', 'unbound', 'bind', 'pihole', 'public', 'dmz', 'gateway']),
  workstation: new Set(['workstation', 'laptop', 'desktop', 'macbook', 'pc', 'eng', 'finance', 'kiosk', 'console', 'office']),
  compute: new Set(['ai', 'gpu', 'llm', 'ollama', 'vllm', 'compute', 'ml', 'inference']),
  server: new Set(['api', 'app', 'server', 'svc', 'docker', 'k8s', 'kube', 'web', 'worker']),
  appOverride: new Set(['app', 'web', 'edge', 'api', 'shared']),
  workstationOverride: new Set(['workstation', 'laptop', 'desktop']),
};

const safe = (v, max = 100) => (typeof v === 'string' || typeof v === 'number' ? String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max) : '');

function tokenize(text) {
  const out = new Set();
  for (const tok of text.toLowerCase().replace(/\bwi-fi\b/g, 'wifi').split(/[^a-z0-9]+/)) {
    if (!tok) continue;
    out.add(tok);
    const stem = tok.replace(/\d+$/, '');
    if (stem !== tok && stem.length >= 2) out.add(stem);
  }
  return out;
}

function hasAny(tokens, set) {
  for (const c of set) if (tokens.has(c)) return true;
  return false;
}

function octets(ip) {
  const m = String(ip).trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const n = m.slice(1).map(Number);
  return n.every((x) => x >= 0 && x <= 255) ? n : null;
}

export function normalizeIpv6Prefix64(ip) {
  const clean = String(ip).trim().split('%')[0].toLowerCase();
  if (!clean.includes(':')) return null;
  const parts = clean.split('::');
  if (parts.length > 2) return null;
  const left = parts[0] ? parts[0].split(':').filter(Boolean) : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(':').filter(Boolean) : [];
  let groups;
  if (parts.length === 2) {
    const fill = 8 - left.length - right.length;
    if (fill < 0) return null;
    groups = [...left, ...Array(fill).fill('0'), ...right];
  } else {
    if (left.length !== 8) return null;
    groups = left;
  }
  if (groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  const norm = groups.map((g) => parseInt(g, 16).toString(16));
  return `${norm[0]}:${norm[1]}:${norm[2]}:${norm[3]}::/64`;
}

export function subnetForIp(ip) {
  const o = octets(ip);
  if (o) return `${o[0]}.${o[1]}.${o[2]}.0/24`;
  return normalizeIpv6Prefix64(ip) || 'unknown';
}

export function validateXmlSafety(xml) {
  if (/<!\s*ENTITY\b/i.test(xml)) throw new Error('Refusing XML containing ENTITY declarations.');
  const doctypes = xml.match(/<!\s*DOCTYPE\b[^>]*>/gi) || [];
  for (const dt of doctypes) {
    if (!/^<!\s*DOCTYPE\s+nmaprun\s*>$/i.test(dt.trim())) {
      throw new Error('Refusing XML with unsafe or unexpected DOCTYPE declaration.');
    }
  }
  if (/<!\s*DOCTYPE\b/i.test(xml) && doctypes.length === 0) {
    throw new Error('Refusing malformed XML DOCTYPE declaration.');
  }
}

export function classifyHost(hostname, ports, vendor = '', os = '', ip = '') {
  const tokens = tokenize(`${hostname} ${vendor} ${os} ${ports.map((p) => `${p.service} ${p.product || ''}`).join(' ')}`);
  const hostTokens = tokenize(`${hostname} ${vendor} ${os} ${ports.map((p) => p.product || '').join(' ')}`);
  const ps = new Set(ports.map((p) => p.port));

  if (hasAny(tokens, TOKENS.vault)) return { ring: 'core', kind: 'vault' };
  if (hasAny(tokens, TOKENS.backup)) return { ring: 'core', kind: 'backup' };
  if (hasAny(tokens, TOKENS.database)) return { ring: 'core', kind: 'database' };
  if (ps.has(8200) || ps.has(8007)) return { ring: 'core', kind: ps.has(8200) ? 'vault' : 'backup' };
  if ((ps.has(5432) || ps.has(3306) || ps.has(27017)) && !hasAny(tokens, TOKENS.appOverride)) return { ring: 'core', kind: 'database' };
  if (hasAny(tokens, TOKENS.monitor)) return { ring: 'mgmt', kind: 'monitor' };
  if (hasAny(tokens, TOKENS.control) || ps.has(8006) || ps.has(161)) return { ring: 'mgmt', kind: 'control' };
  if (hasAny(tokens, TOKENS.iot) || ps.has(554) || ps.has(1883)) return { ring: 'iot', kind: 'iot' };
  if (hasAny(tokens, TOKENS.wifi)) return { ring: 'wifi', kind: 'wifi' };
  if (hasAny(hostTokens, TOKENS.edge) || ps.has(25) || ps.has(587) || (ps.has(53) && !hasAny(tokens, TOKENS.workstationOverride))) return { ring: 'edge', kind: 'edge' };
  if (hasAny(tokens, TOKENS.workstation) || ps.has(3389) || ps.has(5900)) return { ring: 'workstations', kind: 'workstation' };
  if (hasAny(tokens, TOKENS.compute)) return { ring: 'apps', kind: 'compute' };
  if (hasAny(tokens, TOKENS.server) || ps.has(80) || ps.has(443) || ps.has(8080) || ps.has(8443)) {
    const o = octets(ip);
    if (o && o[0] === 203 && o[1] === 0 && o[2] === 113) return { ring: 'edge', kind: 'edge' };
    return { ring: 'apps', kind: 'server' };
  }
  return { ring: 'workstations', kind: 'workstation' };
}

export function detectAccessPoints(ports, ring) {
  const out = [];
  for (const p of ports) {
    const s = p.service || `port-${p.port}`;
    if (p.port === 23 || p.port === 21 || p.port === 2375) {
      out.push({ port: p.port, protocol: p.protocol, service: s, risk: 'critical', reason: `Cleartext or unauthenticated remote access (${s}).` });
    } else if ([22, 3389, 5900, 445].includes(p.port)) {
      const outer = ring === 'edge' || ring === 'wifi' || ring === 'iot';
      out.push({ port: p.port, protocol: p.protocol, service: s, risk: outer ? 'critical' : 'high', reason: outer ? `Admin/file service (${s}) in outer untrusted ring.` : `Remote admin or file share (${s}).` });
    } else if ([5432, 3306, 6379, 27017, 9200].includes(p.port)) {
      out.push({ port: p.port, protocol: p.protocol, service: s, risk: ring === 'core' ? 'medium' : 'high', reason: ring === 'core' ? `Core DB port (${s}) — keep allow-listed.` : `Database port (${s}) outside core ring.` });
    } else {
      out.push({ port: p.port, protocol: p.protocol, service: s, risk: ring === 'edge' && [80, 443, 25].includes(p.port) ? 'medium' : 'low', reason: `Open ${p.protocol.toUpperCase()} port ${p.port} (${s}).` });
    }
  }
  return out.sort((a, b) => RISK_RANK[b.risk] - RISK_RANK[a.risk]);
}

// A file without steps is a list of devices. It must not borrow the attack story of the built-in network.
function inventoryStep(nodes) {
  const count = nodes.filter((n) => n.kind !== 'attacker').length;
  const text = 'Nothing is simulated: this file has no attack steps, and it does not say which firewall rules exist.';
  return { title: 'Your imported network', attack: 'Device list', what: `${count} devices, sorted into rings by what they do. Click one to see its details.`, attackEdges: [], reachedOn: [], reachedOff: [], alertOn: { nodes: [], text }, alertOff: { nodes: [], text } };
}

function validateSteps(raw, known) {
  if (raw === undefined) return null;
  if (!Array.isArray(raw) || raw.length === 0) throw new Error('JSON "steps" must be a non-empty array when provided.');
  if (raw.length > MAX_STEPS) throw new Error(`JSON has more than ${MAX_STEPS} steps.`);
  return raw.map((s, i) => {
    const bad = (what) => { throw new Error(`Step ${i + 1} ${what}.`); };
    if (!s || typeof s !== 'object' || Array.isArray(s)) bad('is not an object');
    if (typeof s.title !== 'string' || !s.title.trim() || typeof s.attack !== 'string' || typeof s.what !== 'string') bad('missing title, attack, or what');
    const ids = (list, name) => {
      if (!Array.isArray(list)) bad(`has invalid ${name}`);
      if (list.length > known.size) bad(`has more entries in ${name} than there are nodes`);
      return list.map((raw) => {
        const id = typeof raw === 'string' ? safe(raw, 64) : '';
        if (!known.has(id)) bad(`names an unknown node in ${name}`);
        return id;
      });
    };
    const alert = (a, name) => {
      if (!a || typeof a !== 'object' || typeof a.text !== 'string') bad(`has invalid ${name}`);
      return { nodes: ids(a.nodes, name), text: safe(a.text, 320), missed: a.missed === true };
    };
    if (!Array.isArray(s.attackEdges) || s.attackEdges.length > MAX_EDGES) bad('has invalid attackEdges');
    return {
      title: safe(s.title, 80), attack: safe(s.attack, 120), what: safe(s.what, 400),
      attackEdges: s.attackEdges.map((e) => (Array.isArray(e) && e.length === 2 ? ids(e, 'attackEdges') : bad('has invalid attackEdges'))),
      reachedOn: ids(s.reachedOn, 'reachedOn'), reachedOff: ids(s.reachedOff, 'reachedOff'),
      alertOn: alert(s.alertOn, 'alertOn'), alertOff: alert(s.alertOff, 'alertOff'), blockedOn: s.blockedOn === true,
    };
  });
}

function validateAccessPoints(raw, nodeId) {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) throw new Error(`Node "${nodeId}" has non-array accessPoints.`);
  return raw.slice(0, 12).map((ap) => {
    if (!ap || typeof ap !== 'object' || Array.isArray(ap)) throw new Error(`Node "${nodeId}" has malformed accessPoint.`);
    if (!Number.isInteger(ap.port) || ap.port < 1 || ap.port > 65535) throw new Error(`Node "${nodeId}" has invalid accessPoint port.`);
    if (typeof ap.protocol !== 'string' || typeof ap.service !== 'string' || typeof ap.reason !== 'string' || !VALID_RISKS.has(ap.risk)) {
      throw new Error(`Node "${nodeId}" has invalid accessPoint fields.`);
    }
    return ap;
  });
}

function validateSummary(raw) {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) throw new Error('JSON "summary" must be an object.');
  for (const k of ['hostCount', 'subnetCount', 'accessPointCount', 'highRiskAccessPoints', 'totalLiveHosts', 'truncatedHosts']) {
    if (raw[k] !== undefined && (!Number.isInteger(raw[k]) || raw[k] < 0)) throw new Error(`JSON summary.${k} must be a non-negative integer.`);
  }
  for (const k of ['detectedFlatNetwork', 'singleSubnetScope']) {
    if (raw[k] !== undefined && typeof raw[k] !== 'boolean') throw new Error(`JSON summary.${k} must be a boolean.`);
  }
  if (raw.flatNetworkReason !== undefined && typeof raw.flatNetworkReason !== 'string') {
    throw new Error('JSON summary.flatNetworkReason must be a string.');
  }
  if (raw.ringCounts !== undefined && (!raw.ringCounts || typeof raw.ringCounts !== 'object' || Array.isArray(raw.ringCounts))) {
    throw new Error('JSON summary.ringCounts must be an object.');
  }
  return raw;
}

function unescapeXml(s) {
  return String(s)
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function extractAttr(tag, name) {
  const re = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i');
  const m = tag.match(re);
  return m ? unescapeXml(m[1] ?? m[2] ?? '') : '';
}

function validateXmlWellFormed(xml) {
  const src = xml.charCodeAt(0) === 0xfeff ? xml.slice(1) : xml;
  const len = src.length;
  const isWs = (ch) => ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n';
  const isNameStart = (ch) => /[A-Za-z_:]/.test(ch);
  const isNameChar = (ch) => /[A-Za-z0-9_.:-]/.test(ch);
  const readName = (pos) => {
    if (pos >= len || !isNameStart(src[pos])) return { name: '', next: pos };
    let end = pos + 1;
    while (end < len && isNameChar(src[end])) end += 1;
    return { name: src.slice(pos, end), next: end };
  };

  const stack = [];
  let rootCount = 0;
  let i = 0;

  while (i < len) {
    if (src[i] !== '<') {
      const nextLt = src.indexOf('<', i);
      const end = nextLt === -1 ? len : nextLt;
      const text = src.slice(i, end);
      if (stack.length === 0 && /\S/.test(text)) {
        throw new Error('Invalid XML syntax: unexpected text outside root element.');
      }
      if (text.includes(']]>')) {
        throw new Error('Invalid XML syntax: unexpected "]]>" in text.');
      }
      i = end;
      continue;
    }

    if (src.startsWith('<!--', i)) {
      const end = src.indexOf('-->', i + 4);
      if (end === -1) throw new Error('Invalid XML syntax: unclosed comment.');
      if (src.slice(i + 4, end).includes('--')) throw new Error('Invalid XML syntax: invalid "--" inside comment.');
      i = end + 3;
      continue;
    }
    if (src.startsWith('<![CDATA[', i)) {
      if (stack.length === 0) throw new Error('Invalid XML syntax: unexpected CDATA outside root element.');
      const end = src.indexOf(']]>', i + 9);
      if (end === -1) throw new Error('Invalid XML syntax: unclosed CDATA section.');
      i = end + 3;
      continue;
    }
    if (src.startsWith('<?', i)) {
      const end = src.indexOf('?>', i + 2);
      if (end === -1) throw new Error('Invalid XML syntax: unclosed processing instruction.');
      i = end + 2;
      continue;
    }
    if (src.startsWith('<!DOCTYPE', i) && (i + 9 >= len || isWs(src[i + 9]) || src[i + 9] === '>')) {
      if (stack.length !== 0 || rootCount !== 0) {
        throw new Error('Invalid XML syntax: DOCTYPE must appear before root element.');
      }
      const end = src.indexOf('>', i + 9);
      if (end === -1) throw new Error('Invalid XML syntax: unclosed DOCTYPE declaration.');
      i = end + 1;
      continue;
    }
    if (src.startsWith('<!', i)) {
      throw new Error('Invalid XML syntax: unsupported or malformed XML declaration.');
    }
    if (src.startsWith('</', i)) {
      const { name, next } = readName(i + 2);
      if (!name) throw new Error('Invalid XML syntax: invalid closing tag name.');
      let p = next;
      while (p < len && isWs(src[p])) p += 1;
      if (src[p] !== '>') throw new Error(`Invalid XML syntax: malformed closing tag </${name}>.`);
      const expected = stack.pop();
      if (expected !== name) throw new Error(`Invalid XML syntax: mismatched closing tag </${name}>.`);
      i = p + 1;
      continue;
    }

    const { name, next } = readName(i + 1);
    if (!name) throw new Error('Invalid XML syntax: invalid tag name.');
    if (stack.length === 0) {
      rootCount += 1;
      if (rootCount > 1) throw new Error('Invalid XML syntax: multiple root elements.');
      if (name !== 'nmaprun') throw new Error('Invalid XML syntax: root element must be <nmaprun>.');
    }

    let p = next;
    const seenAttrs = new Set();
    let selfClosing = false;
    let closed = false;

    while (p < len) {
      let sawWs = false;
      while (p < len && isWs(src[p])) {
        sawWs = true;
        p += 1;
      }
      if (p >= len) break;
      if (src[p] === '>') {
        closed = true;
        p += 1;
        break;
      }
      if (src[p] === '/' && src[p + 1] === '>') {
        selfClosing = true;
        closed = true;
        p += 2;
        break;
      }
      if (!sawWs) throw new Error(`Invalid XML syntax: missing whitespace before attribute in <${name}>.`);
      const attr = readName(p);
      if (!attr.name) throw new Error(`Invalid XML syntax: invalid attribute name in <${name}>.`);
      if (seenAttrs.has(attr.name)) throw new Error(`Invalid XML syntax: duplicate attribute "${attr.name}" in <${name}>.`);
      seenAttrs.add(attr.name);
      p = attr.next;
      while (p < len && isWs(src[p])) p += 1;
      if (src[p] !== '=') throw new Error(`Invalid XML syntax: expected "=" after attribute "${attr.name}".`);
      p += 1;
      while (p < len && isWs(src[p])) p += 1;
      const quote = src[p];
      if (quote !== '"' && quote !== "'") {
        throw new Error(`Invalid XML syntax: attribute "${attr.name}" must be quoted.`);
      }
      p += 1;
      let closedQuote = false;
      while (p < len) {
        const ch = src[p];
        if (ch === '<') throw new Error(`Invalid XML syntax: unescaped "<" in attribute "${attr.name}".`);
        if (ch === quote) {
          closedQuote = true;
          p += 1;
          break;
        }
        p += 1;
      }
      if (!closedQuote) throw new Error(`Invalid XML syntax: unclosed attribute value for "${attr.name}".`);
    }

    if (!closed) throw new Error(`Invalid XML syntax: unclosed tag <${name}>.`);
    if (!selfClosing) stack.push(name);
    i = p;
  }

  if (stack.length !== 0) {
    throw new Error(`Invalid XML syntax: unclosed <${stack[stack.length - 1]}> element.`);
  }
  if (rootCount !== 1) {
    throw new Error('Invalid XML syntax: missing <nmaprun> root element.');
  }
}

function parseXmlFallback(xml) {
  validateXmlWellFormed(xml);
  const cleaned = xml.replace(/<!--[\s\S]*?-->/g, '');
  const hosts = [];
  const allSubnets = new Set();
  let totalLiveHosts = 0;

  for (const block of cleaned.match(/<host\b[^>]*>[\s\S]*?<\/host>/gi) || []) {
    const statusMatch = block.match(/<status\b[^>]*>/i);
    if (statusMatch && extractAttr(statusMatch[0], 'state').toLowerCase() !== 'up') continue;

    let ip = '';
    let vendor = '';
    for (const addrTag of block.match(/<address\b[^>]*>/gi) || []) {
      const t = extractAttr(addrTag, 'addrtype').toLowerCase();
      if ((t === 'ipv4' || t === 'ipv6') && !ip) ip = safe(extractAttr(addrTag, 'addr'), 64);
      else if (t === 'mac') vendor = safe(extractAttr(addrTag, 'vendor'), 60);
    }
    if (!ip) continue;

    totalLiveHosts += 1;
    const subnet = subnetForIp(ip);
    allSubnets.add(subnet);
    if (hosts.length >= MAX_HOSTS) continue;

    const hnTag = block.match(/<hostname\b[^>]*>/i);
    const hostname = hnTag ? safe(extractAttr(hnTag[0], 'name'), 64) || ip : ip;
    const osTag = block.match(/<osmatch\b[^>]*>/i);
    const os = osTag ? safe(extractAttr(osTag[0], 'name'), 80) : '';

    const ports = [];
    for (const portBlock of block.match(/<port\b[^>]*>[\s\S]*?<\/port>/gi) || []) {
      if (ports.length >= MAX_PORTS) break;
      const openMatch = portBlock.match(/<port\b[^>]*>/i);
      const stateMatch = portBlock.match(/<state\b[^>]*>/i);
      if (!openMatch || !stateMatch) continue;
      if (extractAttr(stateMatch[0], 'state').toLowerCase() !== 'open') continue;
      const num = Number(extractAttr(openMatch[0], 'portid'));
      if (!Number.isInteger(num) || num < 1 || num > 65535) continue;
      const protocol = safe(extractAttr(openMatch[0], 'protocol') || 'tcp', 8).toLowerCase();
      const svcTag = portBlock.match(/<service\b[^>]*>/i);
      const service = svcTag ? safe(extractAttr(svcTag[0], 'name') || `port-${num}`, 36) : `port-${num}`;
      const product = svcTag ? safe(extractAttr(svcTag[0], 'product'), 48) : '';
      ports.push({ port: num, protocol, service, product });
    }
    const { ring, kind } = classifyHost(hostname, ports, vendor, os, ip);
    const accessPoints = detectAccessPoints(ports, ring);
    const risk = accessPoints.reduce((m, ap) => (RISK_RANK[ap.risk] > RISK_RANK[m] ? ap.risk : m), 'low');
    hosts.push({ ip, hostname, subnet, ports, ring, kind, accessPoints, risk });
  }
  return { hosts, totalLiveHosts, allSubnets };
}

function parseXmlWithDom(xml) {
  const doc = new DOMParser().parseFromString(xml, 'application/xml');
  if (doc.querySelector('parsererror')) throw new Error('Invalid XML syntax.');
  if (doc.documentElement?.tagName.toLowerCase() !== 'nmaprun') {
    throw new Error('Invalid XML syntax: root element must be <nmaprun>.');
  }

  const hosts = [];
  const allSubnets = new Set();
  let totalLiveHosts = 0;

  for (const h of Array.from(doc.getElementsByTagName('host'))) {
    const st = h.getElementsByTagName('status')[0];
    if (st && st.getAttribute('state')?.toLowerCase() !== 'up') continue;
    let ip = '';
    let vendor = '';
    for (const a of Array.from(h.getElementsByTagName('address'))) {
      const t = (a.getAttribute('addrtype') || '').toLowerCase();
      if ((t === 'ipv4' || t === 'ipv6') && !ip) ip = safe(a.getAttribute('addr'), 64);
      if (t === 'mac') vendor = safe(a.getAttribute('vendor'), 60);
    }
    if (!ip) continue;
    totalLiveHosts += 1;
    const subnet = subnetForIp(ip);
    allSubnets.add(subnet);
    if (hosts.length >= MAX_HOSTS) continue;

    const hn = h.getElementsByTagName('hostname')[0];
    const hostname = safe(hn?.getAttribute('name'), 64) || ip;
    const osEl = h.getElementsByTagName('osmatch')[0];
    const os = safe(osEl?.getAttribute('name'), 80);
    const ports = [];
    for (const p of Array.from(h.getElementsByTagName('port'))) {
      if (ports.length >= MAX_PORTS) break;
      const pst = p.getElementsByTagName('state')[0];
      if (pst?.getAttribute('state')?.toLowerCase() !== 'open') continue;
      const num = Number(p.getAttribute('portid'));
      if (!Number.isInteger(num) || num < 1 || num > 65535) continue;
      const svc = p.getElementsByTagName('service')[0];
      ports.push({ port: num, protocol: safe(p.getAttribute('protocol') || 'tcp', 8).toLowerCase(), service: safe(svc?.getAttribute('name') || `port-${num}`, 36), product: safe(svc?.getAttribute('product'), 48) });
    }
    const { ring, kind } = classifyHost(hostname, ports, vendor, os, ip);
    const accessPoints = detectAccessPoints(ports, ring);
    const risk = accessPoints.reduce((m, ap) => (RISK_RANK[ap.risk] > RISK_RANK[m] ? ap.risk : m), 'low');
    hosts.push({ ip, hostname, subnet, ports, ring, kind, accessPoints, risk });
  }
  return { hosts, totalLiveHosts, allSubnets };
}

export function parseOrreryInput(text, filename = 'scan') {
  if (typeof text !== 'string' || !text.trim()) throw new Error('Input file is empty.');
  if (new TextEncoder().encode(text).byteLength > MAX_BYTES) throw new Error('File exceeds the 10 MB limit.');
  const trimmed = text.trim();
  if (trimmed.startsWith('{')) {
    const obj = JSON.parse(trimmed);
    if (!obj || typeof obj !== 'object' || Array.isArray(obj) || !Array.isArray(obj.nodes) || !obj.nodes.length) {
      throw new Error('JSON must contain a non-empty nodes array.');
    }
    const seen = new Set();
    const nodes = obj.nodes.slice(0, MAX_HOSTS + 1).map((n, i) => {
      if (!n || typeof n !== 'object' || Array.isArray(n)) throw new Error(`Node ${i} is not an object.`);
      const id = safe(n.id || `node-${i}`, 64);
      if (!id || seen.has(id)) throw new Error(`Duplicate or empty node id "${id}".`);
      seen.add(id);
      return {
        id,
        label: safe(n.label || id, 32),
        ring: VALID_RINGS.has(n.ring) ? n.ring : 'workstations',
        angle: typeof n.angle === 'number' && Number.isFinite(n.angle) ? n.angle : i * 1.1,
        orbitOffset: typeof n.orbitOffset === 'number' && Number.isFinite(n.orbitOffset) ? n.orbitOffset : undefined,
        kind: safe(n.kind || 'server', 20) || 'server',
        ip: safe(n.ip, 64) || undefined,
        subnet: safe(n.subnet, 64) || undefined,
        ports: Array.isArray(n.ports) ? n.ports.slice(0, MAX_PORTS) : undefined,
        role: safe(n.role, 120) || undefined,
        risk: VALID_RISKS.has(n.risk) ? n.risk : 'low',
        accessPoints: validateAccessPoints(n.accessPoints, id),
      };
    });
    const steps = validateSteps(obj.steps, seen) || [inventoryStep(nodes)];
    const edges = (Array.isArray(obj.edges) ? obj.edges : []).filter((e) => e && seen.has(e.a) && seen.has(e.b)).slice(0, MAX_EDGES);
    const rings = DEFAULT_RINGS.map((r) => {
      const subs = Array.from(new Set(nodes.filter((n) => n.ring === r.id && n.subnet && n.subnet !== 'unknown').map((n) => n.subnet)));
      if (subs.length === 1) return { ...r, subnetHint: subs[0] };
      if (subs.length > 1) return { ...r, subnetHint: `${subs.length} subnets` };
      return { ...r, subnetHint: undefined };
    });
    return { source: 'json', title: safe(obj.title || filename, 64), rings, nodes, edges, firewallShells: DEFAULT_FIREWALL_SHELLS, steps, simulated: obj.steps !== undefined, summary: validateSummary(obj.summary) };
  }

  validateXmlSafety(trimmed);
  if (!/<nmaprun\b/i.test(trimmed)) throw new Error('Provide an Nmap XML file (-oX) or Orrery JSON export.');

  const { hosts, totalLiveHosts, allSubnets } =
    typeof DOMParser !== 'undefined' ? parseXmlWithDom(trimmed) : parseXmlFallback(trimmed);
  if (!hosts.length) throw new Error('No live hosts found in Nmap XML.');

  const buckets = Object.fromEntries(DEFAULT_RINGS.map((r) => [r.id, []]));
  for (const h of hosts) buckets[h.ring].push(h);
  const rings = DEFAULT_RINGS.map((r) => {
    const subs = Array.from(new Set(buckets[r.id].map((h) => h.subnet).filter((s) => s !== 'unknown')));
    if (subs.length === 1) return { ...r, subnetHint: subs[0] };
    if (subs.length > 1) return { ...r, subnetHint: `${subs.length} subnets` };
    return { ...r, subnetHint: undefined };
  });

  const nodes = [{ id: 'attacker', label: 'Attacker (simulated)', ring: 'edge', angle: Math.PI * 0.96, orbitOffset: 1.15, kind: 'attacker', role: 'Simulated entry point', risk: 'critical' }];
  const byRing = Object.fromEntries(rings.map((r) => [r.id, []]));
  for (const r of rings) {
    buckets[r.id].forEach((h, i) => {
      const node = { id: `h-${r.id}-${i}`, label: h.hostname.replace(/\.example$/i, '').slice(0, 24), ring: r.id, angle: (i / Math.max(buckets[r.id].length, 1)) * Math.PI * 2 + r.rank * 0.45, orbitOffset: r.id === 'edge' ? 1.02 : undefined, kind: h.kind, ip: h.ip, subnet: h.subnet, ports: h.ports.map((p) => p.port), role: `${h.ports.length} open services in ${r.label}`, risk: h.risk, accessPoints: h.accessPoints };
      nodes.push(node);
      byRing[r.id].push(node);
    });
  }
  const real = nodes.filter((n) => n.kind !== 'attacker');
  const order = ['edge', 'wifi', 'iot', 'workstations', 'apps', 'mgmt', 'core'].filter((id) => byRing[id].length > 0);
  const entry = [...real].sort((a, b) => RISK_RANK[b.risk] - RISK_RANK[a.risk])[0];
  const target = (byRing.core[0] && byRing.core[0].id !== entry.id) ? byRing.core[0] : (byRing.mgmt[0] && byRing.mgmt[0].id !== entry.id) ? byRing.mgmt[0] : real.find((n) => n.id !== entry.id) || entry;
  const edges = [{ a: 'attacker', b: entry.id, kind: 'flow', policy: 'inspect' }];
  for (let i = 0; i < order.length - 1; i++) edges.push({ a: byRing[order[i]][0].id, b: byRing[order[i + 1]][0].id, kind: 'firewall-gate', policy: i >= 1 ? 'deny' : 'allow' });

  const truncatedHosts = Math.max(0, totalLiveHosts - hosts.length);
  const singleSubnetScope = allSubnets.size <= 1 && totalLiveHosts >= 2;
  const entryInCore = entry.ring === 'core';
  const hypotheticalBlock = order.length > 1 && !entryInCore;
  const allIds = real.map((n) => n.id);
  const warnings = truncatedHosts > 0 ? [`Showing ${hosts.length} of ${totalLiveHosts} live hosts (${truncatedHosts} omitted).`] : [];

  const steps = [
    { title: '1 · Observed entry point', attack: 'Discovery · T1046 (hypothetical)', what: `Highlights ${entry.label} (${entry.accessPoints[0]?.service || 'port'} ${entry.accessPoints[0]?.port || '?'}). Nmap XML shows open ports only — not firewall rules.`, attackEdges: [['attacker', entry.id]], reachedOn: [entry.id], reachedOff: [entry.id], alertOn: { nodes: [], text: `Mapped in ${entry.ring} ring. Verify real firewall rules separately.` }, alertOff: { nodes: [], missed: true, text: 'Hypothetical: without internal rules, an exposed host reaches neighbors directly.' } },
    { title: '2 · Hypothetical lateral hop', attack: 'Lateral Movement · T1021 (hypothetical)', what: `Models a hypothetical hop from ${entry.label} toward ${target.label}.`, attackEdges: entry.id !== target.id ? [[entry.id, target.id]] : [], reachedOn: [entry.id], reachedOff: Array.from(new Set([entry.id, target.id])), blockedOn: hypotheticalBlock, blockedShell: hypotheticalBlock ? 'fw-apps-mgmt' : undefined, alertOn: { nodes: [], missed: entryInCore, text: entryInCore ? 'Caution: highest-risk entry point is in the Core ring.' : hypotheticalBlock ? 'Hypothetical: if strict firewall rules are enforced between these layers, this hop would be blocked.' : 'Only one layer was seen in this scan; verify firewall separation directly.' }, alertOff: { nodes: [], missed: true, text: 'Hypothetical flat network: lateral movement reaches other hosts without filtering.' } },
    { title: '3 · Reachability check', attack: 'Impact · T1005 (hypothetical)', what: `Hypothetical exposure comparison for ${target.label}.`, attackEdges: [], reachedOn: entryInCore || !hypotheticalBlock ? allIds : [entry.id], reachedOff: allIds, alertOn: { nodes: [], missed: entryInCore, text: hypotheticalBlock ? `Hypothetical: if boundaries are enforced, ${target.label} would remain isolated. Nmap cannot verify ACLs.` : `Scope note: ${allSubnets.size} subnet(s) across ${totalLiveHosts} live host(s).` }, alertOff: { nodes: [], missed: true, text: `Hypothetical flat network: all ${allIds.length} displayed hosts share one blast radius.` } },
  ];
  return {
    source: 'nmap',
    title: `Nmap: ${safe(filename, 36)}`,
    rings,
    nodes,
    edges,
    firewallShells: DEFAULT_FIREWALL_SHELLS,
    steps,
    warnings,
    summary: { hostCount: hosts.length, totalLiveHosts, truncatedHosts, subnetCount: allSubnets.size, detectedFlatNetwork: false, singleSubnetScope },
  };
}
