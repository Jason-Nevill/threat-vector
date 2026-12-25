// Network Orrery scenario & topology data (standalone zero-dependency edition).
// All addresses use RFC 5737 TEST-NET documentation ranges.

export const DEFAULT_RINGS = [
  { id: 'edge', rank: 6, radius: 1.0, color: '#38bdf8', label: 'Edge & Public Services', shortLabel: 'EDGE', subtitle: 'Website, email, public DNS and edge proxy outside the outermost ring.', trustLabel: 'UNTRUSTED EDGE', subnetHint: '203.0.113.0/24', inclination: 0.18, ascendingNode: 0.4, orbitSpeed: 0.018 },
  { id: 'wifi', rank: 5, radius: 0.86, color: '#a78bfa', label: 'Wi-Fi & Guest Ring', shortLabel: 'WI-FI', subtitle: 'Outermost internal ring for guest wireless and roaming devices.', trustLabel: 'RING 5 · WI-FI', subnetHint: '198.51.100.0/24', inclination: -0.36, ascendingNode: 1.45, orbitSpeed: 0.025 },
  { id: 'iot', rank: 4, radius: 0.72, color: '#fb923c', label: 'IoT & Smart Objects', shortLabel: 'IOT', subtitle: 'Cameras, sensors and embedded gear — isolated to outbound cloud and DNS.', trustLabel: 'RING 4 · IOT', subnetHint: '198.51.100.128/25', inclination: 0.44, ascendingNode: 2.55, orbitSpeed: -0.022 },
  { id: 'workstations', rank: 3, radius: 0.58, color: '#22d3ee', label: 'Workstations', shortLabel: 'ENDPOINTS', subtitle: 'Managed laptops, desktops and operator consoles.', trustLabel: 'RING 3 · ENDPOINTS', subnetHint: '192.0.2.192/26', inclination: -0.28, ascendingNode: 3.6, orbitSpeed: 0.03 },
  { id: 'apps', rank: 2, radius: 0.44, color: '#60a5fa', label: 'Apps & AI Compute', shortLabel: 'APPS / AI', subtitle: 'Internal applications, APIs and compute workers.', trustLabel: 'RING 2 · APPS / AI', subnetHint: '192.0.2.128/26', inclination: 0.34, ascendingNode: 4.65, orbitSpeed: -0.034 },
  { id: 'mgmt', rank: 1, radius: 0.30, color: '#fbbf24', label: 'Management & SecOps', shortLabel: 'MGMT', subtitle: 'Network sensor, SIEM, hypervisors and control plane.', trustLabel: 'RING 1 · MGMT', subnetHint: '192.0.2.64/26', inclination: -0.24, ascendingNode: 5.7, orbitSpeed: 0.04 },
  { id: 'core', rank: 0, radius: 0.15, color: '#34d399', label: 'Inner Core · Vaulted DMZ', shortLabel: 'CORE VAULT', subtitle: 'Hardened innermost core: secrets server, core DB and immutable backups.', trustLabel: 'CORE · VAULTED DMZ', subnetHint: '192.0.2.0/26', inclination: 0.08, ascendingNode: 0.9, orbitSpeed: 0.048 },
];

export const DEFAULT_FIREWALL_SHELLS = [
  { id: 'fw-edge-wifi', between: ['edge', 'wifi'], radius: 0.93, policyName: 'Perimeter Edge Firewall', allowSummary: 'HTTPS (443), SMTP (25/587), DNS (53)', denySummary: 'Direct inbound access to internal rings', color: '#38bdf8' },
  { id: 'fw-wifi-iot', between: ['wifi', 'iot'], radius: 0.79, policyName: 'Guest Wireless Boundary', allowSummary: 'DNS & outbound internet only', denySummary: 'All east-west traffic to deeper rings', color: '#a78bfa' },
  { id: 'fw-iot-ws', between: ['iot', 'workstations'], radius: 0.65, policyName: 'IoT Isolation Shell', allowSummary: 'Established replies & DNS', denySummary: 'Lateral scans toward endpoints or core', color: '#fb923c' },
  { id: 'fw-ws-apps', between: ['workstations', 'apps'], radius: 0.51, policyName: 'Application Policy Gate', allowSummary: 'Authenticated HTTPS/API calls', denySummary: 'Raw DB ports & unauthenticated probes', color: '#22d3ee' },
  { id: 'fw-apps-mgmt', between: ['apps', 'mgmt'], radius: 0.37, policyName: 'Control-Plane Airlock', allowSummary: 'One-way mirrored logs into SIEM', denySummary: 'App-layer SSH & control-plane APIs', color: '#fbbf24' },
  { id: 'fw-mgmt-core', between: ['mgmt', 'core'], radius: 0.225, policyName: 'Vaulted Core Shield', allowSummary: 'MFA-gated admin & backup windows', denySummary: 'Default-deny all other traffic', color: '#34d399' },
];

export const NODES = [
  { id: 'attacker', label: 'Attacker (simulated)', ring: 'edge', angle: Math.PI * 0.96, orbitOffset: 1.15, kind: 'attacker', role: 'Simulated external adversary probing edge services', risk: 'critical' },
  { id: 'edge', label: 'Web / Edge Proxy', ring: 'edge', angle: Math.PI * 1.02, orbitOffset: 1.02, kind: 'edge', ip: '203.0.113.10', ports: [80, 443], role: 'Public website reverse proxy', risk: 'medium' },
  { id: 'mail', label: 'Email Gateway', ring: 'edge', angle: Math.PI * 0.42, orbitOffset: 1.03, kind: 'edge', ip: '203.0.113.25', ports: [25, 587], role: 'SMTP relay and filtering', risk: 'medium' },
  { id: 'dns', label: 'Public DNS', ring: 'edge', angle: Math.PI * 1.58, orbitOffset: 1.03, kind: 'edge', ip: '203.0.113.53', ports: [53], role: 'Authoritative public DNS resolver', risk: 'low' },
  { id: 'wifi-ap', label: 'Wi-Fi Gateway', ring: 'wifi', angle: Math.PI * 0.16, kind: 'wifi', ip: '198.51.100.1', ports: [443], role: 'Segmented wireless controller', risk: 'low' },
  { id: 'wifi-guest', label: 'Guest Laptop', ring: 'wifi', angle: Math.PI * 1.32, kind: 'wifi', ip: '198.51.100.44', role: 'Untrusted guest wireless device', risk: 'medium' },
  { id: 'iot-cam', label: 'IP Camera', ring: 'iot', angle: Math.PI * 0.72, kind: 'iot', ip: '198.51.100.140', ports: [554, 80], role: 'Smart camera isolated to outbound NVR/DNS', risk: 'high' },
  { id: 'iot-sensor', label: 'Smart Sensor', ring: 'iot', angle: Math.PI * 1.76, kind: 'iot', ip: '198.51.100.152', role: 'Embedded environmental controller', risk: 'medium' },
  { id: 'ws-eng', label: 'Workstation', ring: 'workstations', angle: Math.PI * 0.25, kind: 'workstation', ip: '192.0.2.201', role: 'Managed corporate laptop', risk: 'low' },
  { id: 'ws-kiosk', label: 'Ops Console', ring: 'workstations', angle: Math.PI * 1.18, kind: 'workstation', ip: '192.0.2.214', role: 'Dedicated dashboard terminal', risk: 'low' },
  { id: 'api', label: 'App / API', ring: 'apps', angle: Math.PI * 0.94, kind: 'server', ip: '192.0.2.132', ports: [443, 8080], role: 'Internal application backend', risk: 'medium' },
  { id: 'ai-compute', label: 'AI Compute', ring: 'apps', angle: Math.PI * 1.88, kind: 'compute', ip: '192.0.2.148', ports: [8443], role: 'Isolated inference worker', risk: 'low' },
  { id: 'mgmt-ctrl', label: 'Control Plane', ring: 'mgmt', angle: Math.PI * 0.88, kind: 'control', ip: '192.0.2.70', ports: [22, 443], role: 'Infrastructure control plane', risk: 'medium' },
  { id: 'sensor', label: 'Network Sensor', ring: 'mgmt', angle: Math.PI * 1.48, kind: 'monitor', ip: '192.0.2.82', role: 'Passive traffic mirror sensor', risk: 'low' },
  { id: 'siem', label: 'SIEM + Alerts', ring: 'mgmt', angle: Math.PI * 0.14, kind: 'monitor', ip: '192.0.2.88', role: 'Log correlation and alerting', risk: 'low' },
  { id: 'vault', label: 'Secrets Vault', ring: 'core', angle: Math.PI * 0.95, kind: 'vault', ip: '192.0.2.10', ports: [8200], role: 'Hardened secrets server and keys', risk: 'low' },
  { id: 'db', label: 'Core Database', ring: 'core', angle: Math.PI * 1.62, kind: 'database', ip: '192.0.2.14', ports: [5432], role: 'Primary hardened data store', risk: 'low' },
  { id: 'backup', label: 'Hardened File & Backup', ring: 'core', angle: Math.PI * 0.28, kind: 'backup', ip: '192.0.2.20', role: 'Append-only hardened backup store', risk: 'low' },
];

export const EDGES = [
  { a: 'attacker', b: 'edge', kind: 'flow', policy: 'inspect' },
  { a: 'edge', b: 'api', kind: 'firewall-gate', policy: 'allow' },
  { a: 'mail', b: 'dns', kind: 'flow', policy: 'allow' },
  { a: 'mail', b: 'api', kind: 'firewall-gate', policy: 'inspect' },
  { a: 'wifi-guest', b: 'wifi-ap', kind: 'flow', policy: 'allow' },
  { a: 'wifi-ap', b: 'dns', kind: 'firewall-gate', policy: 'allow' },
  { a: 'iot-cam', b: 'dns', kind: 'firewall-gate', policy: 'allow' },
  { a: 'iot-cam', b: 'ws-eng', kind: 'firewall-gate', policy: 'deny' },
  { a: 'wifi-guest', b: 'mgmt-ctrl', kind: 'firewall-gate', policy: 'deny' },
  { a: 'ws-eng', b: 'api', kind: 'firewall-gate', policy: 'allow' },
  { a: 'ws-kiosk', b: 'siem', kind: 'firewall-gate', policy: 'allow' },
  { a: 'api', b: 'ai-compute', kind: 'flow', policy: 'allow' },
  { a: 'api', b: 'mgmt-ctrl', kind: 'firewall-gate', policy: 'deny' },
  { a: 'mgmt-ctrl', b: 'vault', kind: 'firewall-gate', policy: 'allow' },
  { a: 'mgmt-ctrl', b: 'db', kind: 'firewall-gate', policy: 'allow' },
  { a: 'db', b: 'backup', kind: 'flow', policy: 'allow' },
  { a: 'edge', b: 'sensor', kind: 'mirror', policy: 'inspect' },
  { a: 'sensor', b: 'siem', kind: 'mirror', policy: 'inspect' },
  { a: 'mgmt-ctrl', b: 'siem', kind: 'mirror', policy: 'inspect' },
];

export const STEPS = [
  {
    title: '1 · Reconnaissance',
    attack: 'Reconnaissance · T1595 Active Scanning',
    what: 'An outside scanner probes the web proxy, email gateway and public DNS sitting outside the outermost Wi-Fi ring.',
    attackEdges: [['attacker', 'edge'], ['attacker', 'mail']],
    reachedOn: ['edge'],
    reachedOff: ['edge'],
    alertOn: { nodes: ['sensor', 'siem'], text: 'Caught: the network sensor flags the perimeter scan and alerts the SIEM.' },
    alertOff: { nodes: ['sensor', 'siem'], text: 'Caught: the perimeter sensor sees the scan, but nothing internal stands behind it.' },
  },
  {
    title: '2 · Initial access',
    attack: 'Initial Access · T1190 Exploit Public-Facing Application',
    what: 'A flaw in the internet-facing app lets the attacker slip through HTTPS into the App / API ring.',
    attackEdges: [['attacker', 'edge'], ['edge', 'api']],
    reachedOn: ['edge', 'api'],
    reachedOff: ['edge', 'api'],
    alertOn: { nodes: ['siem'], text: 'Caught: unusual requests appear in reverse-proxy logs and trigger a SIEM alert.' },
    alertOff: { nodes: ['siem'], text: 'Caught: proxy logs fire, but every device shares the same flat circle.' },
  },
  {
    title: '3 · Lateral movement',
    attack: 'Lateral Movement · T1021 Remote Services',
    what: 'From the App ring, the attacker attempts to cross the Control-Plane Airlock into Management.',
    attackEdges: [['api', 'mgmt-ctrl']],
    reachedOn: ['edge', 'api'],
    reachedOff: ['edge', 'api', 'ws-eng', 'mgmt-ctrl'],
    blockedOn: true,
    blockedShell: 'fw-apps-mgmt',
    alertOn: { nodes: ['siem'], text: 'Blocked and logged: the Control-Plane Airlock denies SSH and alerts the SIEM.' },
    alertOff: { nodes: [], missed: true, text: 'Missed: on a flat network there are no inner firewall rings to stop lateral movement.' },
  },
  {
    title: '4 · Reaching the inner core',
    attack: 'Collection and Impact · T1005 Data from Local System',
    what: 'The attacker pushes straight for the innermost core: secrets vault, core database and hardened backups.',
    attackEdges: [['mgmt-ctrl', 'vault'], ['mgmt-ctrl', 'db'], ['db', 'backup']],
    reachedOn: ['edge', 'api'],
    reachedOff: ['edge', 'api', 'ws-eng', 'mgmt-ctrl', 'vault', 'db', 'backup'],
    alertOn: { nodes: [], text: 'Contained: the Vaulted Core Shield was never touched. Secrets and backups stayed safe.' },
    alertOff: { nodes: [], missed: true, text: 'Missed: the attacker reached secrets, core database and backups across the flat ring.' },
  },
  {
    title: '5 · Debrief',
    attack: 'Purple team · compare, fix, re-test',
    what: 'Enable Drag to Turn to tilt the orrery into a 3D sphere of firewall shells, or compare side-by-side against a flat network.',
    attackEdges: [],
    reachedOn: ['edge', 'api'],
    reachedOff: ['edge', 'api', 'ws-eng', 'mgmt-ctrl', 'vault', 'db', 'backup'],
    alertOn: { nodes: [], text: 'Result: three of four steps caught or blocked, and the core vault was never reached.' },
    alertOff: { nodes: [], missed: true, text: 'Result: two of four steps caught, and the data was reached. Restore segmentation to isolate the core.' },
  },
];

export const SCENARIOS = [
  { id: 'edge-to-core', label: 'Edge → Core', steps: STEPS },
  {
    id: 'iot-pivot',
    label: 'IoT Pivot',
    steps: [
      { title: '1 · Outdated firmware', attack: 'Initial Access · T1190', what: 'An IP camera on Ring 4 is compromised through a default management port.', attackEdges: [['attacker', 'iot-cam']], reachedOn: ['iot-cam'], reachedOff: ['iot-cam'], alertOn: { nodes: ['sensor'], text: 'Caught: outbound anomaly trips the traffic sensor.' }, alertOff: { nodes: ['sensor'], text: 'Caught at edge only; internal scanning is blind.' } },
      { title: '2 · Internal sweep', attack: 'Discovery · T1046', what: 'The camera probes across the IoT Isolation Shell toward workstations.', attackEdges: [['iot-cam', 'ws-eng'], ['iot-cam', 'iot-sensor']], reachedOn: ['iot-cam'], reachedOff: ['iot-cam', 'iot-sensor', 'ws-eng', 'ws-kiosk'], blockedOn: true, blockedShell: 'fw-iot-ws', alertOn: { nodes: ['siem'], text: 'Blocked: IoT Isolation Shell drops east-west scans.' }, alertOff: { nodes: [], missed: true, text: 'Missed: every camera shares the same flat ring as every laptop.' } },
      { title: '3 · Reaching the core', attack: 'Impact · T1486', what: 'The attacker attempts to reach management, secrets and hardened backups.', attackEdges: [['ws-eng', 'mgmt-ctrl'], ['mgmt-ctrl', 'vault'], ['mgmt-ctrl', 'backup']], reachedOn: ['iot-cam'], reachedOff: ['iot-cam', 'iot-sensor', 'ws-eng', 'ws-kiosk', 'mgmt-ctrl', 'vault', 'db', 'backup'], alertOn: { nodes: [], text: 'Contained: only Ring 4 camera needs wiping; core vault stayed safe.' }, alertOff: { nodes: [], missed: true, text: 'Missed: one IoT device reached secrets and backups on the flat ring.' } },
      { title: '4 · Debrief', attack: 'Purple team · isolate untrusted gear', what: 'Isolating IoT on an outer ring shrinks the blast radius to one device.', attackEdges: [], reachedOn: ['iot-cam'], reachedOff: ['iot-cam', 'iot-sensor', 'ws-eng', 'ws-kiosk', 'mgmt-ctrl', 'vault', 'db', 'backup'], alertOn: { nodes: [], text: 'Result: 1 asset reached inside Ring 4.' }, alertOff: { nodes: [], missed: true, text: 'Result: 8 assets reached including the core vault.' } },
    ],
  },
  {
    id: 'wifi-rogue',
    label: 'Guest Wi-Fi',
    steps: [
      { title: '1 · Joins guest Wi-Fi', attack: 'Initial Access · T1200', what: 'An infected visitor laptop connects to the outermost Wi-Fi ring.', attackEdges: [['wifi-guest', 'wifi-ap']], reachedOn: ['wifi-guest'], reachedOff: ['wifi-guest'], alertOn: { nodes: ['siem'], text: 'Logged: device isolated on the outermost Wi-Fi ring.' }, alertOff: { nodes: ['siem'], text: 'Logged: device placed in the same flat subnet as servers.' } },
      { title: '2 · Probing management', attack: 'Lateral Movement · T1021.004 SSH', what: 'The laptop probes SSH directly toward the Management Control Plane.', attackEdges: [['wifi-guest', 'mgmt-ctrl']], reachedOn: ['wifi-guest'], reachedOff: ['wifi-guest', 'wifi-ap', 'api', 'mgmt-ctrl'], blockedOn: true, blockedShell: 'fw-wifi-iot', alertOn: { nodes: ['siem'], text: 'Blocked: Guest Wireless Boundary denies internal connections.' }, alertOff: { nodes: [], missed: true, text: 'Missed: guest laptop reaches management directly.' } },
      { title: '3 · Targeting secrets', attack: 'Credential Access · T1552', what: 'Attempts to pull keys from the Secrets Vault and Core Database.', attackEdges: [['mgmt-ctrl', 'vault'], ['mgmt-ctrl', 'db']], reachedOn: ['wifi-guest'], reachedOff: ['wifi-guest', 'wifi-ap', 'api', 'mgmt-ctrl', 'vault', 'db'], alertOn: { nodes: [], text: 'Contained: guest Wi-Fi never sees deeper rings.' }, alertOff: { nodes: [], missed: true, text: 'Missed: secrets and database are exposed on the flat ring.' } },
      { title: '4 · Debrief', attack: 'Purple team · outer ring wireless', what: 'Keeping guest Wi-Fi on the outermost ring keeps visitors furthest from your core.', attackEdges: [], reachedOn: ['wifi-guest'], reachedOff: ['wifi-guest', 'wifi-ap', 'api', 'mgmt-ctrl', 'vault', 'db'], alertOn: { nodes: [], text: 'Result: threat contained at the first internal firewall shell.' }, alertOff: { nodes: [], missed: true, text: 'Result: core vault and database reached.' } },
    ],
  },
];

export function maskSubnetCidr(cidr, masked) {
  if (!masked || !cidr) return cidr;
  const v4 = String(cidr).trim().match(/^\d{1,3}\.\d{1,3}\.\d{1,3}\.(\d{1,3})\/(\d{1,2})$/);
  if (v4) return `•••.•••.•••.${v4[1]}/${v4[2]}`;
  const v6 = String(cidr).trim().match(/^[0-9a-fA-F:]+\/(\d{1,3})$/);
  if (v6) return `••••:••••::/${v6[1]}`;
  if (/^\d+\s+subnets?$/i.test(String(cidr).trim())) return String(cidr).trim();
  return '•••.•••.•••.0/24';
}

export function maskIpAddress(ip, masked) {
  if (!masked || !ip) return ip;
  const v4 = String(ip).trim().match(/^\d{1,3}\.\d{1,3}\.\d{1,3}\.(\d{1,3})$/);
  if (v4) return `•••.•••.•••.${v4[1]}`;
  if (String(ip).includes(':')) return `••••:••••::${String(ip).trim().split(':').pop() || ''}`;
  return '•••.•••.•••.•••';
}

export function maskTextAddresses(text, masked) {
  if (!masked || !text) return text;
  let out = String(text).replace(
    /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.(\d{1,3})(\/\d{1,2})?\b/g,
    (_m, last, prefix) => `•••.•••.•••.${last}${prefix || ''}`,
  );
  out = out.replace(
    /\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(\/\d{1,3})?\b/g,
    (m, prefix) => (prefix ? `••••:••••::${prefix}` : `••••:••••::${m.split(':').pop() || ''}`),
  );
  return out;
}

const MULTI_SUBNET_HINT_RE = /^\d+\s+subnets?$/i;

export function resolveSharedSubnet(topology) {
  if (topology.source === 'builtin') {
    return (
      topology.rings.find((r) => r.id === 'workstations')?.subnetHint ||
      topology.rings.find((r) => r.subnetHint && !MULTI_SUBNET_HINT_RE.test(r.subnetHint))?.subnetHint
    );
  }
  if (typeof topology.summary?.subnetCount === 'number' && topology.summary.subnetCount !== 1) {
    return undefined;
  }
  const hasMultiRingHint = topology.rings.some((r) => Boolean(r.subnetHint && MULTI_SUBNET_HINT_RE.test(r.subnetHint)));
  const nodeSubnets = Array.from(
    new Set(
      topology.nodes
        .filter((n) => n.kind !== 'attacker' && n.subnet && n.subnet !== 'unknown')
        .map((n) => n.subnet),
    ),
  );
  if (nodeSubnets.length > 1) return undefined;
  if (nodeSubnets.length === 1) {
    if (hasMultiRingHint) return undefined;
    const mismatch = topology.rings.some((r) => Boolean(r.subnetHint && r.subnetHint !== nodeSubnets[0]));
    return mismatch ? undefined : nodeSubnets[0];
  }
  if (hasMultiRingHint) return undefined;
  const ringHints = Array.from(
    new Set(topology.rings.map((r) => r.subnetHint).filter(Boolean)),
  );
  return ringHints.length === 1 ? ringHints[0] : undefined;
}

export function isShellBlocked(topology, step, shellId, segmentedLogic) {
  return Boolean(topology.source === 'builtin' && segmentedLogic && step.blockedOn && step.blockedShell === shellId);
}

export function formatStepNarration(step, isSegmented, maskSubnets) {
  const alert = isSegmented ? step.alertOn : step.alertOff;
  const raw = `${step.title}. ${step.what} ${alert.text}`;
  return maskTextAddresses(raw, maskSubnets);
}

export const DEFAULT_TOPOLOGY = {
  schemaVersion: '1.0',
  source: 'builtin',
  title: 'Corporate-Structured Segmented Network',
  rings: DEFAULT_RINGS,
  nodes: NODES,
  edges: EDGES,
  firewallShells: DEFAULT_FIREWALL_SHELLS,
};

export const SAMPLE_SEGMENTED_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV --top-ports 100 -oX sample-segmented.xml" version="7.95">
  <host><status state="up"/><address addr="203.0.113.10" addrtype="ipv4"/><hostnames><hostname name="edge-web-01.example"/></hostnames><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host>
  <host><status state="up"/><address addr="203.0.113.25" addrtype="ipv4"/><hostnames><hostname name="mail-gw-01.example"/></hostnames><ports><port protocol="tcp" portid="25"><state state="open"/><service name="smtp"/></port></ports></host>
  <host><status state="up"/><address addr="203.0.113.53" addrtype="ipv4"/><hostnames><hostname name="dns-edge-01.example"/></hostnames><ports><port protocol="udp" portid="53"><state state="open"/><service name="domain"/></port></ports></host>
  <host><status state="up"/><address addr="198.51.100.12" addrtype="ipv4"/><hostnames><hostname name="guest-wifi-ap.example"/></hostnames><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host>
  <host><status state="up"/><address addr="198.51.100.145" addrtype="ipv4"/><hostnames><hostname name="lobby-cam-01.example"/></hostnames><ports><port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port><port protocol="tcp" portid="554"><state state="open"/><service name="rtsp"/></port></ports></host>
  <host><status state="up"/><address addr="192.0.2.205" addrtype="ipv4"/><hostnames><hostname name="eng-laptop-04.example"/></hostnames><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports></host>
  <host><status state="up"/><address addr="192.0.2.135" addrtype="ipv4"/><hostnames><hostname name="internal-api-01.example"/></hostnames><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host>
  <host><status state="up"/><address addr="192.0.2.72" addrtype="ipv4"/><hostnames><hostname name="siem-sensor-01.example"/></hostnames><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host>
  <host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/><hostnames><hostname name="secrets-vault-01.example"/></hostnames><ports><port protocol="tcp" portid="8200"><state state="open"/><service name="vault"/></port></ports></host>
  <host><status state="up"/><address addr="192.0.2.14" addrtype="ipv4"/><hostnames><hostname name="core-db-01.example"/></hostnames><ports><port protocol="tcp" portid="5432"><state state="open"/><service name="postgresql"/></port></ports></host>
  <host><status state="up"/><address addr="192.0.2.20" addrtype="ipv4"/><hostnames><hostname name="hardened-archive.example"/></hostnames><ports><port protocol="tcp" portid="8007"><state state="open"/><service name="backup-api"/></port></ports></host>
</nmaprun>`;

export const SAMPLE_FLAT_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV --top-ports 100 -oX sample-flat.xml" version="7.95">
  <host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><hostnames><hostname name="office-router.example"/></hostnames><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host>
  <host><status state="up"/><address addr="192.0.2.22" addrtype="ipv4"/><hostnames><hostname name="smart-camera.example"/></hostnames><ports><port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port><port protocol="tcp" portid="554"><state state="open"/><service name="rtsp"/></port></ports></host>
  <host><status state="up"/><address addr="192.0.2.35" addrtype="ipv4"/><hostnames><hostname name="finance-workstation.example"/></hostnames><ports><port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/></port><port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port></ports></host>
  <host><status state="up"/><address addr="192.0.2.40" addrtype="ipv4"/><hostnames><hostname name="shared-app-db.example"/></hostnames><ports><port protocol="tcp" portid="8080"><state state="open"/><service name="http"/></port><port protocol="tcp" portid="5432"><state state="open"/><service name="postgresql"/></port></ports></host>
  <host><status state="up"/><address addr="192.0.2.50" addrtype="ipv4"/><hostnames><hostname name="secrets-fileserver.example"/></hostnames><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports></host>
</nmaprun>`;
