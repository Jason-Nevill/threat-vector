// The scenario. Edit this file to teach a different one: nodes, links between them, and what happens at each step.
// "reachedOn/alertOn" apply with segmentation on, "reachedOff/alertOff" with it off. Set `missed` when a defense failed.

export const NODES = [
  { id: 'attacker', label: 'Attacker (simulated)', pos: [-7.5, 0.4, 0], zone: 'outside', kind: 'attacker' },
  { id: 'edge', label: 'Public edge', pos: [-4.6, 0, 0.6], zone: 'dmz' },
  { id: 'api', label: 'App / API', pos: [-1.8, 1, 0], zone: 'dmz' },
  { id: 'core', label: 'Core services', pos: [1.2, 0, 0], zone: 'internal' },
  { id: 'db', label: 'Database', pos: [3.8, 1.3, -0.6], zone: 'internal' },
  { id: 'backup', label: 'Backup', pos: [6, 0, 0.6], zone: 'internal' },
  { id: 'sensor', label: 'Network sensor', pos: [-2.6, -2.4, -1.2], zone: 'dmz', kind: 'monitor' },
  { id: 'siem', label: 'SIEM + alerts', pos: [1.8, -2.5, -1], zone: 'internal', kind: 'monitor' },
];

export const EDGES = [
  { a: 'attacker', b: 'edge', kind: 'flow' },
  { a: 'edge', b: 'api', kind: 'flow' },
  { a: 'api', b: 'core', kind: 'flow' },
  { a: 'core', b: 'db', kind: 'flow' },
  { a: 'db', b: 'backup', kind: 'flow' },
  { a: 'edge', b: 'sensor', kind: 'mirror' },
  { a: 'sensor', b: 'siem', kind: 'mirror' },
  { a: 'core', b: 'siem', kind: 'mirror' },
];

export const STEPS = [
  {
    title: '1 · Reconnaissance',
    attack: 'Reconnaissance · T1595 Active Scanning',
    what: 'The attacker probes the public edge to see which services answer. Nothing is compromised yet.',
    attackEdges: [['attacker', 'edge']],
    reachedOn: ['edge'],
    reachedOff: ['edge'],
    alertOn: { nodes: ['sensor', 'siem'], text: 'Caught: the network sensor sees the scan pattern and raises an alert.' },
    alertOff: { nodes: ['sensor', 'siem'], text: 'Caught: the network sensor sees the scan pattern and raises an alert.' },
  },
  {
    title: '2 · Initial access',
    attack: 'Initial Access · T1190 Exploit Public-Facing Application',
    what: 'A weakness in an internet-facing application lets the attacker in. They now sit on the app server.',
    attackEdges: [['attacker', 'edge'], ['edge', 'api']],
    reachedOn: ['edge', 'api'],
    reachedOff: ['edge', 'api'],
    alertOn: { nodes: ['siem'], text: 'Caught: unusual requests show up in the reverse-proxy logs and reach the SIEM.' },
    alertOff: { nodes: ['siem'], text: 'Caught: unusual requests show up in the reverse-proxy logs and reach the SIEM.' },
  },
  {
    title: '3 · Lateral movement',
    attack: 'Lateral Movement · T1021 Remote Services',
    what: 'From the app server the attacker tries to reach the core services in the internal zone.',
    attackEdges: [['api', 'core']],
    reachedOn: ['edge', 'api'],
    reachedOff: ['edge', 'api', 'core'],
    blockedOn: true,
    alertOn: { nodes: ['siem'], text: 'Blocked and logged: the zone boundary denies the connection, and the denied flow raises an alert.' },
    alertOff: { nodes: [], missed: true, text: 'Missed: on a flat network nothing separates the zones, so there is nothing to deny and nothing to alert on.' },
  },
  {
    title: '4 · Reaching the data',
    attack: 'Collection and Impact · T1005 Data from Local System',
    what: 'The attacker goes for the database, then the backups that could be used to recover from it.',
    attackEdges: [['core', 'db'], ['db', 'backup']],
    reachedOn: ['edge', 'api'],
    reachedOff: ['edge', 'api', 'core', 'db', 'backup'],
    alertOn: { nodes: [], text: 'Contained: the attack never got past the boundary. The database and backups were never reachable.' },
    alertOff: { nodes: [], missed: true, text: 'Missed: the attacker reached the data and the backups, and no control saw it. This is the outcome to design against.' },
  },
  {
    title: '5 · Debrief',
    attack: 'Purple team · compare, fix, re-test',
    what: 'Compare what the attacker did with what the defenses saw. Every “missed” becomes a detection rule or a firewall change, then the same attack is replayed.',
    attackEdges: [],
    reachedOn: ['edge', 'api'],
    reachedOff: ['edge', 'api', 'core', 'db', 'backup'],
    alertOn: { nodes: [], text: 'Result: three of four steps caught or blocked, and the data was never reached.' },
    alertOff: { nodes: [], missed: true, text: 'Result: two of four steps caught, and the data was reached. Turn segmentation back on and replay it.' },
  },
];
