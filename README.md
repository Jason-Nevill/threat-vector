# Vector Visualizer

**Version 4: the Network Orrery.** Try it at [htx-tek.com/cyber/vector-visualizer](https://htx-tek.com/cyber/vector-visualizer).

An interactive Network Orrery that visualizes layered network segmentation from the public edge and Wi-Fi down to a hardened innermost core, shows why flat networks fail, and maps Nmap XML scans directly in your browser.

![The Network Orrery with its rings, a simulated attacker and the controls](docs/screenshot.png)

## Features

- **Concentric Network Orrery**: Website, email and public DNS sit at or outside the outermost edge, followed inward by Wi-Fi, IoT, Workstations, Apps/AI, Management/SecOps, and the hardened Core Vault (secrets, core DB and immutable backups).
- **Drag to Turn (3D Spherical Firewall View)**: Morphs the flat concentric orrery into interlocking 3D orbital rings wrapped in translucent firewall shells between layers.
- **Flat Network & Side-by-Side Compare**: Collapse all rings into a single flat circle—or play Segmented and Flat side-by-side—to give non-technical stakeholders an immediate picture of blast radius.
- **Masked Subnet Markers**: Every concentric ring displays its subnet marker badge (and the Flat Network circle displays the shared subnet). Subnet prefixes and host IPs are masked by default (`Mask Subnets: ON`) with a one-click toggle.
- **Local Nmap XML Mapper**: Drop an Nmap XML scan (`-oX`) into the browser to classify hosts into rings, flag risky entry points and inspect scope notes. A JSON list of devices works too; without attack steps of its own, nothing is simulated for it. Nothing is uploaded.
- **Optional Audio**: Muted by default, with synthesized sound cues and browser speech narration when turned on.

It is a teaching aid. It contains no attack tooling and sends no traffic.

## Use it

Six static files with zero build step and zero runtime dependencies:

```sh
python3 -m http.server 8000    # then open http://127.0.0.1:8000
```

## Customize scenarios

Edit `scenario.js` to adjust rings, hosts, firewall shells, links or attack steps.

## Accessibility

Every step is described in text beside the diagram, and `prefers-reduced-motion` pauses animations cleanly.

ATT&CK is a registered trademark of The MITRE Corporation.
