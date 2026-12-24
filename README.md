# Threat Vector

An interactive diagram that shows how an attack moves through a network, and what network segmentation changes about it.

![Lateral movement being blocked at the zone boundary](docs/screenshot.png)

Step through five stages, from the first scan to the debrief. Each one names the matching MITRE ATT&CK technique and says whether the defenses caught it, blocked it or missed it. Then switch segmentation off and watch the same attack reach the backups.

It is a teaching aid. It contains no attack tooling and sends no traffic.

## Use it

It is five static files with no dependencies and no build step.

```sh
python3 -m http.server 8000    # then open http://127.0.0.1:8000
```

Or put the folder on any static host, such as GitHub Pages.

## Teach your own scenario

Edit `scenario.js`: the systems, the links between them, and what happens at each step. The page picks it up on reload.

## Accessibility

Every step is described in text next to the diagram. With reduced motion turned on in the system settings, nothing animates.

ATT&CK is a registered trademark of The MITRE Corporation.
