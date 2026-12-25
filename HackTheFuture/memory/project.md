---
name: project
description: FindExploit-based defensive network vulnerability research tool for college hackathon; guidelines from BriefReady PDF (build window, responsible design, disclosures, documentation, limitations).
metadata:
  type: project
---

This session builds the project in `/Users/s.d./main/Personal/college/Hackthons/HackTheFuture` using the cloned repo `https://github.com/sarthidarji128/FindExploit` as the base.

Base repo files: `main.py`, `findportinfo.py`, `scan_results.xml` (scan data, not source). Single commit `e177efe Initial commit`.

Guiding document (read from PDF): `BriefReady_Problem_Statement.docx.pdf`. Key rules applied: build during the build window; disclose reused code/AI/external services; no illegal/harmful activity (tool is defensive research only — queries known exploits via searchsploit, never exploits); responsible design (privacy, security, human oversight); provide documentation, architecture, known limitations, and roadmap; end-to-end working workflow.

Planned deliverables: hardened main.py + findportinfo.py, PyQt6 GUI (gui.py), requirements.txt, README.md (architecture, disclosures, limitations, roadmap, contribution statement). Then test end-to-end and commit.