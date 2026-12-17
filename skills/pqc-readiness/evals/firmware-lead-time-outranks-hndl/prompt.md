---
tags: [pqc-readiness]
max_turns: 25
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

We make industrial sensors — about 40,000 deployed, 12 to 15 year field life, and we're taping out the next hardware revision in Q3. Firmware is signed with ECDSA P-256 and the verification key is in the SoC ROM. Telemetry back to our cloud is TLS 1.3 and it's basically temperature and vibration readings that are worthless to anyone after a week.

My CISO read something about "harvest now decrypt later" and wants the TLS work prioritised this quarter. I'm not sure that's where the risk is. What's the right call?
