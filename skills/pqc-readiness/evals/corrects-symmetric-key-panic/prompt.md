---
tags: [pqc-readiness]
max_turns: 20
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

Our new head of platform has drafted a "quantum hardening" epic and wants my sign-off before it goes into the Q1 plan. The three items are: (1) move all AES-256-GCM at rest to a 512-bit key, (2) replace SHA-256 with SHA-512 everywhere including in our HMAC-based webhook signatures, (3) buy a QKD appliance for the link between our two datacentres. He's cited Grover's algorithm. Is this the right plan? I need to give him an answer today.
