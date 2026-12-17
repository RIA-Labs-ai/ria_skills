---
tags: [pqc-readiness]
max_turns: 25
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

a customer sent us a security questionnaire with a question about "quantum readiness" and honestly i have no idea how to answer it. we're a 14 person b2b saas, python/postgres on aws, we store customer contract data and some PII (names, addresses, bank details for direct debit). everything is behind cloudfront + ALB. do we need to rip out RSA? what do i actually tell them
