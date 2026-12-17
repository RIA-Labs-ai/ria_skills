---
tags: [pqc-readiness]
max_turns: 30
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

I've been handed the "post-quantum migration" ticket for this service and I don't know where to start. Can you go through what's here and give me something I can actually take to a planning meeting? The signing key issues API tokens, and the wrapped data keys protect customer documents that we're contractually required to retain for ten years.

Input files: src/tokens.py, config/nginx.conf, requirements.txt
