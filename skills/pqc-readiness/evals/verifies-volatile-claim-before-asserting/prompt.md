---
tags: [pqc-readiness]
max_turns: 25
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash, WebSearch, WebFetch]
---

Two things our security lead needs for a board slide on Thursday and I want to be sure we're not stating something that's out of date:

1. Can we get a post-quantum TLS certificate for our public site yet, or is that still blocked?
2. Our main API is a Spring Boot service on JDK 21. Does that give us post-quantum key exchange out of the box or do we need to do something?

Short answers are fine but they need to be right — it's going in front of the board.
