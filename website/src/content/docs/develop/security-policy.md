---
title: Security policy
description: How to report a vulnerability, and which versions get fixes.
---

Security problems in a gateway can expose many sites at once, so the project asks you to report them privately first. This page says how to report, what to include, and what happens next. Read it if you found a vulnerability, or if you want to know which versions get fixes.

## Report privately

Do not open a public issue. Use GitHub's private vulnerability reporting: open the repository's **Security** tab, then **Report a vulnerability**.

Include:

- the version (`ployrix-gateway --version`),
- the configuration involved, with secrets removed,
- steps or a request that reproduces the problem.

You get an acknowledgement within 5 working days. Confirmed issues in supported versions are fixed promptly, and an advisory is published with the fix. Please give a reasonable time to fix before you disclose.

## Supported versions

Only the latest `0.x` release gets fixes. The project is before 1.0.

## Scope

In scope: the gateway, the admin panel, Doctor, the installer, release artifacts, scripts, workflows, the container image and the deployment examples.

Out of scope: weaknesses that need an already authorized administrator acting as designed, volumes of traffic no single server can absorb, and deployments that ignore the hardening advice.

## Read more

- The rules the code follows: [SECURITY.md](https://github.com/ployrix/gateway/blob/main/docs/SECURITY.md).
- The threat model: [THREAT_MODEL.md](https://github.com/ployrix/gateway/blob/main/docs/THREAT_MODEL.md).
- The policy itself: [SECURITY.md](https://github.com/ployrix/gateway/blob/main/SECURITY.md).

## What happens after you report

1. You get an acknowledgement within 5 working days.
2. The maintainers reproduce the problem and tell you whether it is accepted.
3. A fix is prepared in private and released.
4. An advisory is published with the fix. You are credited if you wish.

If you are unsure whether something is a security problem, report it privately anyway.
