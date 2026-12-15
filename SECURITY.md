# Security Policy

## Reporting a Vulnerability

Please report security issues privately to `security@velopact.com` or `ali@velopact.com`. We acknowledge reports within 24 hours.

## Architecture Guarantees

- Zero external npm dependencies in `dist/index.mjs`.
- Runs strictly on GitHub-hosted Node 20 runtime.
- Never transmits GitHub tokens to third-party endpoints (`github-token` is only sent to `api.github.com` to upsert PR comments).
- Zero source code or diff retention on Velopact servers.
