# Velopact Cryptographic Audit Action

[![Verified by Velopact](https://velopact.com/api/raas/mcp-badge?hash=ddfc88754d0d2b16c8a4aa748e61e308b71a278ae21e28a90d2553238dda7526&label=Verified%20by+Velopact)](https://velopact.com/verify?hash=ddfc88754d0d2b16c8a4aa748e61e308b71a278ae21e28a90d2553238dda7526)
[![License: MIT](https://img.shields.io/badge/License-MIT-black.svg)](./LICENSE)

Zero-dependency GitHub Action that runs **3 cryptographic compliance and security audits** on every Pull Request in under 3 seconds and outputs a live **Ed25519 `Verified by Velopact`** SVG badge:

1. **Open-Source SBOM & Copyleft License Risk Audit:** Scans `package-lock.json`, `package.json`, or `requirements.txt` for AGPL, GPL, SSPL, and LGPL risks before M&A or enterprise procurement.
2. **AI DLP Secrets, PII & OWASP LLM Audit:** Inspects the PR diff with zero retention for leaked API keys, SSNs, PCI card numbers, and prompt-injection payloads.
3. **MCP Server Security Audit + Unforgeable Ed25519 Badge:** Probes your remote MCP server endpoint (or auto-detects `server.json` / `.cursor-plugin/mcp.json`) for tool poisoning, hidden Unicode, DNS rebinding, and schema strictness, issuing a D1-backed Ed25519 verification badge.

Built with pure Node 20 ESM and **zero external npm dependencies** so it starts in under 1 second and is 100% auditable.

## Quickstart (5 Lines)

Create `.github/workflows/velopact-audit.yml`:

```yaml
name: Velopact Audit
on: [pull_request, push]

permissions:
  contents: read
  pull-requests: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: AliAdil55/velopact-audit-action@v1
        with:
          checks: 'all'
          fail-on-critical: 'false'
```

### Auditing an MCP Server Repository

Pass your live Streamable HTTP endpoint (or leave `mcp-url` blank if your repo has `server.json` with `remotes`):

```yaml
      - uses: AliAdil55/velopact-audit-action@v1
        with:
          checks: 'sbom,dlp,mcp'
          mcp-url: 'https://your-mcp-server.example/mcp'
          fail-on-critical: 'true'
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `checks` | `all` | Comma-separated list: `all`, `sbom`, `dlp`, `mcp` |
| `mcp-url` | `''` | Optional remote MCP endpoint URL (auto-detects `server.json` if omitted) |
| `manifest-path` | `''` | Explicit path to `package-lock.json`, `package.json`, or `requirements.txt` |
| `company-name` | Repo owner | Company name stamped on the audit summary |
| `contact-email` | `ci@velopact.com` | Contact email metadata for certificate records |
| `comment-pr` | `true` | Posts or updates one clean summary comment on pull requests |
| `fail-on-critical` | `false` | Fails the workflow when critical copyleft, secret/PII, or MCP issues are found |
| `github-token` | `${{ github.token }}` | Token for posting PR comments |
| `api-base` | `https://velopact.com` | Velopact API endpoint base URL |

## Outputs

| Output | Description |
|---|---|
| `overall-grade` | Combined grade (`A+` to `F`) |
| `overall-score` | Combined score (`0` to `100`) |
| `sbom-grade` | SBOM and license risk grade |
| `dlp-grade` | AI DLP secrets and PII grade |
| `mcp-grade` | MCP security audit grade (or `skipped`) |
| `critical-findings` | Total critical findings count |
| `badge-url` | Live SVG badge URL |
| `badge-markdown` | Ready-to-paste Markdown badge for `README.md` |
| `verify-url` | Public Ed25519 verification link on `velopact.com` |
| `seal-sig` | Ed25519 signature string |

## Full Cryptographic Compliance Deliverables

This GitHub Action is free forever for open-source and private repositories. When you need court-ready signed PDF bundles, CycloneDX 1.5 SBOMs, attribution CSVs, or procurement clearance packages, explore all 30 instant RaaS packs at [velopact.com/raas](https://velopact.com/raas) or connect our 86-tool MCP server (`npx -y velopact-mcp --code-mode`).

## Privacy and Security

- Zero source code retention on Velopact servers.
- Zero runtime npm dependencies (`dist/index.mjs` is plain Node 20 ESM).
- Only scans text diffs and dependency manifests (never reads binary files or `.git` history).
- See [SECURITY.md](./SECURITY.md) to report a vulnerability.

## License

MIT License. See [LICENSE](./LICENSE).
