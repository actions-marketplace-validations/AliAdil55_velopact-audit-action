#!/usr/bin/env node
/**
 * Velopact Cryptographic Audit GitHub Action (Zero-Dependency Node 20 ESM)
 * Runs SBOM copyleft license, AI DLP secret/PII, and MCP security audits on every PR/push,
 * writes GitHub Step Summary, posts an idempotent PR comment, and outputs a verifiable Ed25519 SVG badge.
 */
import fs from 'node:fs'
import path from 'node:path'
import { execSync } from 'node:child_process'

const COMMENT_MARKER = '<!-- velopact-audit-action -->'
const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', '.next', 'coverage', '.venv', 'vendor', '__pycache__'])
const TEXT_EXTS = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.rs', '.rb', '.java', '.kt', '.swift',
  '.json', '.yml', '.yaml', '.toml', '.md', '.txt', '.sql', '.sh', '.env.example',
])

export function getInput(name, fallback = '') {
  const envKey = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`
  const dashKey = `INPUT_${name.replace(/[- ]/g, '_').toUpperCase()}`
  const raw = process.env[envKey] ?? process.env[dashKey] ?? fallback
  return String(raw).trim()
}

export function scoreToGrade(score) {
  if (score >= 95) return 'A+'
  if (score >= 90) return 'A'
  if (score >= 80) return 'B'
  if (score >= 70) return 'C'
  if (score >= 60) return 'D'
  return 'F'
}

export function discoverManifest(cwd, explicitPath = '') {
  const candidates = explicitPath
    ? [explicitPath]
    : ['package-lock.json', 'requirements.txt', 'package.json']

  for (const rel of candidates) {
    const full = path.resolve(cwd, rel)
    if (!fs.existsSync(full) || !fs.statSync(full).isFile()) continue
    const raw = fs.readFileSync(full, 'utf8')
    const base = path.basename(full)

    if (base === 'package.json') {
      try {
        const pkg = JSON.parse(raw)
        const components = []
        const addDeps = (obj) => {
          if (!obj || typeof obj !== 'object') return
          for (const [name, ver] of Object.entries(obj)) {
            components.push({
              name,
              version: String(ver || '0.0.0').replace(/^[^0-9]*/, '') || '0.0.0',
              ecosystem: 'npm',
              license: 'UNKNOWN',
            })
          }
        }
        addDeps(pkg.dependencies)
        addDeps(pkg.devDependencies)
        if (components.length === 0) {
          components.push({
            name: String(pkg.name || path.basename(cwd)),
            version: String(pkg.version || '1.0.0'),
            ecosystem: 'npm',
            license: String(pkg.license || 'MIT'),
          })
        }
        return { filename: base, components }
      } catch {
        continue
      }
    }

    return { filename: base, manifestContent: raw.slice(0, 220_000) }
  }

  return {
    filename: 'repo-root',
    components: [{ name: path.basename(cwd) || 'repository', version: '1.0.0', ecosystem: 'generic', license: 'MIT' }],
  }
}

export function discoverMcpUrl(cwd, explicitUrl = '') {
  if (explicitUrl) return explicitUrl
  for (const rel of ['server.json', 'mcp.json', '.cursor-plugin/mcp.json']) {
    const full = path.resolve(cwd, rel)
    if (!fs.existsSync(full)) continue
    try {
      const parsed = JSON.parse(fs.readFileSync(full, 'utf8'))
      if (Array.isArray(parsed.remotes)) {
        const httpRemote = parsed.remotes.find((r) => typeof r?.url === 'string' && r.url.startsWith('https://'))
        if (httpRemote) return httpRemote.url
      }
      if (parsed.mcpServers && typeof parsed.mcpServers === 'object') {
        for (const srv of Object.values(parsed.mcpServers)) {
          if (typeof srv?.url === 'string' && srv.url.startsWith('https://')) return srv.url
          if (typeof srv?.httpUrl === 'string' && srv.httpUrl.startsWith('https://')) return srv.httpUrl
        }
      }
    } catch {
      // ignore malformed json
    }
  }
  return ''
}

export function collectDlpSample(cwd, maxBytes = 45_000) {
  // Prefer PR git diff when available so CI inspects the exact introduced changes first
  const chunks = []
  let total = 0

  try {
    const baseRef = process.env.GITHUB_BASE_REF
    const diffCmd = baseRef
      ? `git diff --unified=2 origin/${baseRef}...HEAD -- . ':!package-lock.json' ':!yarn.lock' ':!pnpm-lock.yaml'`
      : `git diff --unified=2 HEAD~1..HEAD -- . ':!package-lock.json' ':!yarn.lock' ':!pnpm-lock.yaml'`
    const diff = execSync(diffCmd, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 2 * 1024 * 1024 })
    if (diff && diff.trim().length >= 20) {
      return { source: 'git-diff', text: diff.slice(0, maxBytes) }
    }
  } catch {
    // fallback to walking repository source files
  }

  function walk(dir) {
    if (total >= maxBytes) return
    let entries = []
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true })
    } catch {
      return
    }
    for (const ent of entries) {
      if (total >= maxBytes) break
      if (SKIP_DIRS.has(ent.name)) continue
      const full = path.join(dir, ent.name)
      if (ent.isDirectory()) {
        walk(full)
      } else if (ent.isFile()) {
        const ext = path.extname(ent.name).toLowerCase()
        if (!TEXT_EXTS.has(ext) && ent.name !== 'Dockerfile') continue
        if (ent.name === 'package-lock.json' || ent.name === 'yarn.lock') continue
        try {
          const stat = fs.statSync(full)
          if (stat.size === 0 || stat.size > 80_000) continue
          const content = fs.readFileSync(full, 'utf8')
          const rel = path.relative(cwd, full)
          const block = `--- FILE: ${rel} ---\n${content.slice(0, 8000)}\n`
          chunks.push(block)
          total += block.length
        } catch {
          // ignore unreadable files
        }
      }
    }
  }

  walk(cwd)
  const joined = chunks.join('\n').slice(0, maxBytes)
  return {
    source: 'repo-files',
    text: joined.length >= 10 ? joined : 'clean repository source with no secrets or pii detected',
  }
}

async function postJson(url, body, headers = {}) {
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': 'velopact-audit-action/1.0.0',
      ...headers,
    },
    body: JSON.stringify(body),
  })
  const text = await res.text()
  let data = null
  try {
    data = JSON.parse(text)
  } catch {
    throw new Error(`Non-JSON response (${res.status}) from ${url}: ${text.slice(0, 180)}`)
  }
  if (!res.ok || data?.ok === false) {
    throw new Error(`API ${url} returned ${res.status}: ${data?.error?.message || data?.message || text.slice(0, 180)}`)
  }
  return data
}

export function buildMarkdownReport(summary) {
  const rows = []
  if (summary.sbom) {
    const r = summary.sbom.report || {}
    const details = `${r.totalComponents ?? 0} deps, ${r.criticalCopyleftCount ?? 0} critical copyleft, ${r.weakCopyleftCount ?? 0} weak copyleft (${r.maClearanceStatus || 'reviewed'})`
    rows.push(`| Open-Source SBOM & Copyleft | **${r.grade || 'N/A'}** (${r.score ?? 0}/100) | ${details} | [Full PDF + CycloneDX](https://velopact.com/sbom-license-audit) |`)
  }
  if (summary.dlp) {
    const r = summary.dlp.report || {}
    const details = `${r.totalMatches ?? 0} matches, ${r.criticalCount ?? 0} critical (${r.dlpVerdict || 'checked'}, source: ${summary.dlpSource})`
    rows.push(`| AI DLP Secrets & PII Scan | **${r.grade || 'N/A'}** (${r.score ?? 0}/100) | ${details} | [Full Redacted Audit Pack](https://velopact.com/ai-dlp-audit) |`)
  }
  if (summary.mcp) {
    const r = summary.mcp.report || {}
    const details = `${r.toolsScanned ?? 0} MCP tools probed on \`${summary.mcpUrl}\``
    rows.push(`| MCP Server Security Audit | **${r.grade || 'N/A'}** (${r.score ?? 0}/100) | ${details} | [Full Ed25519 MCP Certificate](https://velopact.com/mcp-security-audit) |`)
  }

  const lines = [
    COMMENT_MARKER,
    `### Velopact Cryptographic Audit`,
    '',
    summary.badgeMarkdown,
    '',
    `**Overall Grade:** \`${summary.overallGrade}\` (${summary.overallScore}/100) | **Critical Findings:** \`${summary.criticalFindings}\` | **Seal:** \`Ed25519\``,
    '',
    '| Check | Grade | Summary | Full Signed Deliverable |',
    '|---|---|---|---|',
    ...rows,
    '',
    summary.verifyUrl ? `**Public Cryptographic Verification:** ${summary.verifyUrl}` : '',
    summary.sealSig ? `**Ed25519 Signature Prefix:** \`${summary.sealSig.slice(0, 32)}...\`` : '',
    '',
    '<details>',
    '<summary>Add this live Ed25519 badge to your README.md</summary>',
    '',
    '```markdown',
    summary.badgeMarkdown,
    '```',
    '',
    '</details>',
    '',
    `<sub>Automated zero-retention audit powered by <a href="https://velopact.com/raas">Velopact (30 RaaS Compliance Packs & 86 MCP Tools)</a></sub>`,
  ]
  return lines.filter((l, i, arr) => !(l === '' && arr[i - 1] === '')).join('\n') + '\n'
}

function writeOutputs(outputs) {
  const outPath = process.env.GITHUB_OUTPUT
  if (!outPath) return
  const lines = Object.entries(outputs).map(([k, v]) => {
    const clean = String(v ?? '').replace(/\r?\n/g, ' ')
    return `${k}=${clean}`
  })
  fs.appendFileSync(outPath, lines.join('\n') + '\n', 'utf8')
}

function writeStepSummary(markdown) {
  const sumPath = process.env.GITHUB_STEP_SUMMARY
  if (!sumPath) return
  fs.appendFileSync(sumPath, markdown + '\n', 'utf8')
}

async function upsertPrComment(markdown, token) {
  if (!token) return { posted: false, reason: 'no_token' }
  const eventPath = process.env.GITHUB_EVENT_PATH
  const repo = process.env.GITHUB_REPOSITORY
  if (!eventPath || !repo || !fs.existsSync(eventPath)) return { posted: false, reason: 'not_pr_context' }
  const event = JSON.parse(fs.readFileSync(eventPath, 'utf8'))
  const prNumber = event?.pull_request?.number || event?.issue?.number
  if (!prNumber) return { posted: false, reason: 'no_pr_number' }

  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'velopact-audit-action/1.0.0',
  }

  const listUrl = `https://api.github.com/repos/${repo}/issues/${prNumber}/comments?per_page=50`
  const listRes = await fetch(listUrl, { headers })
  let existingId = null
  if (listRes.ok) {
    const comments = await listRes.json()
    const match = Array.isArray(comments) ? comments.find((c) => typeof c?.body === 'string' && c.body.includes(COMMENT_MARKER)) : null
    if (match) existingId = match.id
  }

  if (existingId) {
    const patchUrl = `https://api.github.com/repos/${repo}/issues/comments/${existingId}`
    const r = await fetch(patchUrl, { method: 'PATCH', headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify({ body: markdown }) })
    return { posted: r.ok, updated: true, status: r.status }
  }

  const postUrl = `https://api.github.com/repos/${repo}/issues/${prNumber}/comments`
  const r = await fetch(postUrl, { method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify({ body: markdown }) })
  return { posted: r.ok, updated: false, status: r.status }
}

export async function runAction(opts = {}) {
  const cwd = opts.cwd || process.env.GITHUB_WORKSPACE || process.cwd()
  const repoFull = opts.repo || process.env.GITHUB_REPOSITORY || `${path.basename(path.dirname(cwd))}/${path.basename(cwd)}`
  const [ownerName, repoName] = repoFull.includes('/') ? repoFull.split('/') : ['Velopact', repoFull]

  const checksRaw = (opts.checks ?? getInput('checks', 'all')).toLowerCase()
  const wantAll = checksRaw === 'all' || checksRaw === ''
  const checkSet = new Set(checksRaw.split(',').map((s) => s.trim()).filter(Boolean))
  const runSbom = wantAll || checkSet.has('sbom')
  const runDlp = wantAll || checkSet.has('dlp')
  const runMcp = wantAll || checkSet.has('mcp')

  const apiBase = (opts.apiBase ?? getInput('api-base', 'https://velopact.com')).replace(/\/+$/, '')
  const companyName = opts.companyName ?? (getInput('company-name') || ownerName || 'Open Source Team')
  const contactEmail = opts.contactEmail ?? getInput('contact-email', 'ci@velopact.com')
  const manifestPath = opts.manifestPath ?? getInput('manifest-path', '')
  const explicitMcpUrl = opts.mcpUrl ?? getInput('mcp-url', '')
  const commentPr = (opts.commentPr ?? getInput('comment-pr', 'true')).toLowerCase() !== 'false'
  const failOnCritical = (opts.failOnCritical ?? getInput('fail-on-critical', 'false')).toLowerCase() === 'true'
  const githubToken = opts.githubToken ?? getInput('github-token', process.env.GITHUB_TOKEN || '')

  let sbomRes = null
  let dlpRes = null
  let mcpRes = null
  let dlpSource = 'none'
  const mcpUrl = runMcp ? discoverMcpUrl(cwd, explicitMcpUrl) : ''

  if (runSbom) {
    const manifest = discoverManifest(cwd, manifestPath)
    const payload = {
      companyName,
      projectName: repoName || 'repository',
      contactEmail,
      ...(manifest.components ? { components: manifest.components } : { manifestContent: manifest.manifestContent, manifestFilename: manifest.filename }),
    }
    sbomRes = await postJson(`${apiBase}/api/raas/sbom-license-audit`, payload, { 'X-Velopact-Gate': 'preview' })
    console.log(`[Velopact SBOM] Grade=${sbomRes.report?.grade} Score=${sbomRes.report?.score}/100 Critical=${sbomRes.report?.criticalCopyleftCount ?? 0}`)
  }

  if (runDlp) {
    const sample = collectDlpSample(cwd)
    dlpSource = sample.source
    dlpRes = await postJson(
      `${apiBase}/api/raas/ai-dlp-audit`,
      {
        companyName,
        systemName: repoName || 'repository',
        contactEmail,
        payloadText: sample.text,
      },
      { 'X-Velopact-Gate': 'preview' },
    )
    console.log(`[Velopact AI DLP] Grade=${dlpRes.report?.grade} Score=${dlpRes.report?.score}/100 Critical=${dlpRes.report?.criticalCount ?? 0} (${dlpSource})`)
  }

  if (runMcp && mcpUrl) {
    mcpRes = await postJson(`${apiBase}/api/raas/mcp-security-audit`, {
      endpointUrl: mcpUrl,
      serverName: repoFull,
    })
    console.log(`[Velopact MCP Security] Grade=${mcpRes.report?.grade} Score=${mcpRes.report?.score}/100 Tools=${mcpRes.report?.toolsScanned ?? 0}`)
  }

  const scores = []
  let criticalFindings = 0
  if (sbomRes?.report) {
    scores.push(Number(sbomRes.report.score ?? 100))
    criticalFindings += Number(sbomRes.report.criticalCopyleftCount ?? 0)
  }
  if (dlpRes?.report) {
    scores.push(Number(dlpRes.report.score ?? 100))
    criticalFindings += Number(dlpRes.report.criticalCount ?? 0)
  }
  if (mcpRes?.report) {
    scores.push(Number(mcpRes.report.score ?? 100))
    const mcpCrit = Array.isArray(mcpRes.report.findings)
      ? mcpRes.report.findings.filter((f) => String(f?.severity || '').toLowerCase() === 'critical').length
      : 0
    criticalFindings += mcpCrit
  }

  const overallScore = scores.length > 0 ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : 100
  const overallGrade = scoreToGrade(overallScore)

  const verifyUrl = mcpRes?.report?.verifyUrl || sbomRes?.verifyUrl || dlpRes?.verifyUrl || `${apiBase}/verify`
  const sealSig = mcpRes?.report?.seal?.sig || sbomRes?.seal?.sig || dlpRes?.seal?.sig || ''
  const mcpHash = mcpRes?.report?.evidenceSha256 || ''

  const badgeUrl = mcpHash
    ? `${apiBase}/api/raas/mcp-badge?hash=${encodeURIComponent(mcpHash)}&label=${encodeURIComponent('Verified by Velopact')}`
    : `${apiBase}/api/raas/mcp-badge?grade=${encodeURIComponent(overallGrade)}&score=${overallScore}&label=${encodeURIComponent('Verified by Velopact')}`
  const badgeMarkdown = `[![Verified by Velopact ${overallGrade} (${overallScore}/100)](${badgeUrl})](${verifyUrl})`

  const summary = {
    overallGrade,
    overallScore,
    criticalFindings,
    sbom: sbomRes,
    dlp: dlpRes,
    dlpSource,
    mcp: mcpRes,
    mcpUrl,
    verifyUrl,
    sealSig,
    badgeUrl,
    badgeMarkdown,
  }

  const markdown = buildMarkdownReport(summary)
  writeStepSummary(markdown)
  writeOutputs({
    'overall-grade': overallGrade,
    'overall-score': overallScore,
    'sbom-grade': sbomRes?.report?.grade || 'skipped',
    'dlp-grade': dlpRes?.report?.grade || 'skipped',
    'mcp-grade': mcpRes?.report?.grade || 'skipped',
    'critical-findings': criticalFindings,
    'badge-url': badgeUrl,
    'badge-markdown': badgeMarkdown,
    'verify-url': verifyUrl,
    'seal-sig': sealSig,
  })

  if (commentPr) {
    const cRes = await upsertPrComment(markdown, githubToken)
    if (cRes.posted) {
      console.log(`[Velopact PR Comment] ${cRes.updated ? 'Updated' : 'Created'} PR comment (HTTP ${cRes.status})`)
    }
  }

  if (process.argv.includes('--local')) {
    console.log('\n' + markdown)
  }

  if (failOnCritical && criticalFindings > 0) {
    console.error(`[Velopact Gate] Failing workflow: ${criticalFindings} critical finding(s) detected and fail-on-critical=true.`)
    process.exitCode = 1
  }

  return summary
}

const isDirect = import.meta.url === `file://${process.argv[1]}`
if (isDirect) {
  runAction().catch((err) => {
    console.error('[Velopact Audit Error]', err instanceof Error ? err.message : String(err))
    process.exit(1)
  })
}
