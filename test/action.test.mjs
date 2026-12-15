import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  buildMarkdownReport,
  collectDlpSample,
  discoverManifest,
  discoverMcpUrl,
  scoreToGrade,
} from '../dist/index.mjs'

test('scoreToGrade maps scores deterministically', () => {
  assert.equal(scoreToGrade(100), 'A+')
  assert.equal(scoreToGrade(92), 'A')
  assert.equal(scoreToGrade(84), 'B')
  assert.equal(scoreToGrade(72), 'C')
  assert.equal(scoreToGrade(65), 'D')
  assert.equal(scoreToGrade(40), 'F')
})

test('discoverManifest parses package.json cleanly with zero deps fallback', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vp-act-'))
  try {
    fs.writeFileSync(path.join(tmp, 'package.json'), JSON.stringify({ name: 'demo-app', version: '1.2.3', license: 'MIT' }))
    const res = discoverManifest(tmp)
    assert.equal(res.filename, 'package.json')
    assert.equal(res.components.length, 1)
    assert.equal(res.components[0].name, 'demo-app')
    assert.equal(res.components[0].license, 'MIT')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('discoverMcpUrl detects https remotes from server.json', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vp-mcp-'))
  try {
    fs.writeFileSync(
      path.join(tmp, 'server.json'),
      JSON.stringify({ remotes: [{ type: 'streamable-http', url: 'https://velopact.com/mcp' }] }),
    )
    assert.equal(discoverMcpUrl(tmp), 'https://velopact.com/mcp')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('collectDlpSample reads repository source files', () => {
  const sample = collectDlpSample(process.cwd())
  assert.ok(sample.text.length >= 10)
})

test('buildMarkdownReport renders badge, table, and idempotent marker', () => {
  const md = buildMarkdownReport({
    overallGrade: 'A+',
    overallScore: 98,
    criticalFindings: 0,
    sbom: { report: { grade: 'A+', score: 100, totalComponents: 12, criticalCopyleftCount: 0, weakCopyleftCount: 0, maClearanceStatus: 'CLEAR' } },
    dlp: { report: { grade: 'A+', score: 100, totalMatches: 0, criticalCount: 0, dlpVerdict: 'CLEAN' } },
    dlpSource: 'git-diff',
    mcp: { report: { grade: 'A+', score: 95, toolsScanned: 11 } },
    mcpUrl: 'https://velopact.com/mcp',
    verifyUrl: 'https://velopact.com/verify',
    sealSig: 'abcdef1234567890abcdef1234567890abcdef',
    badgeUrl: 'https://velopact.com/api/raas/mcp-badge?grade=A%2B&score=98',
    badgeMarkdown: '[![Verified by Velopact A+ (98/100)](https://velopact.com/api/raas/mcp-badge?grade=A%2B&score=98)](https://velopact.com/verify)',
  })
  assert.ok(md.includes('<!-- velopact-audit-action -->'))
  assert.ok(md.includes('Verified by Velopact'))
  assert.ok(md.includes('Open-Source SBOM & Copyleft'))
  assert.ok(md.includes('AI DLP Secrets & PII Scan'))
  assert.ok(md.includes('MCP Server Security Audit'))
})
