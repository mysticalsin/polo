#!/usr/bin/env node
/**
 * Phase Three apples-to-apples Node.js reference benchmark for polo-engine comparison.
 *
 * Imports the actual TypeScript modules directly from this repository using Node 22
 * native TypeScript execution:
 *   - apps/worker/src/agent/evidence.ts (`scoreEvidence`, `toConfidenceBps`)
 *   - packages/shared/src/crypto/pii-field-cipher.ts (`encryptPiiField`, `decryptPiiField`)
 * Plus verbatim ports of `normalizeClaim`/`valueHashFor` from `apps/worker/src/agent/facts.ts`
 * and an apples-to-apples JS sliding-window chunker + 7-category PII scanner/redactor.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../../../..');

const BENCH_KEY_HEX = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
process.env.PII_ENCRYPTION_MASTER_KEY = BENCH_KEY_HEX;

const { scoreEvidence, toConfidenceBps } = await import(
  path.join(REPO_ROOT, 'apps/worker/src/agent/evidence.ts')
);
const { encryptPiiField, decryptPiiField } = await import(
  path.join(REPO_ROOT, 'packages/shared/src/crypto/pii-field-cipher.ts')
);

const EVIDENCE_ITERS = 50_000;
const CRYPTO_ITERS = 25_000;
const CHUNK_PII_ITERS = 5_000;

function readProcStatusKb(field) {
  try {
    const content = readFileSync('/proc/self/status', 'utf8');
    for (const line of content.split('\n')) {
      if (line.startsWith(field)) {
        const val = line.slice(field.length).trim().split(/\s+/)[0];
        return Number.parseInt(val, 10) || 0;
      }
    }
  } catch {
    return Math.round(process.memoryUsage().rss / 1024);
  }
  return 0;
}

// Verbatim from apps/worker/src/agent/facts.ts:57-69
function normalizeClaim(value) {
  return value
    .normalize('NFKC')
    .toLocaleLowerCase('en')
    .replace(/[\p{P}\p{S}]/gu, ' ')
    .replace(/\s+/gu, ' ')
    .trim();
}

function valueHashFor(claim) {
  return createHash('sha256').update(normalizeClaim(claim), 'utf8').digest('hex');
}

function build10kbRfpDocument() {
  const baseBlock =
    'Section 4.2 Data Protection & Hosting Obligations. ' +
    'The Supplier shall process all personal data exclusively within EU/EEA sovereign data centers certified under ISO/IEC 27001:2022 and SOC 2 Type II. ' +
    'Sub-processors require thirty (30) days prior written consent from the Contracting Authority. ' +
    'Security incidents must be reported to security.desk@enterprise-client.eu or by telephone at +33 1 42 68 53 00 within 24 hours of confirmation.\n\n' +
    'Section 4.3 Billing & Compliance Attestations. ' +
    'Invoices shall reference contract Polo-2026-EU-09 and settle via SEPA transfer to IBAN FR7630006000011234567890189 within 30 calendar days. ' +
    'Do not embed live bearer tokens such as eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImJpZC1tYW5hZ2VyIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk ' +
    'or API credentials like sk-proj-abcd1234efgh5678ijkl9012, AKIAIOSFODNN7EXAMPLE, ghp_1234567890abcdefghijklmnopQRSTUV, or xoxb-1234567890-abcdef123456 in appendices.\n\n' +
    'Section 4.4 Service Level Agreement & Audit Trail. ' +
    'Availability must remain at or above 99.95% measured monthly with RPO <= 15 minutes and RTO <= 2 hours. ' +
    'All AI-assisted compliance proposals must maintain immutable audit trails, verifiable page citations, and explicit human acceptance before submission.\n\n';

  let doc = '';
  let section = 1;
  while (Buffer.byteLength(doc, 'utf8') < 10_240) {
    doc += `--- Appendix Batch ${section} ---\n` + baseBlock;
    section += 1;
  }
  return doc;
}

// Apples-to-apples sliding-window sentence/paragraph chunker matching src/chunker.rs
function chunkTextJs(text, maxChars = 1800, overlapChars = 200) {
  const normalized = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const rawParagraphs = normalized.split(/\n\n+/);
  const segments = [];
  let cursor = 0;

  for (const para of rawParagraphs) {
    const trimmedPara = para.trim();
    if (!trimmedPara) continue;
    const sentences = trimmedPara.split(/(?<=[.!?])\s+/);
    for (const s of sentences) {
      const seg = s.trim();
      if (!seg) continue;
      const start = normalized.indexOf(seg, cursor);
      const end = start >= 0 ? start + seg.length : cursor + seg.length;
      cursor = end;
      if (seg.length <= maxChars) {
        segments.push({ text: seg, start, end });
      } else {
        for (let off = 0; off < seg.length; off += maxChars) {
          const piece = seg.slice(off, off + maxChars);
          segments.push({ text: piece, start: start + off, end: start + off + piece.length });
        }
      }
    }
  }

  const chunks = [];
  let startIdx = 0;
  while (startIdx < segments.length) {
    const winStart = segments[startIdx].start;
    let endIdx = startIdx;
    while (endIdx + 1 < segments.length && segments[endIdx + 1].end - winStart <= maxChars) {
      endIdx += 1;
    }
    const slice = normalized.slice(segments[startIdx].start, segments[endIdx].end).trim();
    const contentHash = createHash('sha256').update(slice, 'utf8').digest('hex');
    chunks.push({
      chunkIndex: chunks.length,
      text: slice,
      contentHash,
    });
    if (endIdx + 1 >= segments.length) break;

    let nextStart = endIdx + 1;
    const targetOverlapStart = Math.max(0, segments[endIdx].end - overlapChars);
    let cand = endIdx;
    while (cand > startIdx && segments[cand].start >= targetOverlapStart) {
      nextStart = cand;
      cand -= 1;
    }
    if (nextStart <= startIdx) nextStart = endIdx + 1;
    startIdx = nextStart;
  }
  return chunks;
}

const PII_RULES = [
  {
    kind: 'jwt',
    tag: '[REDACTED:JWT]',
    priority: 100,
    re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    kind: 'api_key',
    tag: '[REDACTED:API_KEY]',
    priority: 95,
    re: /(?:\bsk-[A-Za-z0-9_-]{16,}\b|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b)/g,
  },
  {
    kind: 'email',
    tag: '[REDACTED:EMAIL]',
    priority: 90,
    re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    kind: 'iban',
    tag: '[REDACTED:IBAN]',
    priority: 85,
    re: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/g,
  },
  {
    kind: 'credit_card',
    tag: '[REDACTED:CREDIT_CARD]',
    priority: 80,
    re: /\b(?:\d[ -]?){13,19}\b/g,
  },
  {
    kind: 'french_nir',
    tag: '[REDACTED:FRENCH_NIR]',
    priority: 75,
    re: /\b[12]\d{2}(?:0[1-9]|1[0-2]|20)\d{8}(?:\d{2})?\b/g,
  },
  {
    kind: 'phone',
    tag: '[REDACTED:PHONE]',
    priority: 70,
    re: /(?:\+[1-9]\d{0,2}[\s.\-]?(?:\(\d{1,4}\)[\s.\-]?)?(?:\d[\s.\-]?){7,13}\d|\b(?:\(\d{3}\)[\s.\-]?\d{3}[\s.\-]?\d{4}|\d{3}[\s.\-]\d{3}[\s.\-]\d{4})\b)/g,
  },
];

function isPlausibleIban(s) {
  const compact = s.replace(/ /g, '');
  if (compact.length < 15 || compact.length > 34) return false;
  let digits = 0;
  for (let i = 0; i < compact.length; i++) {
    const c = compact.charCodeAt(i);
    if (c >= 48 && c <= 57) digits++;
  }
  return digits >= 6;
}

function passesLuhn(s) {
  const digits = [];
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 48 && c <= 57) digits.push(c - 48);
  }
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits[i];
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

function scanPiiJs(text) {
  const candidates = [];
  for (const rule of PII_RULES) {
    rule.re.lastIndex = 0;
    let m;
    while ((m = rule.re.exec(text)) !== null) {
      const val = m[0];
      if (rule.kind === 'iban' && !isPlausibleIban(val)) continue;
      if (rule.kind === 'credit_card' && !passesLuhn(val)) continue;
      candidates.push({
        start: m.index,
        end: m.index + val.length,
        priority: rule.priority,
        kind: rule.kind,
        tag: rule.tag,
      });
    }
  }

  candidates.sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const accepted = [];
  for (const cand of candidates) {
    let overlaps = false;
    for (const ex of accepted) {
      if (cand.start < ex.end && cand.end > ex.start) {
        overlaps = true;
        break;
      }
    }
    if (!overlaps) accepted.push(cand);
  }
  accepted.sort((a, b) => a.start - b.start);

  const countsByType = {};
  const findings = [];
  for (const span of accepted) {
    countsByType[span.kind] = (countsByType[span.kind] ?? 0) + 1;
    const ctxStart = Math.max(0, span.start - 20);
    const ctxEnd = Math.min(text.length, span.end + 20);
    findings.push({
      kind: span.kind,
      byteStart: span.start,
      byteEnd: span.end,
      snippet: `...${text.slice(ctxStart, span.start)}${span.tag}${text.slice(span.end, ctxEnd)}...`,
    });
  }

  let out = '';
  let cursor = 0;
  for (const span of accepted) {
    out += text.slice(cursor, span.start) + span.tag;
    cursor = span.end;
  }
  out += text.slice(cursor);

  return { totalFindings: accepted.length, countsByType, findings, redactedText: out };
}

const startupRssKb = readProcStatusKb('VmRSS:');

// ─── Workload 1: 50,000 ADR-0004 Noisy-OR scorings + claim normalizations ──
const evidenceFixtures = [
  [
    [{ kind: 'rfp.stated-in-document', detail: 'RFP §4.2 page 12' }],
    'Yes. We process all personal data within the EU/EEA.',
  ],
  [
    [{ kind: 'library.delivered-project', detail: 'Project Helios 2025' }],
    'We “process” data in the ＥＵ/EEA — ISO 27001 certified!',
  ],
  [
    [
      { kind: 'proposal.prior-submission', detail: 'Prior bid Q3' },
      { kind: 'compliance.certificate-on-file', detail: 'SOC2 Type II' },
    ],
    '≥ 99.95% SLA guaranteed under AWS eu-west-1 multi-AZ.',
  ],
  [
    [
      { kind: 'rfp.stated-in-document', detail: 'RFP base clause' },
      { kind: 'library.delivered-project', detail: 'Bank Alpha' },
      { kind: 'crm.client-correspondence', detail: 'CISO email confirmation' },
    ],
    'Co-operate with regulatory audits within 5 business days.',
  ],
  [
    [
      { kind: 'web.cited-claim', detail: 'Public docs 1' },
      { kind: 'web.cited-claim', detail: 'Public docs 2' },
      { kind: 'web.cited-claim', detail: 'Public docs 3' },
    ],
    'Encryption at rest uses AES-256-GCM with per-tenant HKDF keys.',
  ],
  [
    [
      { kind: 'web.cited-claim', detail: 'Vendor blog' },
      { kind: 'competitor.insight', detail: 'Gartner report' },
    ],
    'Zero-downtime rolling upgrades across EU regions.',
  ],
  [
    [
      { kind: 'similar-requirement-only', detail: 'UK residency answer' },
      { kind: 'similar-requirement-only', detail: 'CH residency answer' },
    ],
    'Sub-processor list updated with 30 days advance notice.',
  ],
  [
    [{ kind: 'similar-requirement-only', detail: 'Adjacent scope' }],
    'Dedicated single-tenant VPC deployment option available.',
  ],
  [
    [
      { kind: 'rfp.stated-in-document', detail: 'RFP §4.2 EU-only' },
      { kind: 'contradiction', detail: 'Amendment 2 permits US support' },
    ],
    'Support staff operate strictly from Paris & Frankfurt offices.',
  ],
  [[], 'Empty evidence baseline claim with NFKC café naïve 100€.'],
];

// Warmup
for (const [ev, claim] of evidenceFixtures) {
  scoreEvidence(ev);
  valueHashFor(claim);
}

const t1 = performance.now();
let evChecksum = 0n;
const MASK_64 = (1n << 64n) - 1n;
for (let i = 0; i < EVIDENCE_ITERS; i++) {
  const [ev, claim] = evidenceFixtures[i % evidenceFixtures.length];
  const scored = scoreEvidence(ev);
  const hash = valueHashFor(claim);
  const hPrefix = BigInt(Number.parseInt(hash.slice(0, 8), 16));
  evChecksum = (evChecksum + BigInt(toConfidenceBps(scored.score)) + hPrefix) & MASK_64;
}
const elapsed1 = performance.now() - t1;

// ─── Workload 2: 25,000 HKDF-SHA256 + AES-256-GCM PII encrypt/decrypt ─────
const orgIds = [
  '11111111-1111-1111-1111-111111111111',
  '22222222-2222-2222-2222-222222222222',
  '33333333-3333-3333-3333-333333333333',
  '44444444-4444-4444-4444-444444444444',
];
const piiSamples = [
  'tony.walteur@polo-presales.eu',
  '+33 6 12 34 56 78',
  'procurement.lead@global-bank.co.uk',
  '+49 30 901820-441',
];

for (let i = 0; i < 16; i++) {
  const ct = encryptPiiField(piiSamples[i % 4], orgIds[i % 4]);
  const pt = decryptPiiField(ct, orgIds[i % 4], i % 2 === 0 ? 'email' : 'phone');
  if (pt !== piiSamples[i % 4]) throw new Error('crypto warmup mismatch');
}

const t2 = performance.now();
let cryptoChecksum = 0n;
for (let i = 0; i < CRYPTO_ITERS; i++) {
  const org = orgIds[i % orgIds.length];
  const sample = piiSamples[i % piiSamples.length];
  const ct = encryptPiiField(sample, org);
  const pt = decryptPiiField(ct, org, i % 2 === 0 ? 'email' : 'phone');
  cryptoChecksum = (cryptoChecksum + BigInt(pt.length + ct.length)) & MASK_64;
}
const elapsed2 = performance.now() - t2;

// ─── Workload 3: 5,000 × 10 KB RFP document chunking + PII scans ─────────
const rfpDoc = build10kbRfpDocument();
const warmupChunks = chunkTextJs(rfpDoc, 1800, 200);
const warmupScan = scanPiiJs(rfpDoc);

const t3 = performance.now();
let chunkChecksum = 0n;
let totalChunksEmitted = 0;
let totalPiiFindings = 0;
for (let i = 0; i < CHUNK_PII_ITERS; i++) {
  const chunks = chunkTextJs(rfpDoc, 1800, 200);
  const scan = scanPiiJs(rfpDoc);
  totalChunksEmitted += chunks.length;
  totalPiiFindings += scan.totalFindings;
  const firstHashByte = chunks.length > 0 ? chunks[0].contentHash.charCodeAt(0) : 0;
  chunkChecksum =
    (chunkChecksum +
      BigInt(chunks.length + scan.totalFindings + firstHashByte + scan.redactedText.length)) &
    MASK_64;
}
const elapsed3 = performance.now() - t3;

const peakRssKb = readProcStatusKb('VmHWM:');
const currentRssKb = readProcStatusKb('VmRSS:');

const result = {
  runtime: `nodejs-${process.version}`,
  evidence_scoring_and_claim_hash: {
    iterations: EVIDENCE_ITERS,
    elapsed_ms: elapsed1,
    ops_per_sec: EVIDENCE_ITERS / (elapsed1 / 1000),
    us_per_op: (elapsed1 * 1000) / EVIDENCE_ITERS,
    checksum: Number(evChecksum),
    extra: {},
  },
  pii_hkdf_aes_gcm_roundtrip: {
    iterations: CRYPTO_ITERS,
    elapsed_ms: elapsed2,
    ops_per_sec: CRYPTO_ITERS / (elapsed2 / 1000),
    us_per_op: (elapsed2 * 1000) / CRYPTO_ITERS,
    checksum: Number(cryptoChecksum),
    extra: {},
  },
  rfp_chunking_and_pii_scan_10kb: {
    iterations: CHUNK_PII_ITERS,
    elapsed_ms: elapsed3,
    ops_per_sec: CHUNK_PII_ITERS / (elapsed3 / 1000),
    us_per_op: (elapsed3 * 1000) / CHUNK_PII_ITERS,
    checksum: Number(chunkChecksum),
    extra: {
      doc_bytes: Buffer.byteLength(rfpDoc, 'utf8'),
      chunks_per_doc: warmupChunks.length,
      pii_findings_per_doc: warmupScan.totalFindings,
      total_chunks_emitted: totalChunksEmitted,
      total_pii_findings: totalPiiFindings,
    },
  },
  memory: {
    startup_rss_kb: startupRssKb,
    peak_rss_kb: peakRssKb,
    current_rss_kb: currentRssKb,
    startup_rss_mb: startupRssKb / 1024,
    peak_rss_mb: peakRssKb / 1024,
  },
};

console.log(JSON.stringify(result, null, 2));
