import { describe, expect, it } from 'vitest';
import {
  BID_CRITERIA,
  BID_TOTAL_WEIGHT,
  MIN_OVERRIDE_REASON_CHARS,
  computeBidComposite,
  scoreEvidenceKinds,
  validateOverrideRationale,
  type BidRatings,
} from '../lib/bidMath';

describe('10-Criteria Bid/No-Bid Matrix math', () => {
  it('enforces exactly 10 criteria whose weights sum strictly to 100', () => {
    expect(BID_CRITERIA).toHaveLength(10);
    const sum = BID_CRITERIA.reduce((acc, c) => acc + c.weight, 0);
    expect(sum).toBe(BID_TOTAL_WEIGHT);
    expect(sum).toBe(100);
  });

  it('computes exact boundary verdicts: <50 no_bid, 50-74 caution, >=75 bid', () => {
    const allAt = (v: number): BidRatings =>
      Object.fromEntries(BID_CRITERIA.map((c) => [c.id, v])) as BidRatings;

    // 5/5 -> 100 -> bid
    const perfect = computeBidComposite(allAt(5));
    expect(perfect.totalScore).toBe(100);
    expect(perfect.verdict).toBe('bid');
    expect(perfect.categoryScores).toEqual({
      strategic: 100,
      technical: 100,
      commercial: 100,
      risk: 100,
    });

    // 3.75/5 -> 75 -> bid threshold exact
    const goEdge = computeBidComposite(allAt(3.75));
    expect(goEdge.totalScore).toBe(75);
    expect(goEdge.verdict).toBe('bid');

    // 3.70/5 -> 74 -> caution upper edge
    const cautionHigh = computeBidComposite(allAt(3.7));
    expect(cautionHigh.totalScore).toBe(74);
    expect(cautionHigh.verdict).toBe('caution');

    // 2.5/5 -> 50 -> caution lower edge
    const cautionLow = computeBidComposite(allAt(2.5));
    expect(cautionLow.totalScore).toBe(50);
    expect(cautionLow.verdict).toBe('caution');

    // 2.4/5 -> 48 -> no_bid
    const noBid = computeBidComposite(allAt(2.4));
    expect(noBid.totalScore).toBe(48);
    expect(noBid.verdict).toBe('no_bid');
  });

  it('enforces >= 30-character override rationale whenever chosen verdict differs from computed verdict', () => {
    // No override -> valid even with empty rationale
    expect(validateOverrideRationale('bid', 'bid', '')).toEqual({
      valid: true,
      requiresRationale: false,
      remainingChars: 0,
    });

    // Override with 29 chars -> blocked
    const shortReason = 'a'.repeat(MIN_OVERRIDE_REASON_CHARS - 1);
    const shortCheck = validateOverrideRationale('no_bid', 'bid', shortReason);
    expect(shortCheck.valid).toBe(false);
    expect(shortCheck.requiresRationale).toBe(true);
    expect(shortCheck.remainingChars).toBe(1);

    // Override with 30 chars (trimmed) -> allowed
    const validReason = 'Executive strategic sponsor approved exception for Q1 entry.';
    const okCheck = validateOverrideRationale('no_bid', 'bid', validReason);
    expect(okCheck.valid).toBe(true);
    expect(okCheck.remainingChars).toBe(0);
  });

  it('enforces ADR-0004 noisy-OR ceiling (0.99) and contradiction hold (<= 0.45 POSSIBLE)', () => {
    const verified = scoreEvidenceKinds([
      'rfp.stated-in-document',
      'compliance.certificate-on-file',
    ]);
    expect(verified.score).toBe(0.99);
    expect(verified.band).toBe('VERIFIED');
    expect(verified.contradicted).toBe(false);

    // Contradiction clamps even a 0.95 primary source to 0.45 POSSIBLE (never averaged!)
    const held = scoreEvidenceKinds(['rfp.stated-in-document', 'contradiction']);
    expect(held.score).toBe(0.45);
    expect(held.band).toBe('POSSIBLE');
    expect(held.contradicted).toBe(true);

    // Weak evidence below 0.30 is refused
    const refused = scoreEvidenceKinds(['similar-requirement-only']);
    expect(refused.band).toBe('REFUSED');
  });
});
