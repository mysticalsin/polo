import { describe, expect, it } from 'vitest';
import {
  formatMicros,
  parseDecimalToMicros,
  sumMicros,
  toBigIntMicros,
  weightedMicros,
} from '../lib/micros';

describe('64-bit BigInt monetary micros utilities', () => {
  it('parses decimal strings into exact BigInt micros with half-up rounding at 7th decimal', () => {
    expect(parseDecimalToMicros('0')).toBe(0n);
    expect(parseDecimalToMicros('2450000.50')).toBe(2_450_000_500_000n);
    expect(parseDecimalToMicros('-125.000001')).toBe(-125_000_001n);
    expect(parseDecimalToMicros('1.0000005')).toBe(1_000_001n);
    expect(() => parseDecimalToMicros('abc')).toThrow(RangeError);
  });

  it('sums extreme 64-bit micros above Number.MAX_SAFE_INTEGER with zero drift', () => {
    const a = '9007199254740993'; // 2^53 + 1
    const b = '1000000000000000';
    expect(sumMicros([a, b])).toBe(10_007_199_254_740_993n);
    expect(toBigIntMicros(null)).toBe(0n);
    expect(() => toBigIntMicros('12.34')).toThrow(RangeError);
  });

  it('computes probability-weighted micros in integer basis points', () => {
    // 2,000,000 EUR at 65% probability = 1,300,000 EUR exactly
    expect(weightedMicros('2000000000000', 65)).toBe(1_300_000_000_000n);
    expect(weightedMicros('1000000000', 0)).toBe(0n);
    expect(weightedMicros('1000000000', 100)).toBe(1_000_000_000n);
  });

  it('formats standard and extreme 64-bit micros accurately across currencies', () => {
    const eur = formatMicros('2450000000000', { currency: 'EUR', locale: 'en-US' });
    expect(eur).toContain('2,450,000');
    expect(eur).toContain('€');

    const usdCents = formatMicros('123456750000', {
      currency: 'USD',
      locale: 'en-US',
      maximumFractionDigits: 2,
    });
    expect(usdCents).toBe('$123,456.75');

    // Extreme 64-bit value (> 9 trillion units) formatted without float precision loss
    const huge = formatMicros('9223372036854000000', { currency: 'USD', locale: 'en-US' });
    expect(huge).toContain('9,223,372,036,854');
  });
});
