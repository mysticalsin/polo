/**
 * Exact 64-bit integer monetary micros arithmetic & formatting.
 * Polo stores all currency amounts in micros (integer x 1,000,000) to match
 * PostgreSQL BIGINT and Odoo `polo_core.BigIntField` without IEEE-754 drift.
 */

export const MICROS_PER_UNIT = 1_000_000n;

export type MicrosInput = bigint | string | number | null | undefined;

export function toBigIntMicros(value: MicrosInput): bigint {
  if (value === null || value === undefined || value === '') {
    return 0n;
  }
  if (typeof value === 'bigint') {
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new RangeError(`Invalid non-finite micros number: ${value}`);
    }
    return BigInt(Math.trunc(value));
  }
  const trimmed = value.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    throw new RangeError(`Invalid integer micros string: "${value}"`);
  }
  return BigInt(trimmed);
}

/**
 * Parse a decimal currency string (e.g. "125000.50") into exact BigInt micros.
 * Rejects invalid formats rather than silently truncating via floats.
 */
export function parseDecimalToMicros(input: string): bigint {
  const cleaned = input.trim().replace(/[\s,_]/g, '');
  const match = cleaned.match(/^(-)?(\d+)(?:\.(\d+))?$/);
  if (!match) {
    throw new RangeError(`Invalid currency decimal amount: "${input}"`);
  }
  const negative = match[1] === '-';
  const whole = BigInt(match[2]);
  const fracRaw = match[3] ?? '';
  const fracPadded = fracRaw.slice(0, 6).padEnd(6, '0');
  let micros = whole * MICROS_PER_UNIT + BigInt(fracPadded);
  // Half-up rounding if > 6 fractional digits provided
  if (fracRaw.length > 6 && Number(fracRaw[6]) >= 5) {
    micros += 1n;
  }
  return negative ? -micros : micros;
}

export function sumMicros(values: readonly MicrosInput[]): bigint {
  let acc = 0n;
  for (const val of values) {
    acc += toBigIntMicros(val);
  }
  return acc;
}

/**
 * Compute probability-weighted micros using exact integer basis-point arithmetic
 * (probabilityPct in 0..100, e.g. 65.5 -> 6550 bps / 10000).
 */
export function weightedMicros(value: MicrosInput, probabilityPct: number): bigint {
  const base = toBigIntMicros(value);
  const clamped = Math.max(0, Math.min(100, Number.isFinite(probabilityPct) ? probabilityPct : 0));
  const bps = BigInt(Math.round(clamped * 100));
  return (base * bps) / 10_000n;
}

export interface FormatMicrosOptions {
  currency?: string;
  locale?: string;
  compact?: boolean;
  maximumFractionDigits?: number;
}

/**
 * Format exact BigInt micros to localized currency string.
 * Splits whole units and exact 2-digit cents in BigInt space before formatting
 * so values up to 2^63-1 stay exact.
 */
export function formatMicros(
  value: MicrosInput,
  options: FormatMicrosOptions = {},
): string {
  const {
    currency = 'EUR',
    locale = 'en-US',
    compact = false,
    maximumFractionDigits = compact ? 1 : 0,
  } = options;

  const micros = toBigIntMicros(value);
  const negative = micros < 0n;
  const absMicros = negative ? -micros : micros;

  if (compact) {
    const approx = Number(absMicros) / 1_000_000;
    const formatted = new Intl.NumberFormat(locale, {
      style: 'currency',
      currency,
      notation: 'compact',
      maximumFractionDigits,
    }).format(negative ? -approx : approx);
    return formatted;
  }

  // Exact decimal conversion via integer quotient & remainder
  const whole = absMicros / MICROS_PER_UNIT;
  const remMicros = absMicros % MICROS_PER_UNIT;
  // Round to requested decimals (0..6) without floating point errors on large whole parts
  const decimals = Math.max(0, Math.min(6, maximumFractionDigits));
  const scale = 10n ** BigInt(6 - decimals);
  let scaledRem = remMicros / scale;
  const half = scale / 2n;
  if (scale > 1n && remMicros % scale >= half) {
    scaledRem += 1n;
  }
  const carryLimit = 10n ** BigInt(decimals);
  let finalWhole = whole;
  let finalFrac = scaledRem;
  if (finalFrac >= carryLimit) {
    finalWhole += 1n;
    finalFrac -= carryLimit;
  }

  // Build exact currency symbol/placement using Intl.NumberFormat.formatToParts
  const nf = new Intl.NumberFormat(locale, {
    style: 'currency',
    currency,
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  });

  // Safe numeric range (< 9e15 units) can leverage Intl directly on whole + frac
  if (finalWhole <= 9_000_000_000_000n) {
    const numeric = Number(finalWhole) + Number(finalFrac) / 10 ** decimals;
    return nf.format(negative ? -numeric : numeric);
  }

  // Extreme 64-bit values: format whole part via BigInt Intl and splice into currency pattern
  const intFmt = new Intl.NumberFormat(locale, { useGrouping: true });
  const wholeStr = intFmt.format(finalWhole);
  const fracStr = decimals > 0 ? finalFrac.toString().padStart(decimals, '0') : '';
  const sampleParts = nf.formatToParts(negative ? -1 : 1);
  return sampleParts
    .map((p) => {
      if (p.type === 'integer') return wholeStr;
      if (p.type === 'fraction') return fracStr;
      return p.value;
    })
    .join('');
}
