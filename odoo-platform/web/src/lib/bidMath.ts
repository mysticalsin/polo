/**
 * Canonical 10-criteria Bid/No-Bid Matrix math (exact mirror of
 * `odoo-platform/addons/polo_bid/models/polo_bid_score.py`) +
 * ADR-0004 Noisy-OR BidFact evidence pricing constants.
 */

export type BidCriterionCategory = 'strategic' | 'technical' | 'commercial' | 'risk';

export interface BidCriterionDef {
  id:
    | 'strategic_fit'
    | 'relationship'
    | 'competitive'
    | 'tech_capability'
    | 'resource_avail'
    | 'solution_ready'
    | 'deal_size'
    | 'payment_terms'
    | 'financial_risk'
    | 'timeline_risk';
  label: string;
  category: BidCriterionCategory;
  weight: number;
  guidance: string;
}

export const BID_CRITERIA: readonly BidCriterionDef[] = [
  {
    id: 'strategic_fit',
    label: 'Strategic Fit',
    category: 'strategic',
    weight: 14,
    guidance: 'Alignment with target verticals, multi-year roadmap & reference value',
  },
  {
    id: 'relationship',
    label: 'Client Relationship',
    category: 'strategic',
    weight: 8,
    guidance: 'Executive sponsor access, incumbency & prior delivery trust',
  },
  {
    id: 'competitive',
    label: 'Competitive Landscape',
    category: 'strategic',
    weight: 12,
    guidance: 'Differentiation strength vs. known incumbent & shortlisted rivals',
  },
  {
    id: 'tech_capability',
    label: 'Technical Capability',
    category: 'technical',
    weight: 12,
    guidance: 'Architecture maturity & certified engineering expertise',
  },
  {
    id: 'resource_avail',
    label: 'Resources Available',
    category: 'technical',
    weight: 10,
    guidance: 'Staffing availability for bid response & Day-1 delivery kick-off',
  },
  {
    id: 'solution_ready',
    label: 'Solution Readiness',
    category: 'technical',
    weight: 8,
    guidance: 'Reusable accelerators, compliance certifications & proven references',
  },
  {
    id: 'deal_size',
    label: 'Deal Size & Margin',
    category: 'commercial',
    weight: 12,
    guidance: 'TCV/ARR materiality against cost of bid & target gross margin',
  },
  {
    id: 'payment_terms',
    label: 'Payment & Contract Terms',
    category: 'commercial',
    weight: 8,
    guidance: 'MSA flexibility, liability cap & milestone billing hygiene',
  },
  {
    id: 'financial_risk',
    label: 'Financial & Legal Risk',
    category: 'risk',
    weight: 10,
    guidance: 'Penalty clauses, creditworthiness, FX & SLA exposure',
  },
  {
    id: 'timeline_risk',
    label: 'Timeline Feasibility',
    category: 'risk',
    weight: 6,
    guidance: 'Adequacy of RFP submission & delivery schedule',
  },
] as const;

export const BID_TOTAL_WEIGHT = 100;
export const BID_THRESHOLD_GO = 75;
export const BID_THRESHOLD_CAUTION = 50;
export const MIN_OVERRIDE_REASON_CHARS = 30;

export type BidCriterionId = BidCriterionDef['id'];
export type BidRatings = Partial<Record<BidCriterionId, number>>;
export type BidVerdict = 'bid' | 'caution' | 'no_bid';

export interface BidCompositeResult {
  totalScore: number;
  weightedSum: number;
  totalWeight: number;
  categoryScores: Record<BidCriterionCategory, number>;
  verdict: BidVerdict;
  recommendation: 'bid' | 'proceed_with_caution' | 'no_bid';
}

export function computeBidComposite(ratings: BidRatings): BidCompositeResult {
  const catAcc: Record<BidCriterionCategory, { sum: number; weight: number }> = {
    strategic: { sum: 0, weight: 0 },
    technical: { sum: 0, weight: 0 },
    commercial: { sum: 0, weight: 0 },
    risk: { sum: 0, weight: 0 },
  };

  let weightedSum = 0;

  for (const criterion of BID_CRITERIA) {
    const raw = ratings[criterion.id] ?? 0;
    const clamped = Number.isFinite(raw) ? Math.min(5, Math.max(0, raw)) : 0;
    const normalized = (clamped / 5) * criterion.weight;
    weightedSum += normalized;
    catAcc[criterion.category].sum += normalized;
    catAcc[criterion.category].weight += criterion.weight;
  }

  const totalScore = Math.round((weightedSum / BID_TOTAL_WEIGHT) * 100);
  const categoryScores: Record<BidCriterionCategory, number> = {
    strategic: Math.round((catAcc.strategic.sum / catAcc.strategic.weight) * 100),
    technical: Math.round((catAcc.technical.sum / catAcc.technical.weight) * 100),
    commercial: Math.round((catAcc.commercial.sum / catAcc.commercial.weight) * 100),
    risk: Math.round((catAcc.risk.sum / catAcc.risk.weight) * 100),
  };

  let verdict: BidVerdict;
  let recommendation: 'bid' | 'proceed_with_caution' | 'no_bid';
  if (totalScore >= BID_THRESHOLD_GO) {
    verdict = 'bid';
    recommendation = 'bid';
  } else if (totalScore >= BID_THRESHOLD_CAUTION) {
    verdict = 'caution';
    recommendation = 'proceed_with_caution';
  } else {
    verdict = 'no_bid';
    recommendation = 'no_bid';
  }

  return {
    totalScore,
    weightedSum: Number(weightedSum.toFixed(4)),
    totalWeight: BID_TOTAL_WEIGHT,
    categoryScores,
    verdict,
    recommendation,
  };
}

export function validateOverrideRationale(
  computedVerdict: BidVerdict,
  chosenVerdict: BidVerdict,
  rationale: string,
): { valid: boolean; requiresRationale: boolean; remainingChars: number } {
  const requiresRationale = computedVerdict !== chosenVerdict;
  const trimmedLen = rationale.trim().length;
  if (!requiresRationale) {
    return { valid: true, requiresRationale: false, remainingChars: 0 };
  }
  const remainingChars = Math.max(0, MIN_OVERRIDE_REASON_CHARS - trimmedLen);
  return {
    valid: trimmedLen >= MIN_OVERRIDE_REASON_CHARS,
    requiresRationale: true,
    remainingChars,
  };
}

/* ADR-0004 Noisy-OR BidFact constants (matching Rust polo-engine/src/evidence.rs) */
export type EvidenceKind =
  | 'rfp.stated-in-document'
  | 'library.delivered-project'
  | 'crm.client-correspondence'
  | 'proposal.prior-submission'
  | 'compliance.certificate-on-file'
  | 'web.cited-claim'
  | 'competitor.insight'
  | 'similar-requirement-only'
  | 'contradiction';

export type BidFactBand = 'VERIFIED' | 'PROBABLE' | 'POSSIBLE';

export const EVIDENCE_WEIGHTS: Record<
  EvidenceKind,
  { weight: number; primary: boolean; shortLabel: string }
> = {
  'rfp.stated-in-document': { weight: 0.95, primary: true, shortLabel: 'RFP Document' },
  'library.delivered-project': { weight: 0.85, primary: true, shortLabel: 'Delivered Ref' },
  'crm.client-correspondence': { weight: 0.85, primary: true, shortLabel: 'Client Comms' },
  'proposal.prior-submission': { weight: 0.8, primary: true, shortLabel: 'Prior Bid' },
  'compliance.certificate-on-file': { weight: 0.8, primary: true, shortLabel: 'Cert on File' },
  'web.cited-claim': { weight: 0.4, primary: false, shortLabel: 'Web Cited' },
  'competitor.insight': { weight: 0.35, primary: false, shortLabel: 'Competitor Intel' },
  'similar-requirement-only': { weight: 0.2, primary: false, shortLabel: 'Similar Req' },
  contradiction: { weight: 0.0, primary: false, shortLabel: 'Contradiction Hold' },
};

export function scoreEvidenceKinds(
  kinds: readonly EvidenceKind[],
): { score: number; band: BidFactBand | 'REFUSED'; contradicted: boolean } {
  if (kinds.length === 0) {
    return { score: 0, band: 'REFUSED', contradicted: false };
  }
  const contradicted = kinds.includes('contradiction');
  let complement = 1.0;
  let hasPrimary = false;
  for (const kind of kinds) {
    const meta = EVIDENCE_WEIGHTS[kind];
    if (!meta) continue;
    if (meta.primary) hasPrimary = true;
    complement *= 1.0 - meta.weight;
  }
  let score = Math.min(0.99, 1.0 - complement);
  if (contradicted) {
    score = Math.min(score, 0.45);
  }
  let band: BidFactBand | 'REFUSED';
  if (score >= 0.85 && hasPrimary && !contradicted) {
    band = 'VERIFIED';
  } else if (score >= 0.55 && !contradicted) {
    band = 'PROBABLE';
  } else if (score >= 0.3) {
    band = 'POSSIBLE';
  } else {
    band = 'REFUSED';
  }
  return { score: Number(score.toFixed(4)), band, contradicted };
}
