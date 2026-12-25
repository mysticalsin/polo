import type { BidCriterionId, BidFactBand, BidRatings, BidVerdict, EvidenceKind } from './bidMath';

export type ProvenanceSource = 'internal' | 'external' | 'override';
export type NdaTier = 'A' | 'B' | 'C' | 'D';

export type StageKey =
  | 's1_lead'
  | 's1_ongoing'
  | 's2_sent'
  | 's3_technical_iteration'
  | 's4_negotiation'
  | 'closed_won'
  | 'closed_lost';

export const PIPELINE_STAGES: ReadonlyArray<{
  key: StageKey;
  label: string;
  probability: number;
  forecastCategory: 'pipeline' | 'best_case' | 'commit' | 'closed_won' | 'omitted';
}> = [
  { key: 's1_lead', label: 'S1 · Lead', probability: 10, forecastCategory: 'pipeline' },
  { key: 's1_ongoing', label: 'S1 · Ongoing Qualif.', probability: 25, forecastCategory: 'pipeline' },
  { key: 's2_sent', label: 'S2 · Proposal Sent', probability: 45, forecastCategory: 'best_case' },
  { key: 's3_technical_iteration', label: 'S3 · Tech Iteration', probability: 65, forecastCategory: 'best_case' },
  { key: 's4_negotiation', label: 'S4 · Negotiation', probability: 85, forecastCategory: 'commit' },
  { key: 'closed_won', label: 'Closed Won', probability: 100, forecastCategory: 'closed_won' },
  { key: 'closed_lost', label: 'Closed Lost', probability: 0, forecastCategory: 'omitted' },
];

export interface DashboardSummary {
  currency: string;
  weightedPipelineMicros: string;
  totalPipelineMicros: string;
  winRatePct: number;
  activeBidsCount: number;
  pendingHumanGates: number;
  freshnessUpdatedAt: string;
  serumStatus: 'healthy' | 'degraded' | 'halted';
  serumEnvironment: 'dev' | 'staging' | 'production';
  stageBreakdown: Array<{
    stageKey: StageKey;
    label: string;
    count: number;
    valueMicros: string;
    weightedMicros: string;
  }>;
  recentActivity: Array<{
    id: string;
    actor: string;
    action: string;
    target: string;
    occurredAt: string;
    category: 'bid' | 'rfp' | 'kam' | 'serum' | 'account';
  }>;
}

export interface ProvenanceField {
  key: string;
  label: string;
  value: string;
  source: ProvenanceSource;
  provider?: string;
  confidenceBps?: number;
  verifiedBy?: string;
  verifiedAt?: string;
}

export interface ContractAgreement {
  id: string;
  reference: string;
  kind: 'MSA' | 'SOW' | 'NDA' | 'Framework';
  status: 'active' | 'expiring_soon' | 'draft';
  countries: string[];
  globalRebateBps: number;
  validUntil: string;
  rateCardSummary: Array<{ role: string; dailyRateMicros: string; currency: string }>;
}

export interface GovernanceMeeting {
  id: string;
  title: string;
  cadence: 'QBR' | 'SteerCo' | 'Executive Sponsor' | 'Delivery Sync';
  countryCode: string;
  scheduledAt: string;
  owner: string;
  openActionsCount: number;
  actions: Array<{ id: string; summary: string; assignee: string; dueDate: string; done: boolean }>;
}

export interface CrossSellItem {
  id: string;
  practice: string;
  status: 'installed' | 'whitespace' | 'in_pursuit';
  estimatedArrMicros: string;
  owner: string;
}

export interface BuyingSignal {
  id: string;
  source: 'Sillage' | 'GDELT' | 'SEC / Filings' | 'TechStack MCP' | 'Internal Note';
  provenance: ProvenanceSource;
  headline: string;
  relevanceScore: number;
  detectedAt: string;
  url?: string;
}

export interface Account360 {
  id: string;
  odooPartnerId: number;
  name: string;
  domain: string;
  countryCode: string;
  industry: string;
  accountTier: 'key' | 'top' | 'standard';
  topAccountRank?: number;
  kamStatus: 'identified' | 'active' | 'expanding' | 'at_risk' | 'closed';
  kamOwner: string;
  annualRevenueMicros: string;
  currency: string;
  openPipelineMicros: string;
  provenanceFields: ProvenanceField[];
  contracts: ContractAgreement[];
  governanceMeetings: GovernanceMeeting[];
  crossSell: CrossSellItem[];
  signals: BuyingSignal[];
}

export interface DecisionUnitMember {
  id: string;
  name: string;
  title: string;
  role: 'Economic Buyer' | 'Technical Evaluator' | 'Champion' | 'Procurement' | 'Blocker';
  influence: 'high' | 'medium' | 'low';
  sentiment: 'champion' | 'positive' | 'neutral' | 'skeptical' | 'opposed';
}

export interface CompetitorEntry {
  id: string;
  name: string;
  threatLevel: 'high' | 'medium' | 'low';
  incumbent: boolean;
  strengths: string;
  counterPlay: string;
}

export interface OpportunityRecord {
  id: string;
  odooLeadId: number;
  oppCode: string;
  name: string;
  accountId: string;
  accountName: string;
  countryCode: string;
  stageKey: StageKey;
  valueMicros: string;
  currency: string;
  probability: number;
  winProbabilityMl: number;
  bidDeadline: string;
  ownerName: string;
  bidScore?: number;
  bidVerdict?: BidVerdict;
  ndaTier: NdaTier;
  decisionUnit: DecisionUnitMember[];
  competitors: CompetitorEntry[];
  winLossNote?: {
    outcome: 'pending' | 'won' | 'lost';
    primaryDriver: string;
    lessonsLearned: string;
  };
}

export interface MemosCalibrationEntry {
  id: string;
  tier: 'L1_TRACE' | 'L2_POLICY' | 'L3_WORLD_MODEL';
  summary: string;
  criterionId?: BidCriterionId;
  deltaNote: string;
  recordedAt: string;
}

export interface BidScoreRecord {
  id: string;
  opportunityId: string;
  oppCode: string;
  opportunityName: string;
  version: number;
  ratings: BidRatings;
  totalScore: number;
  verdict: BidVerdict;
  finalDecision: BidVerdict;
  overrideRationale: string;
  scoredBy: string;
  updatedAt: string;
  memosHistory: MemosCalibrationEntry[];
}

export interface RfpPipelineStage {
  index: number;
  key: string;
  label: string;
  status: 'completed' | 'running' | 'awaiting_approval' | 'pending' | 'blocked';
  durationSec?: number;
}

export interface BidFactCitation {
  id: string;
  documentName: string;
  locator: string;
  quote: string;
  verifiedVerbatim: boolean;
}

export interface BidFactItem {
  id: string;
  requirementCode: string;
  requirementTitle: string;
  claim: string;
  verdict: 'COMPLIANT' | 'PARTIAL' | 'NON_COMPLIANT' | 'NOT_APPLICABLE';
  band: BidFactBand;
  scoreBps: number;
  evidenceKinds: EvidenceKind[];
  rationale: string;
  status: 'PROPOSED' | 'APPLIED' | 'DISMISSED' | 'SUPERSEDED';
  producedByAgentKey: string;
  citations: BidFactCitation[];
  decidedBy?: string;
  decidedAt?: string;
}

export interface RfpReviewIssue {
  id: string;
  persona: 'Legal' | 'Finance' | 'Marketing' | 'PreSales' | 'BidMgr';
  severity: 'critical' | 'high' | 'medium' | 'low';
  title: string;
  resolved: boolean;
}

export interface RfpWorkspace {
  id: string;
  orchestrationId: string;
  oppCode: string;
  title: string;
  accountName: string;
  ndaTier: NdaTier;
  gate1Approved: boolean;
  gate2Approved: boolean;
  pipelineStages: RfpPipelineStage[];
  reviewIssues: RfpReviewIssue[];
  bidFacts: BidFactItem[];
}

export type KamInitiativeStage = 'initiative' | 'lead' | 'opportunity' | 'dropped';

export interface KamInitiative {
  id: string;
  code: string;
  accountName: string;
  title: string;
  stage: KamInitiativeStage;
  estimatedValueMicros: string;
  currency: string;
  ownerName: string;
  convertedOppCode?: string;
  updatedAt: string;
}

export interface KamSessionDraft {
  id: string;
  accountName: string;
  sessionTitle: string;
  consultantName: string;
  capturedAt: string;
  status: 'pending' | 'approved' | 'rejected';
  proposedNotes: string;
  proposedTasks: string[];
  proposedInitiativeTitle?: string;
  aiAgentKey: string;
}

export interface KamHandoff {
  id: string;
  initiativeCode: string;
  accountName: string;
  status: 'draft' | 'exported' | 'confirmed';
  abcReferenceCode?: string;
  payloadJson: Record<string, unknown>;
  updatedAt: string;
}

export interface KamProspection {
  id: string;
  accountName: string;
  source: 'abc_mirror' | 'manual';
  contactName: string;
  topic: string;
  outcome: 'open' | 'meeting_booked' | 'qualified' | 'closed';
  loggedAt: string;
}

export interface KamWorkspaceData {
  accounts: Array<{
    id: string;
    name: string;
    tier: 'key' | 'top' | 'standard';
    rank?: number;
    ownerModel: 'presales_driven' | 'manager_driven';
    directorSponsor: string;
    activeInitiatives: number;
    pipelineMicros: string;
    currency: string;
  }>;
  initiatives: KamInitiative[];
  drafts: KamSessionDraft[];
  handoffs: KamHandoff[];
  prospections: KamProspection[];
}

export type SerumSurfaceKey =
  | 'agents'
  | 'loops'
  | 'model_router'
  | 'tools'
  | 'connectors'
  | 'prompt_library'
  | 'evals_quality_gates'
  | 'dust_mcp_gateway';

export interface SerumConfigVersion {
  id: string;
  surface: SerumSurfaceKey;
  environment: 'dev' | 'staging' | 'production';
  version: number;
  status: 'draft' | 'validated' | 'approved' | 'published' | 'rolled_back';
  updatedBy: string;
  updatedAt: string;
  summary: string;
  configJson: Record<string, unknown>;
}

export interface AiInvocationRecord {
  id: string;
  occurredAt: string;
  provider: string;
  model: string;
  agentKey: string;
  promptSha256: string;
  responseSha256: string;
  scrubbedSnippet: string;
  tokensUsed: number;
  costMicros: string;
  euAiActDisclosed: boolean;
}

export interface McpToolEntry {
  name: string;
  scope: 'read' | 'write' | 'kam';
  group: 'Core & Presales' | 'CRM Actions' | 'KAM Suite';
  description: string;
  serumEnabled: boolean;
}

export interface ConnectorStatus {
  id: string;
  name: string;
  category: 'Mail & Calendar' | 'Comms' | 'AI & RAG' | 'Enrichment' | 'E-Sign';
  status: 'connected' | 'warning' | 'disconnected';
  lastPassingTestAt: string;
  within30Days: boolean;
}

export interface SerumControlPlaneData {
  activeEnvironment: 'dev' | 'staging' | 'production';
  versions: SerumConfigVersion[];
  invocations: AiInvocationRecord[];
  mcpTools: McpToolEntry[];
  connectors: ConnectorStatus[];
}

export interface PublicBookingPageData {
  slug: string;
  hostName: string;
  hostTitle: string;
  organizationName: string;
  meetingTitle: string;
  durationMinutes: number;
  timezone: string;
  availableSlots: Array<{ id: string; dateLabel: string; timeLabel: string; isoStart: string }>;
}

export interface PublicSignatureEnvelope {
  token: string;
  reference: string;
  documentTitle: string;
  senderOrganization: string;
  signerName: string;
  signerEmailMasked: string;
  expiresAt: string;
  status: 'pending' | 'signed' | 'expired';
  sha256Preview: string;
  clausesSummary: string[];
}

export type DeploymentMode = 'saas_pooled' | 'saas_silo' | 'onprem_airgapped';

export interface SystemPosture {
  deploymentMode: DeploymentMode;
  rlsEnforced: boolean;
  isolationTier: string;
  externalEgressBlocked: boolean;
  encryptionVersion: string;
  tenantName?: string;
  currentUserId?: number;
  currentUserName?: string;
  isAdmin?: boolean;
  roles?: string[];
  dualControlRequired?: boolean;
  activeTenantKeyKid?: string;
  activeTenantKeyProvider?: string;
  auditChainHeadSeq?: number;
  auditChainHeadHash?: string;
}

export type ApprovalActionType =
  | 'gdpr.erasure'
  | 'serum.publish_prod'
  | 'api_key.mint'
  | 'rbac.role_elevate'
  | 'bid_score.override'
  | 'rfp.gate2_approve'
  | 'review_issue.waive_critical';

export interface ApprovalRequestItem {
  id: string;
  actionType: ApprovalActionType | string;
  status: 'pending' | 'approved' | 'rejected' | 'executed' | 'expired';
  summary: string;
  reason: string;
  makerUserId: number;
  makerName: string;
  checkerUserId?: number;
  checkerName?: string;
  payloadSha256: string;
  payloadPreview?: Record<string, unknown>;
  createdAt: string;
  expiresAt?: string;
}

export interface AuditChainVerificationResult {
  valid: boolean;
  checkedCount: number;
  headHash: string;
  verifiedAt: string;
  brokenEntryUuid?: string;
  detail?: string;
}

export interface AuditEvidenceBundle {
  bundleId: string;
  exportedAt: string;
  companyId?: number;
  entryCount: number;
  chainValid: boolean;
  headHash: string;
  headSeq: number;
  bundleSha256: string;
  format: 'json' | 'jsonl';
  filename: string;
  entries: unknown[];
  jsonl?: string;
  certificate: {
    algorithm: string;
    chainValid: boolean;
    headHash: string;
    headSeq: number;
    entryCount: number;
    bundleSha256: string;
    exportedAt: string;
    signature?: string;
  };
}

export type KekProviderKey =
  | 'local_kek'
  | 'vault_transit'
  | 'aws_kms'
  | 'azure_kv'
  | 'pkcs11_hsm'
  | string;

export interface TenantEncryptionKey {
  id: string;
  kid: string;
  keyVersion: number;
  kekProvider: KekProviderKey;
  kekUri?: string;
  dekFingerprint?: string;
  state: 'active' | 'rotated' | 'shredded';
  createdAt?: string;
  rotatedAt?: string;
  shreddedAt?: string;
}

export interface SecurityPolicySummary {
  ipAllowlist: string[];
  ipAllowlistCount: number;
  sessionIdleTimeoutMinutes: number;
  mfaStepUpRequired: boolean;
  scimEnabled: boolean;
  scimProvisionedUsersCount?: number;
  dualControlRequired?: boolean;
  updatedAt?: string;
}

export interface SiemSinkRecord {
  id: string;
  name: string;
  sinkType: string;
  endpoint: string;
  enabled: boolean;
  status: 'active' | 'degraded' | 'disabled';
  lastDeliveredAt?: string;
}


