// Structured evidence & provenance model for VBLens.
// Every item records its exact binary origin, deterministic classification rule,
// and separates confirmed binary facts from heuristic/inferred reconstructions.

export type ConfidenceLevel = 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export type ReconstructionStatus =
  | 'EXACT'
  | 'RECONSTRUCTED'
  | 'INFERRED'
  | 'APPROXIMATE'
  | 'UNRESOLVED';

export type ValidationStatus =
  | 'UNREVIEWED'
  | 'VERIFIED'
  | 'CORRECTED'
  | 'DISPUTED';

export type EvidenceSourceType =
  | 'pe_header'
  | 'vb_header'
  | 'object_table'
  | 'form_stream'
  | 'pcode'
  | 'native_x86'
  | 'import_table'
  | 'declare_table'
  | 'typelib'
  | 'resource'
  | 'user_annotation';

export type EvidenceEntityType =
  | 'procedure'
  | 'event'
  | 'declaration'
  | 'control'
  | 'form'
  | 'string_ref'
  | 'api_call'
  | 'resource'
  | 'relationship'
  | 'diagnostic';

export interface EvidenceItem {
  id: string;
  entity_name: string;
  source_address: number;
  source_type: EvidenceSourceType;
  procedure_address?: number;
  evidence_type: EvidenceEntityType;
  evidence_description: string;
  confidence_level: ConfidenceLevel;
  reconstruction_status: ReconstructionStatus;
  related_addresses: number[];
  validation_status: ValidationStatus;
  rule_id: string;
  note?: string;
}

export interface EvidenceReview {
  status: ValidationStatus;
  note?: string;
  updatedAt?: number;
}

export interface EvidenceSummary {
  total: number;
  byConfidence: Record<ConfidenceLevel, number>;
  byStatus: Record<ReconstructionStatus, number>;
  byValidation: Record<ValidationStatus, number>;
  byType: Record<string, number>;
}

export interface ConfidenceRuleDoc {
  rule_id: string;
  confidence: ConfidenceLevel;
  status: ReconstructionStatus;
  rationale: string;
  isHeuristic: boolean;
}

/**
 * Deterministic provenance rules. Confidence levels are never assigned arbitrarily:
 * every EvidenceItem cites a rule_id from this table, distinguishing direct binary
 * facts (isHeuristic = false) from inferred/approximate heuristics (isHeuristic = true).
 */
export const CONFIDENCE_RULES: Record<string, ConfidenceRuleDoc> = {
  EV_TYPED_EVENT: {
    rule_id: 'EV_TYPED_EVENT',
    confidence: 'HIGH',
    status: 'EXACT',
    rationale: 'Event handler bound in VB ControlInfo event table and resolved via matching COM/VB TypeLib event GUID.',
    isHeuristic: false,
  },
  EV_UNTYPED_EVENT: {
    rule_id: 'EV_UNTYPED_EVENT',
    confidence: 'MEDIUM',
    status: 'APPROXIMATE',
    rationale: 'Event handler slot found in VB ControlInfo, but event name fell back to positional _EventN (TypeLib not loaded).',
    isHeuristic: true,
  },
  PROC_VB_METADATA: {
    rule_id: 'PROC_VB_METADATA',
    confidence: 'HIGH',
    status: 'EXACT',
    rationale: 'Procedure address and name extracted directly from VB ObjectInfo method table, Sub Main pointer, or RTMI descriptor.',
    isHeuristic: false,
  },
  PROC_CALLGRAPH_DISCOVERED: {
    rule_id: 'PROC_CALLGRAPH_DISCOVERED',
    confidence: 'MEDIUM',
    status: 'RECONSTRUCTED',
    rationale: 'Native procedure discovered via static call target or prologue scan without an explicit VB metadata symbol name.',
    isHeuristic: true,
  },
  PROC_HEURISTIC_ATTR: {
    rule_id: 'PROC_HEURISTIC_ATTR',
    confidence: 'LOW',
    status: 'INFERRED',
    rationale: 'Native procedure attributed to a module/form heuristically by address proximity or call-graph clustering.',
    isHeuristic: true,
  },
  DECL_EXACT_NAME_TYPED_CATALOG: {
    rule_id: 'DECL_EXACT_NAME_TYPED_CATALOG',
    confidence: 'MEDIUM',
    status: 'RECONSTRUCTED',
    rationale: 'DLL and export name extracted verbatim from VB ExternalTable; parameter signature supplied from curated Win32 catalog.',
    isHeuristic: true,
  },
  DECL_EXACT_NAME_UNTYPED: {
    rule_id: 'DECL_EXACT_NAME_UNTYPED',
    confidence: 'LOW',
    status: 'APPROXIMATE',
    rationale: 'DLL and export name extracted verbatim from VB ExternalTable, but parameter types are not stored in VB binaries.',
    isHeuristic: true,
  },
  FORM_DECODED_CLEAN: {
    rule_id: 'FORM_DECODED_CLEAN',
    confidence: 'HIGH',
    status: 'EXACT',
    rationale: 'Binary form/UserControl property stream decoded completely with zero unknown property opcodes.',
    isHeuristic: false,
  },
  FORM_DECODED_WITH_ERRORS: {
    rule_id: 'FORM_DECODED_WITH_ERRORS',
    confidence: 'LOW',
    status: 'UNRESOLVED',
    rationale: 'Binary form stream encountered one or more unknown or unsupported property opcodes.',
    isHeuristic: false,
  },
  CTL_INTRINSIC_DECODED: {
    rule_id: 'CTL_INTRINSIC_DECODED',
    confidence: 'HIGH',
    status: 'EXACT',
    rationale: 'Intrinsic VB control decoded from binary form stream with complete property set.',
    isHeuristic: false,
  },
  CTL_ACTIVEX_OPAQUE_BAG: {
    rule_id: 'CTL_ACTIVEX_OPAQUE_BAG',
    confidence: 'MEDIUM',
    status: 'APPROXIMATE',
    rationale: 'Hosted ActiveX/UserControl extender properties decoded, while custom OleObjectBlob property bag remains opaque.',
    isHeuristic: true,
  },
  CTL_PARTIAL_DECODE: {
    rule_id: 'CTL_PARTIAL_DECODE',
    confidence: 'LOW',
    status: 'UNRESOLVED',
    rationale: 'Control property decoding stopped early on an unrecognized property code.',
    isHeuristic: false,
  },
  RES_PE_ENTRY: {
    rule_id: 'RES_PE_ENTRY',
    confidence: 'HIGH',
    status: 'EXACT',
    rationale: 'Win32 PE resource entry parsed directly from IMAGE_DIRECTORY_ENTRY_RESOURCE.',
    isHeuristic: false,
  },
  USER_ANNOTATION: {
    rule_id: 'USER_ANNOTATION',
    confidence: 'HIGH',
    status: 'RECONSTRUCTED',
    rationale: 'Symbol name or comment explicitly authored by the analyst during interactive review.',
    isHeuristic: false,
  },
};

export function summarizeEvidence(items: EvidenceItem[]): EvidenceSummary {
  const byConfidence: Record<ConfidenceLevel, number> = { HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
  const byStatus: Record<ReconstructionStatus, number> = { EXACT: 0, RECONSTRUCTED: 0, INFERRED: 0, APPROXIMATE: 0, UNRESOLVED: 0 };
  const byValidation: Record<ValidationStatus, number> = { UNREVIEWED: 0, VERIFIED: 0, CORRECTED: 0, DISPUTED: 0 };
  const byType: Record<string, number> = {};

  for (const it of items) {
    byConfidence[it.confidence_level]++;
    byStatus[it.reconstruction_status]++;
    byValidation[it.validation_status]++;
    byType[it.evidence_type] = (byType[it.evidence_type] ?? 0) + 1;
  }
  return { total: items.length, byConfidence, byStatus, byValidation, byType };
}
