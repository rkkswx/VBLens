import type { Session } from '../core/session';
export type { TreeNode, CodeDoc, CodeLine, DisasmRow, GraphData, FormView, FormControlView } from '../core/session';
export type { ConfidenceLevel, EvidenceItem, EvidenceSummary, ReconstructionStatus, ValidationStatus } from '../core/evidence/model';
export type { ExecutionState, TraceEntry } from '../core/tracing/simulator';
export type { NativeBranchRecord, NativeInsnRow, NativeSymState, SymVal } from '../core/tracing/nativeSymbolic';
export type { SimValue } from '../core/tracing/stubs';
export type { ProjectGraph, ProjectGraphNode, ProjectGraphEdge } from '../core/graph/projectGraph';
export type { UnifiedResourceItem, ResourcePreviewPayload } from '../core/resources/explorer';
export type { BinaryDiffReport } from '../core/diff/binaryDiff';
export type { BinaryRuntimeProfile, BinaryRuntimeUsage, RuntimeFuncInfo, RuntimeRiskTag } from '../core/runtime/intelligence';
export type Overview = ReturnType<Session['overview']>;
export type FuncInfo = NonNullable<ReturnType<Session['funcInfo']>>;
export type SearchResult = ReturnType<Session['search']>[number];
export type Tok = import('../core/x86/format').Tok;

export type TabKind = 'proc' | 'object' | 'form' | 'overview' | 'strings' | 'imports' | 'declares' | 'components' | 'runtime' | 'evidence' | 'pgraph' | 'resources' | 'diff' | 'tracer' | 'hex' | 'grep';
export type ProcView = 'code' | 'asm' | 'graph' | 'split';
export interface Tab {
  id: string;
  kind: TabKind;
  title: string;
  va?: number;
  obj?: number;
  view?: string;
  focus?: number; // address to reveal
  query?: string;
  cursor?: number;
  sel?: string; // selected control in the designer
  preview?: boolean;
  seq?: number; // bumps to re-trigger focus
}
