// Deterministic evidence collector for a loaded VBLens Session.
// Walks PE resources, VB metadata, procedures/events, API declares, forms/controls,
// and user annotations without fabricating confidence scores.

import { hex, type Image } from '../pe/pe';
import type { VBProject } from '../vb/structures';
import type { Analysis } from '../analysis/analysis';
import type { ParsedForm } from '../vb/forms';
import { formatDeclareStatement } from '../vb/reconstructor';
import {
  CONFIDENCE_RULES,
  type EvidenceItem,
  type EvidenceReview,
  type ValidationStatus,
} from './model';

export interface CollectEvidenceInput {
  img: Image;
  project: VBProject;
  analysis: Analysis;
  forms: Map<number, ParsedForm>;
  pcodeVAs?: Set<number>;
  renames?: Map<number, string>;
  comments?: Map<number, string>;
  reviews?: Map<string, EvidenceReview>;
}

export function collectEvidence(input: CollectEvidenceInput): EvidenceItem[] {
  const { img, project, analysis, forms, pcodeVAs, renames, reviews } = input;
  const items: EvidenceItem[] = [];

  const applyReview = (id: string, base: Omit<EvidenceItem, 'id' | 'validation_status' | 'note'>): EvidenceItem => {
    const rev = reviews?.get(id);
    const validation_status: ValidationStatus = rev?.status ?? 'UNREVIEWED';
    return { id, ...base, validation_status, note: rev?.note };
  };

  // 1. Procedures & Event Handlers
  for (const f of analysis.funcs) {
    const xrefs = analysis.xrefs.get(f.va) ?? [];
    const callers = xrefs.filter(x => x.kind === 'call' || x.kind === 'jmp').map(x => x.from);
    const related = [...new Set(callers.slice(0, 12))];
    const isPCode = !!pcodeVAs?.has(f.va);
    const userRenamed = renames?.has(f.va);

    let ruleId: string;
    let evidenceType: EvidenceItem['evidence_type'] = 'procedure';
    let sourceType: EvidenceItem['source_type'] = isPCode ? 'pcode' : 'native_x86';
    let desc: string;

    if (userRenamed) {
      ruleId = 'USER_ANNOTATION';
      sourceType = 'user_annotation';
      desc = `Analyst renamed procedure at 0x${hex(f.va, 8)} to ${renames!.get(f.va)}.`;
    } else if (f.kind === 'event') {
      evidenceType = 'event';
      const fallback = /_Event\d+$/.test(f.name);
      ruleId = fallback ? 'EV_UNTYPED_EVENT' : 'EV_TYPED_EVENT';
      sourceType = fallback ? 'object_table' : 'typelib';
      desc = fallback
        ? `Event slot for control ${f.ctl ?? '?'} at 0x${hex(f.va, 8)} without loaded TypeLib event name.`
        : `Event ${f.fullName} bound at 0x${hex(f.va, 8)} (${isPCode ? 'P-Code' : 'Native x86'}).`;
    } else if (f.attributionGuess) {
      ruleId = 'PROC_HEURISTIC_ATTR';
      desc = `Native procedure ${f.fullName} at 0x${hex(f.va, 8)} attributed heuristically to its parent object.`;
    } else if (f.kind === 'main' || f.kind === 'method' || !/^sub_[0-9A-Fa-f]+$/.test(f.name)) {
      ruleId = 'PROC_VB_METADATA';
      sourceType = isPCode ? 'pcode' : 'object_table';
      desc = `Named ${f.kind} ${f.fullName} at 0x${hex(f.va, 8)} (${f.end - f.va} bytes).`;
    } else {
      ruleId = 'PROC_CALLGRAPH_DISCOVERED';
      desc = `Unnamed native procedure ${f.name} at 0x${hex(f.va, 8)} (${callers.length} static caller(s)).`;
    }

    const rule = CONFIDENCE_RULES[ruleId];
    const id = `proc:${hex(f.va, 8)}`;
    items.push(applyReview(id, {
      entity_name: renames?.get(f.va) ?? f.fullName,
      source_address: f.va,
      source_type: sourceType,
      procedure_address: f.va,
      evidence_type: evidenceType,
      evidence_description: desc,
      confidence_level: rule.confidence,
      reconstruction_status: rule.status,
      related_addresses: related,
      rule_id: rule.rule_id,
    }));
  }

  // 2. External Win32 / DLL API Declares
  for (const d of project.declares) {
    if (!d.lib || !d.func) continue;
    const formatted = formatDeclareStatement(d);
    const hasTypedParams = /\(By(Val|Ref)\s/.test(formatted.line) || /Declare Sub /.test(formatted.line);
    const rule = CONFIDENCE_RULES[hasTypedParams ? 'DECL_EXACT_NAME_TYPED_CATALOG' : 'DECL_EXACT_NAME_UNTYPED'];
    const id = `decl:${d.index}:${d.lib}:${d.func}`;
    items.push(applyReview(id, {
      entity_name: `${d.lib}!${d.func}`,
      source_address: d.entryVA || d.va,
      source_type: 'declare_table',
      evidence_type: 'declaration',
      evidence_description: hasTypedParams
        ? `External API ${d.lib}!${d.func} from ExternalTable with curated Win32 signature.`
        : `External API ${d.lib}!${d.func} from ExternalTable (parameter types not stored in binary).`,
      confidence_level: rule.confidence,
      reconstruction_status: rule.status,
      related_addresses: d.entryVA ? [d.entryVA] : [],
      rule_id: rule.rule_id,
    }));
  }

  // 3. Forms & Controls
  for (const o of project.objects) {
    const pf = forms.get(o.index);
    if (!pf) continue;
    const formRule = CONFIDENCE_RULES[pf.errors.length === 0 ? 'FORM_DECODED_CLEAN' : 'FORM_DECODED_WITH_ERRORS'];
    items.push(applyReview(`form:${o.index}:${o.name}`, {
      entity_name: o.name,
      source_address: o.formDataVA || o.infoVA,
      source_type: 'form_stream',
      evidence_type: 'form',
      evidence_description: pf.errors.length === 0
        ? `Form/UserControl ${o.name} decoded cleanly (${pf.controls.length} controls, codepage ${pf.codepage}).`
        : `Form/UserControl ${o.name} decoded with ${pf.errors.length} error(s): ${pf.errors[0]}`,
      confidence_level: formRule.confidence,
      reconstruction_status: formRule.status,
      related_addresses: o.infoVA ? [o.infoVA] : [],
      rule_id: formRule.rule_id,
    }));

    for (const c of pf.controls) {
      if (c.offset === 0 && c === pf.root) continue;
      const ctlName = c.arrayIndex !== undefined ? `${o.name}.${c.name}(${c.arrayIndex})` : `${o.name}.${c.name}`;
      let ruleId: string;
      let desc: string;
      if (c.partial) {
        ruleId = 'CTL_PARTIAL_DECODE';
        desc = `Control ${ctlName} (${c.className}) stopped decoding early at stream +0x${c.offset.toString(16)}.`;
      } else if (c.typeCode === 0xff) {
        ruleId = 'CTL_ACTIVEX_OPAQUE_BAG';
        desc = `Hosted ActiveX/UserControl ${ctlName} (${c.className}): extender bounds decoded; OleObjectBlob property bag opaque.`;
      } else {
        ruleId = 'CTL_INTRINSIC_DECODED';
        desc = `Intrinsic control ${ctlName} (${c.className}) decoded (${c.props.length} props, ${c.pictures.length} pictures).`;
      }
      const rule = CONFIDENCE_RULES[ruleId];
      items.push(applyReview(`ctl:${o.index}:${c.cId}:${c.name}:${c.arrayIndex ?? ''}`, {
        entity_name: ctlName,
        source_address: (o.formDataVA || 0) + c.offset,
        source_type: 'form_stream',
        evidence_type: 'control',
        evidence_description: desc,
        confidence_level: rule.confidence,
        reconstruction_status: rule.status,
        related_addresses: o.formDataVA ? [o.formDataVA] : [],
        rule_id: rule.rule_id,
      }));
    }
  }

  // 4. PE Resources
  for (let i = 0; i < img.resources.length; i++) {
    const r = img.resources[i];
    const rule = CONFIDENCE_RULES.RES_PE_ENTRY;
    const va = img.imageBase + r.rva;
    items.push(applyReview(`res:${i}:${r.type}:${r.name}`, {
      entity_name: `PE:${r.type}/${r.name}`,
      source_address: va,
      source_type: 'resource',
      evidence_type: 'resource',
      evidence_description: `PE resource ${r.type} #${r.name} (lang ${r.lang}, ${r.size.toLocaleString()} bytes) at RVA 0x${hex(r.rva)}.`,
      confidence_level: rule.confidence,
      reconstruction_status: rule.status,
      related_addresses: [va],
      rule_id: rule.rule_id,
    }));
  }

  return items;
}
