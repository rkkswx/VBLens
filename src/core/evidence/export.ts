// Exporters for structured evidence & provenance reports (JSON and RFC-4180 CSV).

import { hex } from '../pe/pe';
import { CONFIDENCE_RULES, summarizeEvidence, type EvidenceItem } from './model';

export interface EvidenceExportMeta {
  fileName: string;
  projectName?: string;
  compileMode?: string;
  exportedAt?: string;
}

export function exportEvidenceJson(items: EvidenceItem[], meta: EvidenceExportMeta): string {
  return JSON.stringify(
    {
      schemaVersion: 1,
      meta: {
        ...meta,
        exportedAt: meta.exportedAt ?? new Date().toISOString(),
      },
      summary: summarizeEvidence(items),
      rules: CONFIDENCE_RULES,
      items: items.map(it => ({
        ...it,
        source_address_hex: '0x' + hex(it.source_address, 8),
        procedure_address_hex: it.procedure_address !== undefined ? '0x' + hex(it.procedure_address, 8) : undefined,
        related_addresses_hex: it.related_addresses.map(a => '0x' + hex(a, 8)),
      })),
    },
    null,
    2,
  );
}

function csvCell(v: string): string {
  if (/[",\r\n]/.test(v)) return '"' + v.replace(/"/g, '""') + '"';
  return v;
}

export function exportEvidenceCsv(items: EvidenceItem[]): string {
  const header = [
    'id',
    'entity_name',
    'evidence_type',
    'source_address',
    'procedure_address',
    'source_type',
    'confidence_level',
    'reconstruction_status',
    'validation_status',
    'rule_id',
    'related_addresses',
    'evidence_description',
    'note',
  ];
  const rows: string[] = [header.join(',')];
  for (const it of items) {
    rows.push([
      it.id,
      it.entity_name,
      it.evidence_type,
      '0x' + hex(it.source_address, 8),
      it.procedure_address !== undefined ? '0x' + hex(it.procedure_address, 8) : '',
      it.source_type,
      it.confidence_level,
      it.reconstruction_status,
      it.validation_status,
      it.rule_id,
      it.related_addresses.map(a => '0x' + hex(a, 8)).join(';'),
      it.evidence_description,
      it.note ?? '',
    ].map(csvCell).join(','));
  }
  return rows.join('\r\n') + '\r\n';
}
