// Persistent analysis database schema, pure-TS SHA-256, schema migrations,
// binary change verification, and compressed portable .vblens codec.

import { gzipSync, gunzipSync, strFromU8, strToU8 } from 'fflate';
import type { EvidenceReview, EvidenceSummary } from '../evidence/model';

export const SNAPSHOT_SCHEMA_VERSION = 1;

export interface AnalysisProjectSnapshot {
  schemaVersion: number;
  savedAt: string;
  binary: {
    fileName: string;
    fileSize: number;
    sha256: string;
    imageBase: number;
    entryPoint: number;
    isDll: boolean;
    isPCode: boolean;
    projectName: string;
    projectDescription: string;
  };
  sections: { name: string; va: number; vsize: number; rawOffset: number; rawSize: number; executable: boolean }[];
  objects: { index: number; name: string; kind: string; controls: number; methods: number }[];
  annotations: {
    renames: [number, string][];
    comments: [number, string][];
    evidenceReviews: [string, EvidenceReview][];
  };
  evidenceSummary: EvidenceSummary;
  stats: {
    procedures: number;
    strings: number;
    imports: number;
    declares: number;
    forms: number;
    resources: number;
  };
}

export interface BinaryMatchResult {
  matches: boolean;
  expectedSha256: string;
  actualSha256: string;
}

export function verifyBinaryMatch(snapshot: AnalysisProjectSnapshot, actualSha256: string): BinaryMatchResult {
  const expected = (snapshot.binary?.sha256 ?? '').toLowerCase();
  const actual = actualSha256.toLowerCase();
  return { matches: expected.length === 64 && expected === actual, expectedSha256: expected, actualSha256: actual };
}

/**
 * Migrate and validate an untrusted/older analysis snapshot into the current schema version.
 */
export function migrateSnapshot(raw: unknown): AnalysisProjectSnapshot {
  if (!raw || typeof raw !== 'object') throw new Error('Invalid .vblens snapshot: expected JSON object');
  const obj = raw as Record<string, unknown>;
  const ver = typeof obj.schemaVersion === 'number' ? obj.schemaVersion : 0;
  if (ver > SNAPSHOT_SCHEMA_VERSION) {
    throw new Error(`Unsupported .vblens schema version ${ver} (max supported: ${SNAPSHOT_SCHEMA_VERSION})`);
  }
  const binary = obj.binary as AnalysisProjectSnapshot['binary'] | undefined;
  if (!binary || typeof binary.sha256 !== 'string' || typeof binary.fileName !== 'string') {
    throw new Error('Invalid .vblens snapshot: missing binary metadata');
  }
  const ann = (obj.annotations ?? {}) as Partial<AnalysisProjectSnapshot['annotations']>;
  const renames: [number, string][] = Array.isArray(ann.renames)
    ? ann.renames.filter((x): x is [number, string] => Array.isArray(x) && typeof x[0] === 'number' && typeof x[1] === 'string')
    : [];
  const comments: [number, string][] = Array.isArray(ann.comments)
    ? ann.comments.filter((x): x is [number, string] => Array.isArray(x) && typeof x[0] === 'number' && typeof x[1] === 'string')
    : [];
  const evidenceReviews: [string, EvidenceReview][] = Array.isArray(ann.evidenceReviews)
    ? ann.evidenceReviews.filter((x): x is [string, EvidenceReview] => Array.isArray(x) && typeof x[0] === 'string' && !!x[1] && typeof x[1] === 'object')
    : [];

  return {
    schemaVersion: SNAPSHOT_SCHEMA_VERSION,
    savedAt: typeof obj.savedAt === 'string' ? obj.savedAt : new Date().toISOString(),
    binary: {
      fileName: binary.fileName,
      fileSize: Number(binary.fileSize ?? 0),
      sha256: binary.sha256.toLowerCase(),
      imageBase: Number(binary.imageBase ?? 0),
      entryPoint: Number(binary.entryPoint ?? 0),
      isDll: Boolean(binary.isDll),
      isPCode: Boolean(binary.isPCode),
      projectName: String(binary.projectName ?? ''),
      projectDescription: String(binary.projectDescription ?? ''),
    },
    sections: Array.isArray(obj.sections) ? (obj.sections as AnalysisProjectSnapshot['sections']) : [],
    objects: Array.isArray(obj.objects) ? (obj.objects as AnalysisProjectSnapshot['objects']) : [],
    annotations: { renames, comments, evidenceReviews },
    evidenceSummary: (obj.evidenceSummary as EvidenceSummary) ?? {
      total: 0,
      byConfidence: { HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
      byStatus: { EXACT: 0, RECONSTRUCTED: 0, INFERRED: 0, APPROXIMATE: 0, UNRESOLVED: 0 },
      byValidation: { UNREVIEWED: 0, VERIFIED: 0, CORRECTED: 0, DISPUTED: 0 },
      byType: {},
    },
    stats: (obj.stats as AnalysisProjectSnapshot['stats']) ?? {
      procedures: 0, strings: 0, imports: 0, declares: 0, forms: 0, resources: 0,
    },
  };
}

export function encodeSnapshot(snapshot: AnalysisProjectSnapshot): Uint8Array {
  return gzipSync(strToU8(JSON.stringify(snapshot)), { level: 6 });
}

export function decodeSnapshot(bytes: Uint8Array): AnalysisProjectSnapshot {
  const isGzip = bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
  const text = strFromU8(isGzip ? gunzipSync(bytes) : bytes);
  return migrateSnapshot(JSON.parse(text));
}

// --- Pure synchronous SHA-256 (works identically in Browser, Worker, Electron, and Node) ---

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256Hex(data: Uint8Array): string {
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;

  const bitLen = data.length * 8;
  const paddedLen = (((data.length + 9 + 63) >> 6) << 6);
  const buf = new Uint8Array(paddedLen);
  buf.set(data);
  buf[data.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(paddedLen - 4, bitLen >>> 0, false);

  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7].map(x => x.toString(16).padStart(8, '0')).join('');
}
