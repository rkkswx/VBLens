// Unified Resource Explorer model combining PE .rsrc entries and Form .frx/.ctx
// embedded binary assets, with bounds validation, previews, and individual export.

import type { Image } from '../pe/pe';
import type { VBProject } from '../vb/structures';
import type { ParsedForm } from '../vb/forms';
import { parsePeVersionInfo } from '../vb/reconstructor';

export type ResourceSource = 'pe_rsrc' | 'form_frx';

export interface UnifiedResourceItem {
  id: string;
  source: ResourceSource;
  type: string;
  name: string;
  owner?: string;
  ownerObj?: number;
  ownerControl?: string;
  va: number;
  fileOffset: number;
  size: number;
  lang?: number;
  mime: string;
  previewKind: 'image' | 'text' | 'hex';
  valid: boolean;
  diagnostic?: string;
}

export interface ResourcePreviewPayload {
  item: UnifiedResourceItem;
  bytes: Uint8Array;
  textPreview?: string;
  fileName: string;
}

function peResourceMime(type: string, data: Uint8Array): { mime: string; previewKind: 'image' | 'text' | 'hex' } {
  if (type === 'MANIFEST') return { mime: 'application/xml', previewKind: 'text' };
  if (type === 'VERSION') return { mime: 'text/plain', previewKind: 'text' };
  if (type === 'BITMAP') return { mime: 'image/bmp', previewKind: 'image' };
  if (type === 'ICON') return { mime: 'image/x-icon', previewKind: 'image' };
  if (data.length >= 4) {
    if (data[0] === 0x89 && data[1] === 0x50) return { mime: 'image/png', previewKind: 'image' };
    if (data[0] === 0x42 && data[1] === 0x4d) return { mime: 'image/bmp', previewKind: 'image' };
    if (data[0] === 0x47 && data[1] === 0x49 && data[2] === 0x46) return { mime: 'image/gif', previewKind: 'image' };
    if (data[0] === 0xff && data[1] === 0xd8) return { mime: 'image/jpeg', previewKind: 'image' };
  }
  return { mime: 'application/octet-stream', previewKind: 'hex' };
}

/** Wrap a raw PE RT_BITMAP DIB (missing 14-byte BITMAPFILEHEADER) into a viewable BMP. */
function wrapDibAsBmp(dib: Uint8Array): Uint8Array {
  if (dib.length >= 2 && dib[0] === 0x42 && dib[1] === 0x4d) return dib;
  if (dib.length < 40) return dib;
  const dv = new DataView(dib.buffer, dib.byteOffset, dib.byteLength);
  const hdrSize = dv.getUint32(0, true);
  const bpp = dv.getUint16(14, true);
  const clrUsed = dv.getUint32(32, true);
  const paletteEntries = bpp <= 8 ? (clrUsed || (1 << bpp)) : 0;
  const pixelOff = 14 + hdrSize + paletteEntries * 4;
  const out = new Uint8Array(14 + dib.length);
  const odv = new DataView(out.buffer);
  out[0] = 0x42; out[1] = 0x4d;
  odv.setUint32(2, out.length, true);
  odv.setUint32(10, Math.min(out.length, pixelOff), true);
  out.set(dib, 14);
  return out;
}

/** Wrap a single RT_ICON payload into a standalone 1-entry .ico file for preview/export. */
function wrapSingleIcon(iconBytes: Uint8Array): Uint8Array {
  if (iconBytes.length >= 4 && iconBytes[0] === 0 && iconBytes[1] === 0 && iconBytes[2] === 1 && iconBytes[3] === 0) {
    return iconBytes;
  }
  const out = new Uint8Array(22 + iconBytes.length);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, 0, true);
  dv.setUint16(2, 1, true); // type = icon
  dv.setUint16(4, 1, true); // count = 1
  if (iconBytes.length >= 16 && !(iconBytes[0] === 0x89 && iconBytes[1] === 0x50)) {
    const idv = new DataView(iconBytes.buffer, iconBytes.byteOffset, iconBytes.byteLength);
    const w = idv.getInt32(4, true);
    const h = Math.floor(Math.abs(idv.getInt32(8, true)) / 2);
    out[6] = w >= 256 ? 0 : Math.max(0, w);
    out[7] = h >= 256 ? 0 : Math.max(0, h);
    dv.setUint16(12, idv.getUint16(14, true), true);
  }
  dv.setUint32(14, iconBytes.length, true);
  dv.setUint32(18, 22, true);
  out.set(iconBytes, 22);
  return out;
}

export function listUnifiedResources(
  img: Image,
  project: VBProject,
  forms: Map<number, ParsedForm>,
): UnifiedResourceItem[] {
  const items: UnifiedResourceItem[] = [];

  // 1. PE .rsrc entries
  for (let i = 0; i < img.resources.length; i++) {
    const r = img.resources[i];
    const va = img.imageBase + r.rva;
    const off = img.offsetOf(va);
    const valid = off >= 0 && r.size > 0 && off + r.size <= img.bytes.length;
    const sample = valid ? img.bytes.subarray(off, Math.min(off + 16, img.bytes.length)) : new Uint8Array(0);
    const { mime, previewKind } = peResourceMime(r.type, sample);
    items.push({
      id: `pe:${i}`,
      source: 'pe_rsrc',
      type: r.type,
      name: `${r.type} #${r.name}`,
      va,
      fileOffset: off,
      size: r.size,
      lang: r.lang,
      mime,
      previewKind,
      valid,
      diagnostic: valid ? undefined : 'Resource RVA/size falls outside mapped PE file bounds',
    });
  }

  // 2. Form .frx/.ctx embedded pictures
  for (const o of project.objects) {
    const pf = forms.get(o.index);
    if (!pf) continue;
    for (const c of pf.controls) {
      const ctlKey = c.arrayIndex !== undefined ? `${c.name}(${c.arrayIndex})` : c.name;
      c.pictures.forEach((pic, idx) => {
        const va = (o.formDataVA || 0) + pic.offset;
        const off = o.formDataVA ? img.offsetOf(va) : -1;
        const valid = pic.bytes.length > 0;
        const isImg = /^image\/(bmp|png|gif|jpeg|x-icon|x-cursor)/.test(pic.mime);
        items.push({
          id: `frx:${o.index}:${c.cId}:${ctlKey}:${pic.prop}:${idx}`,
          source: 'form_frx',
          type: pic.prop,
          name: `${o.name}.${ctlKey}.${pic.prop}`,
          owner: o.name,
          ownerObj: o.index,
          ownerControl: ctlKey,
          va,
          fileOffset: off,
          size: pic.bytes.length,
          mime: pic.mime,
          previewKind: isImg ? 'image' : 'hex',
          valid,
          diagnostic: valid ? undefined : 'Empty embedded picture payload',
        });
      });
    }
  }

  return items;
}

export function getUnifiedResourcePayload(
  img: Image,
  project: VBProject,
  forms: Map<number, ParsedForm>,
  id: string,
): ResourcePreviewPayload | undefined {
  const all = listUnifiedResources(img, project, forms);
  const item = all.find(x => x.id === id);
  if (!item) return undefined;

  if (item.source === 'pe_rsrc') {
    const idx = Number(id.slice(3));
    const r = img.resources[idx];
    if (!r) return undefined;
    let bytes: Uint8Array = item.valid ? img.slice(img.imageBase + r.rva, r.size).slice() : new Uint8Array(0);
    let textPreview: string | undefined;
    let ext = 'bin';

    if (r.type === 'BITMAP' && bytes.length) { bytes = wrapDibAsBmp(bytes); ext = 'bmp'; }
    else if (r.type === 'ICON' && bytes.length) { bytes = wrapSingleIcon(bytes); ext = 'ico'; }
    else if (r.type === 'MANIFEST' && bytes.length) {
      textPreview = new TextDecoder('utf-8').decode(bytes);
      ext = 'xml';
    } else if (r.type === 'VERSION') {
      const ver = parsePeVersionInfo(img);
      textPreview = ver
        ? [
            `FileVersion:     ${ver.major}.${ver.minor}.${ver.build}.${ver.revision}`,
            `CompanyName:     ${ver.companyName || '(none)'}`,
            `ProductName:     ${ver.productName || '(none)'}`,
            `FileDescription: ${ver.fileDescription || '(none)'}`,
            `LegalCopyright:  ${ver.legalCopyright || '(none)'}`,
          ].join('\n')
        : '(Unable to parse VS_FIXEDFILEINFO)';
      ext = 'txt';
    }
    return { item, bytes, textPreview, fileName: `${r.type.toLowerCase()}_${r.name}.${ext}` };
  }

  // form_frx
  const [, objStr, cIdStr, , propName, idxStr] = id.split(':');
  const objIdx = Number(objStr);
  const cId = Number(cIdStr);
  const picIdx = Number(idxStr);
  const pf = forms.get(objIdx);
  const ctl = pf?.controls.find(c => c.cId === cId && (c.arrayIndex !== undefined ? `${c.name}(${c.arrayIndex})` : c.name) === item.ownerControl);
  const pic = ctl?.pictures[picIdx];
  if (!pic) return undefined;
  const ext = pic.mime.split('/')[1]?.replace('x-icon', 'ico').replace('jpeg', 'jpg').replace('octet-stream', 'bin') ?? 'bin';
  return {
    item,
    bytes: pic.bytes.slice(),
    fileName: `${item.owner}_${(item.ownerControl ?? 'ctl').replace(/[()]/g, '_')}_${propName}.${ext}`,
  };
}
