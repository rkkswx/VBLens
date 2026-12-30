// VB6 IDE-ready project reconstruction helpers:
// - Binary .frx / .ctx builder (Picture, Icon, List, long strings) with valid hex offsets
// - Curated Win32 API Declare signature catalog (modWin32Api.bas)
// - Canonical ActiveX / OCX TypeLib Object= catalog
// - PE RT_VERSION (VS_FIXEDFILEINFO + StringFileInfo) parser and 32-bit .res serializer

import type { Image, ResourceEntry } from '../pe/pe';
import type { VBDeclare, VBObject, VBProject } from './structures';
import type { FormControl } from './forms';

// --- ActiveX / OCX TypeLib Catalog ---------------------------------------------------------

const KNOWN_OCX: Record<string, { guidVer: string; ocx: string }> = {
  mscomctllib:     { guidVer: '{831FDD16-0C5C-11D2-A9FC-0000F8754DA1}#2.0#0', ocx: 'MSCOMCTL.OCX' },
  comctllib:       { guidVer: '{6B7E6392-850A-101B-AFC0-4210102A8DA7}#1.3#0', ocx: 'COMCTL32.OCX' },
  mscomdlg:        { guidVer: '{F9043C88-F6F2-101A-A3C9-08002B2F49FB}#1.2#0', ocx: 'COMDLG32.OCX' },
  mswinsocklib:    { guidVer: '{248DD890-BB45-11CF-9ABC-0080C7E7B78D}#1.0#0', ocx: 'MSWINSCK.OCX' },
  richtextlib:     { guidVer: '{3B7C8863-D78F-101B-B9B5-04021C009402}#1.2#0', ocx: 'RICHTX32.OCX' },
  msflexgridlib:   { guidVer: '{5E9E78A0-531B-11CF-91F6-C2863C385E30}#1.0#0', ocx: 'MSFLXGRD.OCX' },
  mshflexgridlib:  { guidVer: '{0ECD9B60-23AA-11D0-B351-00A0C9055D8E}#6.0#0', ocx: 'MSHFLXGD.OCX' },
  tabdlg:          { guidVer: '{BDC217C8-ED16-11CD-956C-0000C04E4C0A}#1.1#0', ocx: 'TABCTL32.OCX' },
  mscomctl2:       { guidVer: '{86CF1D34-0C5F-11D2-A9FC-0000F8754DA1}#2.0#0', ocx: 'MSCOMCT2.OCX' },
  comctl2:         { guidVer: '{FE0065C0-1B7B-11CF-9D53-00AA003C9CB6}#1.1#0', ocx: 'COMCT232.OCX' },
  mscommlib:       { guidVer: '{648A5603-2C6E-101B-82B6-000000000014}#1.1#0', ocx: 'MSCOMM32.OCX' },
  inetctlsobjects: { guidVer: '{48E59290-9880-11CF-9754-00AA00C00908}#1.0#0', ocx: 'MSINET.OCX' },
  shdocvwctl:      { guidVer: '{EAB22AC0-30C1-11CF-A7EB-0000C05BAE0B}#1.1#0', ocx: 'ieframe.dll' },
  msmask:          { guidVer: '{C932BA88-4374-101B-A56C-00AA003668DC}#1.1#0', ocx: 'MSMASK32.OCX' },
};

export function resolveOcxHeader(libName: string, projectName?: string): { vbp: string; frm: string } | undefined {
  const lib = libName.split('.')[0].trim();
  if (!lib || /^vb$/i.test(lib)) return undefined;
  if (projectName && lib.toLowerCase() === projectName.toLowerCase()) return undefined;
  const hit = KNOWN_OCX[lib.toLowerCase()];
  if (!hit) return undefined;
  return {
    vbp: `Object=${hit.guidVer}; ${hit.ocx}`,
    frm: `Object = "${hit.guidVer}"; "${hit.ocx}"`,
  };
}

export function collectVbpObjectLines(project: VBProject, forms: Iterable<FormControl | undefined>): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  const add = (line: string) => {
    const key = line.toLowerCase();
    if (!seen.has(key)) { seen.add(key); out.push(line); }
  };

  for (const c of project.components) {
    if (!c.guid && !c.libName) continue;
    const known = resolveOcxHeader(c.libName, project.projectName);
    if (known) { add(known.vbp); continue; }
    if (c.guid && c.file) add(`Object=${c.guid}#1.0#0; ${c.file}`);
  }

  const walk = (ctl: FormControl) => {
    if (ctl.typeCode === 0xff || ctl.className.includes('.')) {
      const known = resolveOcxHeader(ctl.className, project.projectName);
      if (known) add(known.vbp);
    }
    for (const ch of ctl.children) walk(ch);
  };
  for (const root of forms) if (root) walk(root);
  return out;
}

// --- Binary .frx / .ctx Builder ------------------------------------------------------------

class FrxBuilder {
  private chunks: Uint8Array[] = [];
  private offset = 0;

  get size(): number { return this.offset; }

  private append(buf: Uint8Array): number {
    const at = this.offset;
    this.chunks.push(buf);
    this.offset += buf.length;
    return at;
  }

  /**
   * Append a VB6 picture/icon/cursor entry to the .frx/.ctx binary stream.
   * Format: <u32 totalLen (8 + data.length)> <'lt\0\0'> <u32 data.length> <data>
   */
  addPicture(data: Uint8Array): number {
    const total = 8 + data.length;
    const buf = new Uint8Array(4 + total);
    const dv = new DataView(buf.buffer);
    dv.setUint32(0, total, true);
    buf[4] = 0x6c; buf[5] = 0x74; buf[6] = 0x00; buf[7] = 0x00; // "lt\0\0"
    dv.setUint32(8, data.length, true);
    buf.set(data, 12);
    return this.append(buf);
  }

  /**
   * Append a VB6 ListBox/ComboBox List string array block to .frx/.ctx.
   * Format: <u16 count> <u16 maxLen> repeated(<u16 len> <ansi bytes>)
   */
  addStringList(items: string[]): number {
    const encoded = items.map(s => encodeAnsi(s));
    const maxLen = encoded.reduce((m, b) => Math.max(m, b.length), 0);
    const total = 4 + encoded.reduce((sum, b) => sum + 2 + b.length, 0);
    const buf = new Uint8Array(total);
    const dv = new DataView(buf.buffer);
    dv.setUint16(0, items.length, true);
    dv.setUint16(2, maxLen, true);
    let p = 4;
    for (const b of encoded) {
      dv.setUint16(p, b.length, true);
      buf.set(b, p + 2);
      p += 2 + b.length;
    }
    return this.append(buf);
  }

  /**
   * Append a long/multiline string property (>255 chars or containing CR/LF) to .frx/.ctx.
   * Format: <u32 byteLen> <ansi bytes>
   */
  addLongString(text: string): number {
    const b = encodeAnsi(text);
    const buf = new Uint8Array(4 + b.length);
    new DataView(buf.buffer).setUint32(0, b.length, true);
    buf.set(b, 4);
    return this.append(buf);
  }

  toUint8Array(): Uint8Array {
    const out = new Uint8Array(this.offset);
    let p = 0;
    for (const c of this.chunks) { out.set(c, p); p += c.length; }
    return out;
  }
}

function encodeAnsi(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    out[i] = c < 256 ? c : 0x3f; // '?'
  }
  return out;
}

function frxRef(frxFileName: string, offset: number): string {
  return `"${frxFileName}":${offset.toString(16).toUpperCase().padStart(4, '0')}`;
}

function vbStr(s: string): string {
  return '"' + s.replace(/\r\n|\r|\n/g, ' ').replace(/"/g, '""') + '"';
}

export interface FrmFrxResult {
  frm: string;
  frx?: Uint8Array;
  frxFileName?: string;
}

/**
 * Build VB6 IDE-compatible .frm / .ctl definition text together with its binary .frx / .ctx
 * resource file so embedded pictures, icons, lists, and multiline strings resolve natively.
 */
export function buildFrmWithFrx(
  project: VBProject,
  obj: VBObject,
  root: FormControl,
  frxFileName: string,
): FrmFrxResult {
  const frx = new FrxBuilder();
  const L: string[] = ['VERSION 5.00'];

  // Collect Object = lines from project components and known OCX catalog
  const compByLib = new Map<string, string>();
  for (const comp of project.components) {
    const lib = comp.libName.split('.')[0];
    if (!lib) continue;
    const known = resolveOcxHeader(lib, project.projectName);
    if (known) compByLib.set(lib.toLowerCase(), known.frm);
    else if (comp.guid && comp.file && !compByLib.has(lib.toLowerCase())) {
      compByLib.set(lib.toLowerCase(), `Object = "${comp.guid}#1.0#0"; "${comp.file}"`);
    }
  }
  const used = new Set<string>();
  const walkUsed = (c: FormControl) => {
    if (c.typeCode === 0xff || c.className.includes('.')) {
      const lib = c.className.split('.')[0];
      if (!/^vb$/i.test(lib) && lib.toLowerCase() !== project.projectName.toLowerCase()) {
        used.add(lib.toLowerCase());
        if (!compByLib.has(lib.toLowerCase())) {
          const known = resolveOcxHeader(lib, project.projectName);
          if (known) compByLib.set(lib.toLowerCase(), known.frm);
        }
      }
    }
    for (const ch of c.children) walkUsed(ch);
  };
  walkUsed(root);
  for (const u of used) if (compByLib.has(u)) L.push(compByLib.get(u)!);

  const emit = (c: FormControl, depth: number) => {
    const ind = '   '.repeat(depth);
    L.push(`${ind}Begin ${c.className} ${c.name}`);

    const picByProp = new Map<string, Uint8Array>();
    for (const pic of c.pictures) picByProp.set(pic.prop, pic.bytes);

    const renderedProps: { name: string; value: string }[] = [];
    for (const p of c.props) {
      if (picByProp.has(p.name)) {
        const off = frx.addPicture(picByProp.get(p.name)!);
        renderedProps.push({ name: p.name, value: frxRef(frxFileName, off) });
        continue;
      }
      if (p.name === 'List' && typeof p.value === 'string' && p.value.length > 0) {
        const items = [...p.value.matchAll(/"((?:[^"]|"")*)"/g)].map(m => m[1].replace(/""/g, '"'));
        if (items.length > 0) {
          const off = frx.addStringList(items);
          renderedProps.push({ name: 'List', value: frxRef(frxFileName, off) });
          continue;
        }
      }
      if (typeof p.raw === 'string' && (p.raw.length > 255 || /[\r\n]/.test(p.raw)) && (p.name === 'Text' || p.name === 'Caption')) {
        const off = frx.addLongString(p.raw);
        renderedProps.push({ name: p.name, value: frxRef(frxFileName, off) });
        continue;
      }
      renderedProps.push({ name: p.name, value: p.value });
    }

    if (c.font) {
      L.push(...renderedProps.filter(p => p.name < 'Font').map(p => `${ind}   ${p.name.padEnd(16)}=   ${p.value}`));
      L.push(`${ind}   BeginProperty Font`);
      L.push(`${ind}      Name            =   ${vbStr(c.font.name)}`);
      L.push(`${ind}      Size            =   ${c.font.size}`);
      L.push(`${ind}      Charset         =   ${c.font.charset}`);
      L.push(`${ind}      Weight          =   ${c.font.weight}`);
      L.push(`${ind}      Underline       =   ${c.font.underline ? -1 : 0}  'Underline`);
      L.push(`${ind}      Italic          =   ${c.font.italic ? -1 : 0}  'Italic`);
      L.push(`${ind}      Strikethrough   =   ${c.font.strike ? -1 : 0}  'Strikethrough`);
      L.push(`${ind}   EndProperty`);
      L.push(...renderedProps.filter(p => p.name >= 'Font').map(p => `${ind}   ${p.name.padEnd(16)}=   ${p.value}`));
    } else {
      L.push(...renderedProps.map(p => `${ind}   ${p.name.padEnd(16)}=   ${p.value}`));
    }
    if (c.partial) L.push(`${ind}   ' (some properties could not be decoded)`);
    if (c.typeCode === 0xff) L.push(`${ind}   ' (ActiveX property bag not decoded)`);
    for (const ch of c.children) emit(ch, depth + 1);
    L.push(`${ind}End`);
  };

  emit(root, 0);
  L.push(`Attribute VB_Name = "${obj.name}"`);
  L.push('Attribute VB_GlobalNameSpace = False');
  L.push('Attribute VB_Creatable = False');
  L.push('Attribute VB_PredeclaredId = True');
  L.push('Attribute VB_Exposed = False');

  return {
    frm: L.join('\r\n'),
    frx: frx.size > 0 ? frx.toUint8Array() : undefined,
    frxFileName: frx.size > 0 ? frxFileName : undefined,
  };
}

// --- Curated Win32 API Declare Signature Catalog -------------------------------------------

interface ApiSig {
  isSub?: boolean;
  vbName?: string;
  params: string;
  ret: string;
}

const KNOWN_WIN32_APIS: Record<string, ApiSig> = {
  // kernel32
  gettickcount:              { params: '', ret: 'Long' },
  sleep:                     { isSub: true, params: 'ByVal dwMilliseconds As Long', ret: '' },
  closehandle:               { params: 'ByVal hObject As Long', ret: 'Long' },
  getlasterror:              { params: '', ret: 'Long' },
  getcurrentprocessid:       { params: '', ret: 'Long' },
  getcurrentprocess:         { params: '', ret: 'Long' },
  getcurrentthreadid:        { params: '', ret: 'Long' },
  openprocess:               { params: 'ByVal dwDesiredAccess As Long, ByVal bInheritHandle As Long, ByVal dwProcessId As Long', ret: 'Long' },
  terminateprocess:          { params: 'ByVal hProcess As Long, ByVal uExitCode As Long', ret: 'Long' },
  readprocessmemory:         { params: 'ByVal hProcess As Long, ByVal lpBaseAddress As Long, ByRef lpBuffer As Any, ByVal nSize As Long, ByRef lpNumberOfBytesRead As Long', ret: 'Long' },
  writeprocessmemory:        { params: 'ByVal hProcess As Long, ByVal lpBaseAddress As Long, ByRef lpBuffer As Any, ByVal nSize As Long, ByRef lpNumberOfBytesWritten As Long', ret: 'Long' },
  createfilea:               { vbName: 'CreateFile', params: 'ByVal lpFileName As String, ByVal dwDesiredAccess As Long, ByVal dwShareMode As Long, ByVal lpSecurityAttributes As Long, ByVal dwCreationDisposition As Long, ByVal dwFlagsAndAttributes As Long, ByVal hTemplateFile As Long', ret: 'Long' },
  createfilew:               { params: 'ByVal lpFileName As Long, ByVal dwDesiredAccess As Long, ByVal dwShareMode As Long, ByVal lpSecurityAttributes As Long, ByVal dwCreationDisposition As Long, ByVal dwFlagsAndAttributes As Long, ByVal hTemplateFile As Long', ret: 'Long' },
  readfile:                  { params: 'ByVal hFile As Long, ByRef lpBuffer As Any, ByVal nNumberOfBytesToRead As Long, ByRef lpNumberOfBytesRead As Long, ByVal lpOverlapped As Long', ret: 'Long' },
  writefile:                 { params: 'ByVal hFile As Long, ByRef lpBuffer As Any, ByVal nNumberOfBytesToWrite As Long, ByRef lpNumberOfBytesWritten As Long, ByVal lpOverlapped As Long', ret: 'Long' },
  getfilesize:               { params: 'ByVal hFile As Long, ByRef lpFileSizeHigh As Long', ret: 'Long' },
  getfileattributesa:        { vbName: 'GetFileAttributes', params: 'ByVal lpFileName As String', ret: 'Long' },
  getfileattributesw:        { params: 'ByVal lpFileName As Long', ret: 'Long' },
  setfileattributesa:        { vbName: 'SetFileAttributes', params: 'ByVal lpFileName As String, ByVal dwFileAttributes As Long', ret: 'Long' },
  setfileattributesw:        { params: 'ByVal lpFileName As Long, ByVal dwFileAttributes As Long', ret: 'Long' },
  deletefilea:               { vbName: 'DeleteFile', params: 'ByVal lpFileName As String', ret: 'Long' },
  deletefilew:               { params: 'ByVal lpFileName As Long', ret: 'Long' },
  copyfilea:                 { vbName: 'CopyFile', params: 'ByVal lpExistingFileName As String, ByVal lpNewFileName As String, ByVal bFailIfExists As Long', ret: 'Long' },
  movefilea:                 { vbName: 'MoveFile', params: 'ByVal lpExistingFileName As String, ByVal lpNewFileName As String', ret: 'Long' },
  getmodulehandlea:          { vbName: 'GetModuleHandle', params: 'ByVal lpModuleName As String', ret: 'Long' },
  getmodulefilenamea:        { vbName: 'GetModuleFileName', params: 'ByVal hModule As Long, ByVal lpFileName As String, ByVal nSize As Long', ret: 'Long' },
  loadlibrarya:              { vbName: 'LoadLibrary', params: 'ByVal lpLibFileName As String', ret: 'Long' },
  freelibrary:               { params: 'ByVal hLibModule As Long', ret: 'Long' },
  getprocaddress:            { params: 'ByVal hModule As Long, ByVal lpProcName As String', ret: 'Long' },
  getwindowsdirectorya:      { vbName: 'GetWindowsDirectory', params: 'ByVal lpBuffer As String, ByVal nSize As Long', ret: 'Long' },
  getsystemdirectorya:       { vbName: 'GetSystemDirectory', params: 'ByVal lpBuffer As String, ByVal nSize As Long', ret: 'Long' },
  gettemppatha:              { vbName: 'GetTempPath', params: 'ByVal nBufferLength As Long, ByVal lpBuffer As String', ret: 'Long' },
  getdrivetypea:             { vbName: 'GetDriveType', params: 'ByVal nDrive As String', ret: 'Long' },
  getlogicaldrivestringsa:   { vbName: 'GetLogicalDriveStrings', params: 'ByVal nBufferLength As Long, ByVal lpBuffer As String', ret: 'Long' },
  getprivateprofilestringa:  { vbName: 'GetPrivateProfileString', params: 'ByVal lpApplicationName As String, ByVal lpKeyName As Any, ByVal lpDefault As String, ByVal lpReturnedString As String, ByVal nSize As Long, ByVal lpFileName As String', ret: 'Long' },
  writeprivateprofilestringa:{ vbName: 'WritePrivateProfileString', params: 'ByVal lpApplicationName As String, ByVal lpKeyName As Any, ByVal lpString As Any, ByVal lpFileName As String', ret: 'Long' },
  rtlmovememory:             { isSub: true, vbName: 'CopyMemory', params: 'ByRef Destination As Any, ByRef Source As Any, ByVal Length As Long', ret: '' },
  rtlzeromemory:             { isSub: true, vbName: 'ZeroMemory', params: 'ByRef Destination As Any, ByVal Length As Long', ret: '' },
  createtoolhelp32snapshot:  { params: 'ByVal dwFlags As Long, ByVal th32ProcessID As Long', ret: 'Long' },
  process32first:            { params: 'ByVal hSnapshot As Long, ByRef lppe As Any', ret: 'Long' },
  process32next:             { params: 'ByVal hSnapshot As Long, ByRef lppe As Any', ret: 'Long' },
  createmutexa:              { vbName: 'CreateMutex', params: 'ByVal lpMutexAttributes As Long, ByVal bInitialOwner As Long, ByVal lpName As String', ret: 'Long' },
  waitforsingleobject:       { params: 'ByVal hHandle As Long, ByVal dwMilliseconds As Long', ret: 'Long' },
  getversionexa:             { vbName: 'GetVersionEx', params: 'ByRef lpVersionInformation As Any', ret: 'Long' },
  createprocessa:            { vbName: 'CreateProcess', params: 'ByVal lpApplicationName As String, ByVal lpCommandLine As String, ByVal lpProcessAttributes As Long, ByVal lpThreadAttributes As Long, ByVal bInheritHandles As Long, ByVal dwCreationFlags As Long, ByVal lpEnvironment As Long, ByVal lpCurrentDirectory As String, ByRef lpStartupInfo As Any, ByRef lpProcessInformation As Any', ret: 'Long' },

  // user32
  findwindowa:               { vbName: 'FindWindow', params: 'ByVal lpClassName As String, ByVal lpWindowName As String', ret: 'Long' },
  findwindowexa:             { vbName: 'FindWindowEx', params: 'ByVal hWnd1 As Long, ByVal hWnd2 As Long, ByVal lpsz1 As String, ByVal lpsz2 As String', ret: 'Long' },
  sendmessagea:              { vbName: 'SendMessage', params: 'ByVal hwnd As Long, ByVal wMsg As Long, ByVal wParam As Long, ByRef lParam As Any', ret: 'Long' },
  sendmessagew:              { params: 'ByVal hwnd As Long, ByVal wMsg As Long, ByVal wParam As Long, ByVal lParam As Long', ret: 'Long' },
  postmessagea:              { vbName: 'PostMessage', params: 'ByVal hwnd As Long, ByVal wMsg As Long, ByVal wParam As Long, ByVal lParam As Long', ret: 'Long' },
  showwindow:                { params: 'ByVal hwnd As Long, ByVal nCmdShow As Long', ret: 'Long' },
  setwindowpos:              { params: 'ByVal hwnd As Long, ByVal hWndInsertAfter As Long, ByVal x As Long, ByVal y As Long, ByVal cx As Long, ByVal cy As Long, ByVal wFlags As Long', ret: 'Long' },
  getwindowlonga:            { vbName: 'GetWindowLong', params: 'ByVal hwnd As Long, ByVal nIndex As Long', ret: 'Long' },
  setwindowlonga:            { vbName: 'SetWindowLong', params: 'ByVal hwnd As Long, ByVal nIndex As Long, ByVal dwNewLong As Long', ret: 'Long' },
  getforegroundwindow:       { params: '', ret: 'Long' },
  setforegroundwindow:       { params: 'ByVal hwnd As Long', ret: 'Long' },
  getwindowtexta:            { vbName: 'GetWindowText', params: 'ByVal hwnd As Long, ByVal lpString As String, ByVal cch As Long', ret: 'Long' },
  setwindowtexta:            { vbName: 'SetWindowText', params: 'ByVal hwnd As Long, ByVal lpString As String', ret: 'Long' },
  getwindowrect:             { params: 'ByVal hwnd As Long, ByRef lpRect As Any', ret: 'Long' },
  getclientrect:             { params: 'ByVal hwnd As Long, ByRef lpRect As Any', ret: 'Long' },
  releasecapture:            { params: '', ret: 'Long' },
  getcursorpos:              { params: 'ByRef lpPoint As Any', ret: 'Long' },
  getasynckeystate:          { params: 'ByVal vKey As Long', ret: 'Integer' },
  messageboxa:               { vbName: 'MessageBox', params: 'ByVal hwnd As Long, ByVal lpText As String, ByVal lpCaption As String, ByVal wType As Long', ret: 'Long' },
  messageboxw:               { params: 'ByVal hwnd As Long, ByVal lpText As Long, ByVal lpCaption As Long, ByVal wType As Long', ret: 'Long' },
  getsystemmetrics:          { params: 'ByVal nIndex As Long', ret: 'Long' },
  getdc:                     { params: 'ByVal hwnd As Long', ret: 'Long' },
  releasedc:                 { params: 'ByVal hwnd As Long, ByVal hdc As Long', ret: 'Long' },
  destroyicon:               { params: 'ByVal hIcon As Long', ret: 'Long' },
  setlayeredwindowattributes:{ params: 'ByVal hwnd As Long, ByVal crKey As Long, ByVal bAlpha As Byte, ByVal dwFlags As Long', ret: 'Long' },
  registerhotkey:            { params: 'ByVal hwnd As Long, ByVal id As Long, ByVal fsModifiers As Long, ByVal vk As Long', ret: 'Long' },
  unregisterhotkey:          { params: 'ByVal hwnd As Long, ByVal id As Long', ret: 'Long' },
  callwindowproca:           { vbName: 'CallWindowProc', params: 'ByVal lpPrevWndFunc As Long, ByVal hwnd As Long, ByVal Msg As Long, ByVal wParam As Long, ByVal lParam As Long', ret: 'Long' },

  // advapi32
  regopenkeyexa:             { vbName: 'RegOpenKeyEx', params: 'ByVal hKey As Long, ByVal lpSubKey As String, ByVal ulOptions As Long, ByVal samDesired As Long, ByRef phkResult As Long', ret: 'Long' },
  regcreatekeyexa:           { vbName: 'RegCreateKeyEx', params: 'ByVal hKey As Long, ByVal lpSubKey As String, ByVal Reserved As Long, ByVal lpClass As String, ByVal dwOptions As Long, ByVal samDesired As Long, ByVal lpSecurityAttributes As Long, ByRef phkResult As Long, ByRef lpdwDisposition As Long', ret: 'Long' },
  regqueryvalueexa:          { vbName: 'RegQueryValueEx', params: 'ByVal hKey As Long, ByVal lpValueName As String, ByVal lpReserved As Long, ByRef lpType As Long, ByRef lpData As Any, ByRef lpcbData As Long', ret: 'Long' },
  regsetvalueexa:            { vbName: 'RegSetValueEx', params: 'ByVal hKey As Long, ByVal lpValueName As String, ByVal Reserved As Long, ByVal dwType As Long, ByRef lpData As Any, ByVal cbData As Long', ret: 'Long' },
  regdeletevaluea:           { vbName: 'RegDeleteValue', params: 'ByVal hKey As Long, ByVal lpValueName As String', ret: 'Long' },
  regdeletekeya:             { vbName: 'RegDeleteKey', params: 'ByVal hKey As Long, ByVal lpSubKey As String', ret: 'Long' },
  regclosekey:               { params: 'ByVal hKey As Long', ret: 'Long' },
  getusernamea:              { vbName: 'GetUserName', params: 'ByVal lpBuffer As String, ByRef nSize As Long', ret: 'Long' },

  // shell32
  shellexecutea:             { vbName: 'ShellExecute', params: 'ByVal hwnd As Long, ByVal lpOperation As String, ByVal lpFile As String, ByVal lpParameters As String, ByVal lpDirectory As String, ByVal nShowCmd As Long', ret: 'Long' },
  shellexecutew:             { params: 'ByVal hwnd As Long, ByVal lpOperation As Long, ByVal lpFile As Long, ByVal lpParameters As Long, ByVal lpDirectory As Long, ByVal nShowCmd As Long', ret: 'Long' },
  shell_notifyicona:         { vbName: 'Shell_NotifyIcon', params: 'ByVal dwMessage As Long, ByRef pnid As Any', ret: 'Long' },
  shgetfileinfoa:            { vbName: 'SHGetFileInfo', params: 'ByVal pszPath As String, ByVal dwFileAttributes As Long, ByRef psfi As Any, ByVal cbFileInfo As Long, ByVal uFlags As Long', ret: 'Long' },
  shgetspecialfolderpatha:   { vbName: 'SHGetSpecialFolderPath', params: 'ByVal hwndOwner As Long, ByVal lpszPath As String, ByVal nFolder As Long, ByVal fCreate As Long', ret: 'Long' },

  // gdi32
  bitblt:                    { params: 'ByVal hDestDC As Long, ByVal x As Long, ByVal y As Long, ByVal nWidth As Long, ByVal nHeight As Long, ByVal hSrcDC As Long, ByVal xSrc As Long, ByVal ySrc As Long, ByVal dwRop As Long', ret: 'Long' },
  stretchblt:                { params: 'ByVal hdc As Long, ByVal x As Long, ByVal y As Long, ByVal nWidth As Long, ByVal nHeight As Long, ByVal hSrcDC As Long, ByVal xSrc As Long, ByVal ySrc As Long, ByVal nSrcWidth As Long, ByVal nSrcHeight As Long, ByVal dwRop As Long', ret: 'Long' },
  createcompatibledc:        { params: 'ByVal hdc As Long', ret: 'Long' },
  createcompatiblebitmap:    { params: 'ByVal hdc As Long, ByVal nWidth As Long, ByVal nHeight As Long', ret: 'Long' },
  selectobject:              { params: 'ByVal hdc As Long, ByVal hObject As Long', ret: 'Long' },
  deleteobject:              { params: 'ByVal hObject As Long', ret: 'Long' },
  deletedc:                  { params: 'ByVal hdc As Long', ret: 'Long' },
  createroundrectrgn:        { params: 'ByVal X1 As Long, ByVal Y1 As Long, ByVal X2 As Long, ByVal Y2 As Long, ByVal X3 As Long, ByVal Y3 As Long', ret: 'Long' },
  setwindowrgn:              { params: 'ByVal hwnd As Long, ByVal hRgn As Long, ByVal bRedraw As Long', ret: 'Long' },

  // urlmon / wininet / winmm
  urldownloadtofilea:        { vbName: 'URLDownloadToFile', params: 'ByVal pCaller As Long, ByVal szURL As String, ByVal szFileName As String, ByVal dwReserved As Long, ByVal lpfnCB As Long', ret: 'Long' },
  internetgetconnectedstate: { params: 'ByRef lpdwFlags As Long, ByVal dwReserved As Long', ret: 'Long' },
  playsounda:                { vbName: 'PlaySound', params: 'ByVal lpszName As String, ByVal hModule As Long, ByVal dwFlags As Long', ret: 'Long' },
};

function sanitizeVbIdent(name: string): string {
  const cleaned = name.replace(/[^A-Za-z0-9_]/g, '_');
  return !cleaned || /^[0-9]/.test(cleaned) ? `Api_${cleaned}` : cleaned;
}

export function formatDeclareStatement(d: Pick<VBDeclare, 'lib' | 'func'>): { vbName: string; line: string } {
  const dll = d.lib.trim().replace(/["\r\n]/g, '');
  const func = d.func.trim().replace(/["\r\n]/g, '');
  const safe = sanitizeVbIdent(func);
  const sig = KNOWN_WIN32_APIS[func.toLowerCase()];
  if (sig) {
    const vbName = sig.vbName ?? safe;
    const aliasClause = vbName.toLowerCase() !== func.toLowerCase() ? ` Alias "${func}"` : '';
    const kind = sig.isSub ? 'Sub' : 'Function';
    const retClause = sig.isSub ? '' : ` As ${sig.ret}`;
    return {
      vbName,
      line: `Public Declare ${kind} ${vbName} Lib "${dll}"${aliasClause} (${sig.params})${retClause}`,
    };
  }
  const aliasClause = safe.toLowerCase() !== func.toLowerCase() ? ` Alias "${func}"` : '';
  return {
    vbName: safe,
    line: `Public Declare Function ${safe} Lib "${dll}"${aliasClause} () As Long`,
  };
}

export function generateWin32ApiModule(declares: Pick<VBDeclare, 'lib' | 'func'>[]): string {
  const lines: string[] = [
    'Attribute VB_Name = "modWin32Api"',
    'Option Explicit',
    '',
    "' Reconstructed Win32 / External DLL API Declarations",
  ];
  const emitted = new Set<string>();
  for (const d of declares) {
    if (!d.lib || !d.func) continue;
    const { vbName, line } = formatDeclareStatement(d);
    const key = vbName.toLowerCase();
    if (!emitted.has(key)) {
      emitted.add(key);
      lines.push(line);
    }
  }
  return lines.join('\r\n') + '\r\n';
}

// --- PE VersionInfo & 32-bit .res File Builder ---------------------------------------------

export interface PeVersionInfo {
  major: number;
  minor: number;
  build: number;
  revision: number;
  companyName: string;
  fileDescription: string;
  legalCopyright: string;
  productName: string;
}

export function parsePeVersionInfo(img: Image): PeVersionInfo | undefined {
  const entry = img.resources.find(r => r.type === 'VERSION' && r.size >= 52);
  if (!entry) return undefined;
  const data = img.slice(img.imageBase + entry.rva, entry.size);
  if (data.length < 52) return undefined;
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);

  const info: PeVersionInfo = {
    major: 0, minor: 0, build: 0, revision: 0,
    companyName: '', fileDescription: '', legalCopyright: '', productName: '',
  };

  let foundFixed = false;
  for (let i = 0; i <= data.length - 52; i += 2) {
    if (dv.getUint32(i, true) === 0xfeef04bd) {
      const ms = dv.getUint32(i + 8, true);
      const ls = dv.getUint32(i + 12, true);
      info.major = (ms >>> 16) & 0xffff;
      info.minor = ms & 0xffff;
      info.build = (ls >>> 16) & 0xffff;
      info.revision = ls & 0xffff;
      foundFixed = true;
      break;
    }
  }

  info.companyName = extractVersionString(data, 'CompanyName');
  info.fileDescription = extractVersionString(data, 'FileDescription');
  info.legalCopyright = extractVersionString(data, 'LegalCopyright');
  info.productName = extractVersionString(data, 'ProductName');

  if (!foundFixed && !info.companyName && !info.fileDescription && !info.legalCopyright && !info.productName) {
    return undefined;
  }
  return info;
}

function extractVersionString(data: Uint8Array, key: string): string {
  const needle = new Uint8Array((key.length + 1) * 2);
  for (let i = 0; i < key.length; i++) needle[i * 2] = key.charCodeAt(i);
  const dec = new TextDecoder('utf-16le');

  for (let i = 0; i <= data.length - needle.length - 4; i += 2) {
    let ok = true;
    for (let k = 0; k < needle.length; k++) {
      if (data[i + k] !== needle[k]) { ok = false; break; }
    }
    if (!ok) continue;
    let p = i + needle.length;
    while (p % 4 !== 0 && p < data.length) p++;
    if (p + 2 > data.length) return '';
    let end = p;
    while (end + 1 < data.length && (data[end] !== 0 || data[end + 1] !== 0)) {
      end += 2;
      if (end - p > 512) break;
    }
    return end > p ? dec.decode(data.subarray(p, end)).trim() : '';
  }
  return '';
}

const RES_TYPE_IDS: Record<string, number> = {
  CURSOR: 1, BITMAP: 2, ICON: 3, MENU: 4, DIALOG: 5, STRING: 6, FONTDIR: 7, FONT: 8,
  ACCELERATOR: 9, RCDATA: 10, MESSAGETABLE: 11, GROUP_CURSOR: 12, GROUP_ICON: 14, VERSION: 16, MANIFEST: 24,
};

function encodeResIdOrName(label: string, isType: boolean): Uint8Array {
  const id = isType ? (RES_TYPE_IDS[label] ?? (/^\d+$/.test(label) ? parseInt(label, 10) : NaN)) : (/^\d+$/.test(label) ? parseInt(label, 10) : NaN);
  if (!Number.isNaN(id) && id >= 0 && id <= 0xffff) {
    const b = new Uint8Array(4);
    const dv = new DataView(b.buffer);
    dv.setUint16(0, 0xffff, true);
    dv.setUint16(2, id, true);
    return b;
  }
  const up = label.toUpperCase();
  const b = new Uint8Array((up.length + 1) * 2);
  const dv = new DataView(b.buffer);
  for (let i = 0; i < up.length; i++) dv.setUint16(i * 2, up.charCodeAt(i), true);
  return b;
}

/**
 * Serialize custom Win32 PE resources into a standard 32-bit .res file compatible with VB6 IDE.
 * Excludes RT_VERSION and default main icon ID 1 to avoid CVT1100 duplicate resource errors.
 */
export function buildVb6ResFile(img: Image): Uint8Array | undefined {
  const filtered: { entry: ResourceEntry; data: Uint8Array }[] = [];
  for (const r of img.resources) {
    if (r.size <= 0 || r.size > 16 * 1024 * 1024) continue;
    if (r.type === 'VERSION') continue;
    if ((r.type === 'ICON' || r.type === 'GROUP_ICON') && r.name === '1') continue;
    const data = img.slice(img.imageBase + r.rva, r.size);
    if (data.length > 0) filtered.push({ entry: r, data });
  }
  if (!filtered.length) return undefined;

  const chunks: Uint8Array[] = [];
  // 32-byte empty 32-bit RES header
  const emptyHdr = new Uint8Array(32);
  const edv = new DataView(emptyHdr.buffer);
  edv.setUint32(0, 0, true);
  edv.setUint32(4, 0x20, true);
  edv.setUint16(8, 0xffff, true);
  edv.setUint16(12, 0xffff, true);
  chunks.push(emptyHdr);

  for (const { entry, data } of filtered) {
    const typeEnc = encodeResIdOrName(entry.type, true);
    const nameEnc = encodeResIdOrName(entry.name, false);
    const tnLen = typeEnc.length + nameEnc.length;
    const tnPad = (4 - (tnLen % 4)) % 4;
    const hdrSize = 8 + tnLen + tnPad + 16;
    const dataPad = (4 - (data.length % 4)) % 4;

    const rec = new Uint8Array(hdrSize + data.length + dataPad);
    const dv = new DataView(rec.buffer);
    dv.setUint32(0, data.length, true);
    dv.setUint32(4, hdrSize, true);
    rec.set(typeEnc, 8);
    rec.set(nameEnc, 8 + typeEnc.length);
    const meta = 8 + tnLen + tnPad;
    dv.setUint32(meta, 0, true); // DataVersion
    dv.setUint16(meta + 4, 0x1030, true); // MemoryFlags (MOVEABLE | PURE | DISCARDABLE)
    dv.setUint16(meta + 6, entry.lang || 1033, true); // LanguageId
    dv.setUint32(meta + 8, 0, true); // Version
    dv.setUint32(meta + 12, 0, true); // Characteristics
    rec.set(data, hdrSize);
    chunks.push(rec);
  }

  const total = chunks.reduce((s, c) => s + c.length, 0);
  const out = new Uint8Array(total);
  let p = 0;
  for (const c of chunks) { out.set(c, p); p += c.length; }
  return out;
}
