// Explicit, pure runtime stubs for the internal P-Code tracing simulator.
// Never executes target binaries or external DLLs; unsupported calls return
// explicit symbolic values so fabricated results are never presented as facts.

export interface SimValue {
  kind: 'int' | 'float' | 'str' | 'bool' | 'obj' | 'empty' | 'null' | 'nothing' | 'ref' | 'symbolic';
  value?: number | string | boolean;
  refOff?: number;
  label?: string;
}

export function simInt(v: number): SimValue { return { kind: 'int', value: v | 0 }; }
export function simFloat(v: number): SimValue { return { kind: 'float', value: v }; }
export function simStr(v: string): SimValue { return { kind: 'str', value: v }; }
export function simBool(v: boolean): SimValue { return { kind: 'bool', value: v }; }
export function simSym(label: string): SimValue { return { kind: 'symbolic', label }; }

export function toNumber(v: SimValue | undefined): number {
  if (!v) return 0;
  if (v.kind === 'int' || v.kind === 'float') return Number(v.value ?? 0);
  if (v.kind === 'bool') return v.value ? -1 : 0;
  if (v.kind === 'str') { const n = Number(v.value); return Number.isFinite(n) ? n : 0; }
  return 0;
}

export function toStringVal(v: SimValue | undefined): string {
  if (!v) return '';
  if (v.kind === 'str') return String(v.value ?? '');
  if (v.kind === 'int' || v.kind === 'float') return String(v.value ?? 0);
  if (v.kind === 'bool') return v.value ? 'True' : 'False';
  if (v.kind === 'empty') return '';
  if (v.kind === 'null') return 'Null';
  if (v.kind === 'nothing') return 'Nothing';
  return v.label ?? '<symbolic>';
}

export function toBoolVal(v: SimValue | undefined): boolean {
  if (!v) return false;
  if (v.kind === 'bool') return Boolean(v.value);
  if (v.kind === 'int' || v.kind === 'float') return Number(v.value ?? 0) !== 0;
  if (v.kind === 'str') return String(v.value ?? '').length > 0;
  return v.kind === 'obj';
}

export function formatSimValue(v: SimValue | undefined): string {
  if (!v) return '<undefined>';
  switch (v.kind) {
    case 'int': return `${v.value} (0x${((Number(v.value) >>> 0)).toString(16).toUpperCase()})`;
    case 'float': return String(v.value);
    case 'str': return JSON.stringify(String(v.value ?? ''));
    case 'bool': return v.value ? 'True (-1)' : 'False (0)';
    case 'empty': return 'Empty';
    case 'null': return 'Null';
    case 'nothing': return 'Nothing';
    case 'obj': return v.label ?? 'Object';
    case 'ref': return `&${v.label ?? `bp${v.refOff}`}`;
    case 'symbolic': return `<sym: ${v.label ?? '?'}>`;
  }
}

export interface StubResult {
  handled: boolean;
  returnValue?: SimValue;
  note: string;
}

type StubFn = (args: SimValue[]) => StubResult;

const STUBS: Record<string, StubFn> = {
  len: args => ({ handled: true, returnValue: simInt(toStringVal(args[0]).length), note: 'stub: Len' }),
  ucase: args => ({ handled: true, returnValue: simStr(toStringVal(args[0]).toUpperCase()), note: 'stub: UCase' }),
  lcase: args => ({ handled: true, returnValue: simStr(toStringVal(args[0]).toLowerCase()), note: 'stub: LCase' }),
  trim: args => ({ handled: true, returnValue: simStr(toStringVal(args[0]).trim()), note: 'stub: Trim' }),
  ltrim: args => ({ handled: true, returnValue: simStr(toStringVal(args[0]).trimStart()), note: 'stub: LTrim' }),
  rtrim: args => ({ handled: true, returnValue: simStr(toStringVal(args[0]).trimEnd()), note: 'stub: RTrim' }),
  left: args => ({ handled: true, returnValue: simStr(toStringVal(args[0]).slice(0, Math.max(0, toNumber(args[1])))), note: 'stub: Left' }),
  right: args => {
    const s = toStringVal(args[0]);
    const n = Math.max(0, toNumber(args[1]));
    return { handled: true, returnValue: simStr(n >= s.length ? s : s.slice(s.length - n)), note: 'stub: Right' };
  },
  mid: args => {
    const s = toStringVal(args[0]);
    const start = Math.max(1, toNumber(args[1])) - 1;
    const len = args.length >= 3 ? Math.max(0, toNumber(args[2])) : s.length;
    return { handled: true, returnValue: simStr(s.slice(start, start + len)), note: 'stub: Mid' };
  },
  asc: args => {
    const s = toStringVal(args[0]);
    return { handled: true, returnValue: simInt(s.length ? s.charCodeAt(0) : 0), note: 'stub: Asc' };
  },
  chr: args => ({ handled: true, returnValue: simStr(String.fromCharCode(toNumber(args[0]) & 0xff)), note: 'stub: Chr' }),
  hex: args => ({ handled: true, returnValue: simStr((toNumber(args[0]) >>> 0).toString(16).toUpperCase()), note: 'stub: Hex' }),
  oct: args => ({ handled: true, returnValue: simStr((toNumber(args[0]) >>> 0).toString(8)), note: 'stub: Oct' }),
  val: args => ({ handled: true, returnValue: simFloat(parseFloat(toStringVal(args[0])) || 0), note: 'stub: Val' }),
  str: args => ({ handled: true, returnValue: simStr(String(toNumber(args[0]))), note: 'stub: Str' }),
  abs: args => ({ handled: true, returnValue: simFloat(Math.abs(toNumber(args[0]))), note: 'stub: Abs' }),
  sgn: args => ({ handled: true, returnValue: simInt(Math.sign(toNumber(args[0]))), note: 'stub: Sgn' }),
  int: args => ({ handled: true, returnValue: simInt(Math.floor(toNumber(args[0]))), note: 'stub: Int' }),
  fix: args => ({ handled: true, returnValue: simInt(Math.trunc(toNumber(args[0]))), note: 'stub: Fix' }),
  instr: args => {
    const hay = toStringVal(args[0]);
    const needle = toStringVal(args[1]);
    const idx = hay.indexOf(needle);
    return { handled: true, returnValue: simInt(idx >= 0 ? idx + 1 : 0), note: 'stub: InStr' };
  },
  msgbox: args => ({
    handled: true,
    returnValue: simInt(1), // vbOK
    note: `stub: MsgBox(${args.map(formatSimValue).join(', ')}) -> vbOK (1)`,
  }),
};

export function invokeRuntimeStub(rawName: string, args: SimValue[]): StubResult {
  const clean = rawName
    .replace(/^rtc/i, '')
    .replace(/^__vba/i, '')
    .replace(/(Bstr|Var|Str|I2|I4|R4|R8)\$?$/i, '')
    .replace(/\$$/, '')
    .toLowerCase();
  const fn = STUBS[clean] ?? STUBS[rawName.replace(/\$$/, '').toLowerCase()];
  if (fn) return fn(args);
  return {
    handled: false,
    returnValue: simSym(`ret(${rawName})`),
    note: `external stub (not executed): ${rawName}(${args.map(formatSimValue).join(', ')})`,
  };
}
