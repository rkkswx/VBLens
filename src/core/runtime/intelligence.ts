// VB5/VB6 Runtime Intelligence Knowledge Base (MSVBVM60.DLL / MSVBVM50.DLL).
// Maps every runtime export (by name or VB5/VB6 ordinal) to its category,
// VB6 syntax equivalent, calling convention, parameter signature, return type,
// internal behavior, side effects, security/RE risk tag, and related functions.

import table from '../data/msvbvm.json';
import type { Analysis } from '../analysis/analysis';
import type { Image } from '../pe/pe';

export type RuntimeCategory =
  | 'String'
  | 'Variant'
  | 'Array'
  | 'COM / Object'
  | 'Math & FPU'
  | 'Date & Time'
  | 'File I/O'
  | 'Conversion'
  | 'Control Flow & Error'
  | 'Memory & Low-Level'
  | 'UI & System'
  | 'Registry'
  | 'Financial'
  | 'Runtime Engine';

export type RuntimeSideEffect =
  | 'allocates_memory'
  | 'frees_memory'
  | 'mutates_arg'
  | 'com_refcount'
  | 'file_io'
  | 'registry_io'
  | 'process_exec'
  | 'ui_dialog'
  | 'error_trap'
  | 'direct_memory';

export type RuntimeRiskTag =
  | 'BENIGN'
  | 'MEMORY_UNSAFE'
  | 'COM_DYNAMIC'
  | 'PROCESS_EXEC'
  | 'FILESYSTEM'
  | 'REGISTRY';

export interface RuntimeFuncInfo {
  name: string;
  vb6Ordinal?: number;
  vb5Ordinal?: number;
  category: RuntimeCategory;
  vbEquivalent: string;
  callingConvention: '__stdcall' | '__cdecl' | '__fastcall' | 'special';
  params: string[];
  returnType: string;
  behavior: string;
  sideEffects: RuntimeSideEffect[];
  riskTag: RuntimeRiskTag;
  related: string[];
  /** True when metadata is hand-curated; false when synthesized from MSVBVM naming conventions. */
  curated: boolean;
}

export interface BinaryRuntimeUsage {
  info: RuntimeFuncInfo;
  iat: number;
  uses: number;
  refs: number[];
}

export interface BinaryRuntimeProfile {
  dll: string;
  totalUsed: number;
  totalCalls: number;
  byCategory: Record<string, number>;
  byRisk: Record<RuntimeRiskTag, number>;
  flagged: BinaryRuntimeUsage[];
  items: BinaryRuntimeUsage[];
}

interface CuratedSpec {
  category: RuntimeCategory;
  vbEquivalent: string;
  callingConvention?: RuntimeFuncInfo['callingConvention'];
  params: string[];
  returnType: string;
  behavior: string;
  sideEffects?: RuntimeSideEffect[];
  riskTag?: RuntimeRiskTag;
  related?: string[];
}

const CURATED: Record<string, CuratedSpec> = {
  // --- Runtime Engine & Startup ---
  ThunRTMain: {
    category: 'Runtime Engine',
    vbEquivalent: 'Entry Point (VB6 Startup)',
    params: ['vbHeader: VBHeader*'],
    returnType: 'Long',
    behavior: 'Initializes the VB6 apartment, COM runtime, global objects, and dispatches either Sub Main or the startup Form.',
    related: ['__vbaEnd', '__vbaStopExe', 'ProcCallEngine', 'MethCallEngine'],
  },
  ProcCallEngine: {
    category: 'Runtime Engine',
    vbEquivalent: 'P-Code Procedure Dispatch',
    callingConvention: 'special',
    params: ['procInfo: PCodeProcInfo* (in EDX)'],
    returnType: 'Variant / Any',
    behavior: 'Transfers execution into the MSVBVM60 P-Code virtual machine for a module or standard procedure.',
    related: ['MethCallEngine', 'ThunRTMain'],
  },
  MethCallEngine: {
    category: 'Runtime Engine',
    vbEquivalent: 'P-Code COM Method Dispatch',
    callingConvention: 'special',
    params: ['procInfo: PCodeProcInfo* (in EDX)', 'this: Object*'],
    returnType: 'HRESULT',
    behavior: 'Executes a COM/Form/Class method compiled to P-Code via the MSVBVM60 VM.',
    related: ['ProcCallEngine', 'ThunRTMain'],
  },
  DllFunctionCall: {
    category: 'Runtime Engine',
    vbEquivalent: 'Declare Function / Sub (Dynamic LoadLibrary + GetProcAddress)',
    params: ['declareInfo: ExternalDllInfo*'],
    returnType: 'FARPROC (in EAX)',
    behavior: 'Lazily loads the target DLL via LoadLibraryA and resolves the exported API via GetProcAddress, caching the function pointer in the VB6 declare stub.',
    sideEffects: ['error_trap'],
    riskTag: 'PROCESS_EXEC',
    related: ['__vbaSetSystemError', 'rtcShell'],
  },
  __vbaSetSystemError: {
    category: 'Control Flow & Error',
    vbEquivalent: 'Err.LastDllError = GetLastError()',
    params: [],
    returnType: 'Void',
    behavior: 'Captures Win32 GetLastError() after a Declare API call into the VB6 Err.LastDllError property.',
    related: ['DllFunctionCall', 'rtcErrObj'],
  },
  __vbaExceptHandler: {
    category: 'Control Flow & Error',
    vbEquivalent: 'SEH / On Error Frame Handler',
    callingConvention: '__cdecl',
    params: ['excRecord: EXCEPTION_RECORD*', 'frame: void*', 'ctx: CONTEXT*', 'disp: void*'],
    returnType: 'Long',
    behavior: 'Structured Exception Handler installed in every VB6 procedure prolog to translate runtime traps and unwind locals/objects on error.',
    sideEffects: ['error_trap'],
    related: ['__vbaOnError', '__vbaResume', '__vbaExitProc'],
  },
  __vbaOnError: {
    category: 'Control Flow & Error',
    vbEquivalent: 'On Error GoTo / Resume Next',
    params: ['mode: Long (0=Off, -1=Resume Next, >0=LabelIndex)'],
    returnType: 'Void',
    behavior: 'Updates the active error-handler state in the current procedure exception frame.',
    sideEffects: ['error_trap'],
    related: ['__vbaExceptHandler', '__vbaResume', '__vbaError'],
  },
  __vbaResume: {
    category: 'Control Flow & Error',
    vbEquivalent: 'Resume / Resume Next',
    params: ['mode: Long'],
    returnType: 'Void',
    behavior: 'Clears the active error state and transfers control back to the faulting line or next statement.',
    sideEffects: ['error_trap'],
    related: ['__vbaOnError', '__vbaExceptHandler'],
  },
  __vbaError: {
    category: 'Control Flow & Error',
    vbEquivalent: 'Err.Raise',
    params: ['errNumber: Long'],
    returnType: 'Void (no return)',
    behavior: 'Raises a VB6 runtime error code and unwinds to the active __vbaExceptHandler.',
    sideEffects: ['error_trap'],
    related: ['__vbaErrorOverflow', '__vbaGenerateBoundsError', '__vbaHresultCheckObj'],
  },
  __vbaErrorOverflow: {
    category: 'Control Flow & Error',
    vbEquivalent: 'Runtime Error 6 (Overflow)',
    params: [],
    returnType: 'Void (no return)',
    behavior: 'Triggered when checked arithmetic overflows integer/currency bounds.',
    sideEffects: ['error_trap'],
    related: ['__vbaError', '__vbaFPException'],
  },
  __vbaGenerateBoundsError: {
    category: 'Control Flow & Error',
    vbEquivalent: 'Runtime Error 9 (Subscript out of range)',
    params: [],
    returnType: 'Void (no return)',
    behavior: 'Raised when an array index falls outside LBound..UBound.',
    sideEffects: ['error_trap'],
    related: ['__vbaLbound', '__vbaUbound', '__vbaDerefAry1'],
  },
  __vbaHresultCheckObj: {
    category: 'Control Flow & Error',
    vbEquivalent: 'COM HRESULT Check',
    params: ['hr: HRESULT', 'obj: IUnknown*', 'iid: GUID*', 'vtableOff: Long'],
    returnType: 'HRESULT',
    behavior: 'Checks a COM method HRESULT; if FAILED(hr), extracts rich IErrorInfo from the object and raises a VB6 runtime error.',
    sideEffects: ['error_trap'],
    related: ['__vbaHresultCheck', '__vbaHresultCheckNonvirt', '__vbaObjSet'],
  },
  __vbaEnd: {
    category: 'Control Flow & Error',
    vbEquivalent: 'End',
    params: [],
    returnType: 'Void (terminates process)',
    behavior: 'Abruptly terminates the VB6 application without firing Form_Unload or Class_Terminate events.',
    related: ['__vbaStopExe', 'ThunRTMain'],
  },
  __vbaChkstk: {
    category: 'Memory & Low-Level',
    vbEquivalent: 'Stack Probe',
    callingConvention: 'special',
    params: ['bytes: Long (in EAX)'],
    returnType: 'Void',
    behavior: 'Probes stack guard pages when a procedure allocates >= 4 KB of local variables.',
    sideEffects: ['direct_memory'],
    related: ['__vbaCopyBytes', '__vbaCopyBytesZero'],
  },

  // --- Memory & Low-Level (High RE/Security interest) ---
  VarPtr: {
    category: 'Memory & Low-Level',
    vbEquivalent: 'VarPtr(variable)',
    params: ['ptr: Any*'],
    returnType: 'Long',
    behavior: 'Returns the raw 32-bit virtual memory address of a variable or BSTR pointer. Widely used for Win32 interop and memory tricks.',
    sideEffects: ['direct_memory'],
    riskTag: 'MEMORY_UNSAFE',
    related: ['GetMem4', 'PutMem4', '__vbaCopyBytes'],
  },
  GetMem1: {
    category: 'Memory & Low-Level',
    vbEquivalent: 'GetMem1(addr, dstByte)',
    params: ['srcAddr: Long', 'dst: Byte*'],
    returnType: 'HRESULT',
    behavior: 'Reads 1 raw byte directly from an arbitrary virtual memory address without bounds checks.',
    sideEffects: ['direct_memory', 'mutates_arg'],
    riskTag: 'MEMORY_UNSAFE',
    related: ['PutMem1', 'GetMem2', 'GetMem4', 'VarPtr'],
  },
  GetMem2: {
    category: 'Memory & Low-Level',
    vbEquivalent: 'GetMem2(addr, dstInt)',
    params: ['srcAddr: Long', 'dst: Integer*'],
    returnType: 'HRESULT',
    behavior: 'Reads 2 raw bytes (Int16) directly from an arbitrary virtual memory address.',
    sideEffects: ['direct_memory', 'mutates_arg'],
    riskTag: 'MEMORY_UNSAFE',
    related: ['PutMem2', 'GetMem4', 'VarPtr'],
  },
  GetMem4: {
    category: 'Memory & Low-Level',
    vbEquivalent: 'GetMem4(addr, dstLong)',
    params: ['srcAddr: Long', 'dst: Long*'],
    returnType: 'HRESULT',
    behavior: 'Reads 4 raw bytes (Int32/pointer) directly from an arbitrary virtual memory address. Frequently used in VB6 memory patching and vtable hooks.',
    sideEffects: ['direct_memory', 'mutates_arg'],
    riskTag: 'MEMORY_UNSAFE',
    related: ['PutMem4', 'GetMem8', 'VarPtr'],
  },
  GetMem8: {
    category: 'Memory & Low-Level',
    vbEquivalent: 'GetMem8(addr, dstDouble)',
    params: ['srcAddr: Long', 'dst: Double*'],
    returnType: 'HRESULT',
    behavior: 'Reads 8 raw bytes directly from an arbitrary virtual memory address.',
    sideEffects: ['direct_memory', 'mutates_arg'],
    riskTag: 'MEMORY_UNSAFE',
    related: ['PutMem8', 'GetMem4', 'VarPtr'],
  },
  PutMem1: {
    category: 'Memory & Low-Level',
    vbEquivalent: 'PutMem1(addr, byteVal)',
    params: ['dstAddr: Long', 'val: Byte'],
    returnType: 'HRESULT',
    behavior: 'Writes 1 raw byte directly to an arbitrary virtual memory address.',
    sideEffects: ['direct_memory'],
    riskTag: 'MEMORY_UNSAFE',
    related: ['GetMem1', 'PutMem4', 'VarPtr'],
  },
  PutMem2: {
    category: 'Memory & Low-Level',
    vbEquivalent: 'PutMem2(addr, intVal)',
    params: ['dstAddr: Long', 'val: Integer'],
    returnType: 'HRESULT',
    behavior: 'Writes 2 raw bytes directly to an arbitrary virtual memory address.',
    sideEffects: ['direct_memory'],
    riskTag: 'MEMORY_UNSAFE',
    related: ['GetMem2', 'PutMem4', 'VarPtr'],
  },
  PutMem4: {
    category: 'Memory & Low-Level',
    vbEquivalent: 'PutMem4(addr, longVal)',
    params: ['dstAddr: Long', 'val: Long'],
    returnType: 'HRESULT',
    behavior: 'Writes 4 raw bytes directly to an arbitrary virtual memory address. Common primitive for pointer aliasing, vtable hijacking, and shellcode loaders.',
    sideEffects: ['direct_memory'],
    riskTag: 'MEMORY_UNSAFE',
    related: ['GetMem4', 'PutMem8', 'VarPtr'],
  },
  PutMem8: {
    category: 'Memory & Low-Level',
    vbEquivalent: 'PutMem8(addr, dblVal)',
    params: ['dstAddr: Long', 'val: Double'],
    returnType: 'HRESULT',
    behavior: 'Writes 8 raw bytes directly to an arbitrary virtual memory address.',
    sideEffects: ['direct_memory'],
    riskTag: 'MEMORY_UNSAFE',
    related: ['GetMem8', 'PutMem4', 'VarPtr'],
  },
  __vbaCopyBytes: {
    category: 'Memory & Low-Level',
    vbEquivalent: 'RtlMoveMemory / CopyMemory',
    params: ['length: Long', 'dst: void*', 'src: void*'],
    returnType: 'HRESULT',
    behavior: 'Copies raw bytes between memory addresses (similar to memcpy/RtlMoveMemory).',
    sideEffects: ['direct_memory', 'mutates_arg'],
    riskTag: 'MEMORY_UNSAFE',
    related: ['__vbaCopyBytesZero', 'GetMem4', 'PutMem4'],
  },
  __vbaCopyBytesZero: {
    category: 'Memory & Low-Level',
    vbEquivalent: 'CopyMemory + ZeroMemory(src)',
    params: ['length: Long', 'dst: void*', 'src: void*'],
    returnType: 'HRESULT',
    behavior: 'Copies raw bytes from src to dst and zeroes out the source buffer.',
    sideEffects: ['direct_memory', 'mutates_arg'],
    riskTag: 'MEMORY_UNSAFE',
    related: ['__vbaCopyBytes'],
  },

  // --- UI, Process Execution & System ---
  rtcShell: {
    category: 'UI & System',
    vbEquivalent: 'Shell(PathName, [WindowStyle])',
    params: ['cmdLine: Variant*', 'windowStyle: Long'],
    returnType: 'Double (PID)',
    behavior: 'Spawns an external executable process via CreateProcess and returns its process ID as a Double.',
    sideEffects: ['process_exec'],
    riskTag: 'PROCESS_EXEC',
    related: ['DllFunctionCall', 'rtcCreateObject2', 'rtcAppActivate'],
  },
  rtcMsgBox: {
    category: 'UI & System',
    vbEquivalent: 'MsgBox(Prompt, [Buttons], [Title], [HelpFile], [Context])',
    params: ['prompt: Variant*', 'buttons: Long', 'title: Variant*', 'helpFile: Variant*', 'context: Variant*'],
    returnType: 'Long (VbMsgBoxResult)',
    behavior: 'Displays a modal Win32 message box and returns the clicked button ID.',
    sideEffects: ['ui_dialog'],
    related: ['rtcInputBox', 'rtcBeep'],
  },
  rtcInputBox: {
    category: 'UI & System',
    vbEquivalent: 'InputBox(Prompt, [Title], [Default], [XPos], [YPos], [HelpFile], [Context])',
    params: ['dest: Variant*', 'prompt: Variant*', 'title: Variant*', 'defaultVal: Variant*', 'xPos: Variant*', 'yPos: Variant*', 'helpFile: Variant*', 'context: Variant*'],
    returnType: 'BSTR',
    behavior: 'Displays a modal input dialog and returns the entered string.',
    sideEffects: ['ui_dialog', 'allocates_memory'],
    related: ['rtcMsgBox'],
  },
  rtcDoEvents: {
    category: 'UI & System',
    vbEquivalent: 'DoEvents()',
    params: [],
    returnType: 'Integer (open forms)',
    behavior: 'Pumps the thread Win32 message queue so UI events can process during long loops.',
    related: ['rtcMsgBox'],
  },
  rtcEnvironBstr: {
    category: 'UI & System',
    vbEquivalent: 'Environ$(Expression)',
    params: ['envVar: Variant*'],
    returnType: 'BSTR',
    behavior: 'Reads a process environment variable by name or 1-based index.',
    sideEffects: ['allocates_memory'],
    related: ['rtcEnvironVar', 'rtcCommandBstr'],
  },
  rtcCommandBstr: {
    category: 'UI & System',
    vbEquivalent: 'Command$',
    params: [],
    returnType: 'BSTR',
    behavior: 'Returns the command-line argument string passed to the VB6 executable.',
    sideEffects: ['allocates_memory'],
    related: ['rtcCommandVar', 'rtcEnvironBstr'],
  },

  // --- COM / Dynamic Object Dispatch ---
  rtcCreateObject2: {
    category: 'COM / Object',
    vbEquivalent: 'CreateObject(Class, [ServerName])',
    params: ['dest: Variant*', 'progId: BSTR', 'serverName: BSTR'],
    returnType: 'IDispatch* (in Variant)',
    behavior: 'Instantiates a COM/ActiveX server dynamically by ProgID (e.g. WScript.Shell, Scripting.FileSystemObject, MSXML2.XMLHTTP).',
    sideEffects: ['com_refcount', 'allocates_memory'],
    riskTag: 'COM_DYNAMIC',
    related: ['rtcCreateObject', 'rtcGetObject', 'rtcCallByName', '__vbaLateMemCallLd'],
  },
  rtcCreateObject: {
    category: 'COM / Object',
    vbEquivalent: 'CreateObject(Class)',
    params: ['dest: Variant*', 'progId: BSTR'],
    returnType: 'IDispatch* (in Variant)',
    behavior: 'Instantiates a local COM/ActiveX object dynamically by ProgID.',
    sideEffects: ['com_refcount', 'allocates_memory'],
    riskTag: 'COM_DYNAMIC',
    related: ['rtcCreateObject2', 'rtcGetObject', 'rtcCallByName'],
  },
  rtcGetObject: {
    category: 'COM / Object',
    vbEquivalent: 'GetObject([PathName], [Class])',
    params: ['dest: Variant*', 'pathName: Variant*', 'progId: Variant*'],
    returnType: 'IDispatch* (in Variant)',
    behavior: 'Binds to a running COM object or moniker (e.g. winmgmts: for WMI).',
    sideEffects: ['com_refcount'],
    riskTag: 'COM_DYNAMIC',
    related: ['rtcCreateObject2', 'rtcCallByName'],
  },
  rtcCallByName: {
    category: 'COM / Object',
    vbEquivalent: 'CallByName(Object, ProcName, CallType, Args())',
    params: ['dest: Variant*', 'obj: IDispatch*', 'procName: BSTR', 'callType: Long', 'args: SAFEARRAY*'],
    returnType: 'Variant',
    behavior: 'Invokes a method or property on an object by runtime string name via IDispatch::Invoke.',
    sideEffects: ['com_refcount', 'mutates_arg'],
    riskTag: 'COM_DYNAMIC',
    related: ['__vbaLateMemCallLd', '__vbaLateMemCall', 'rtcCreateObject2'],
  },
  __vbaNew: {
    category: 'COM / Object',
    vbEquivalent: 'New ClassName',
    params: ['objInfo: VBObjectInfo*'],
    returnType: 'IUnknown*',
    behavior: 'Instantiates an internal VB6 class or form.',
    sideEffects: ['allocates_memory', 'com_refcount'],
    related: ['__vbaNew2', '__vbaObjSet', '__vbaFreeObj'],
  },
  __vbaNew2: {
    category: 'COM / Object',
    vbEquivalent: 'New ExternalClass (CoCreateInstance)',
    params: ['objInfo: VBObjectInfo*', 'dstObj: IUnknown**'],
    returnType: 'HRESULT',
    behavior: 'Creates a new instance of a COM coclass and stores the interface pointer in dstObj.',
    sideEffects: ['allocates_memory', 'com_refcount', 'mutates_arg'],
    related: ['__vbaNew', '__vbaObjSet', '__vbaFreeObj'],
  },
  __vbaObjSet: {
    category: 'COM / Object',
    vbEquivalent: 'Set dst = src',
    params: ['dst: IUnknown**', 'src: IUnknown*'],
    returnType: 'IUnknown*',
    behavior: 'Releases any existing object in *dst and assigns src (taking ownership without extra AddRef).',
    sideEffects: ['com_refcount', 'mutates_arg'],
    related: ['__vbaObjSetAddref', '__vbaObjAddref', '__vbaFreeObj', '__vbaCastObj'],
  },
  __vbaObjSetAddref: {
    category: 'COM / Object',
    vbEquivalent: 'Set dst = src (AddRef)',
    params: ['dst: IUnknown**', 'src: IUnknown*'],
    returnType: 'IUnknown*',
    behavior: 'Calls AddRef on src, Releases existing *dst, and stores src in *dst.',
    sideEffects: ['com_refcount', 'mutates_arg'],
    related: ['__vbaObjSet', '__vbaObjAddref', '__vbaFreeObj'],
  },
  __vbaFreeObj: {
    category: 'COM / Object',
    vbEquivalent: 'Set obj = Nothing',
    params: ['objPtr: IUnknown**'],
    returnType: 'Void',
    behavior: 'Calls IUnknown::Release on *objPtr if non-null and sets *objPtr = NULL.',
    sideEffects: ['com_refcount', 'frees_memory', 'mutates_arg'],
    related: ['__vbaFreeObjList', '__vbaObjSet'],
  },
  __vbaFreeObjList: {
    category: 'COM / Object',
    vbEquivalent: 'Cleanup multiple Objects',
    callingConvention: '__cdecl',
    params: ['count: Long', '...objPtrs: IUnknown**'],
    returnType: 'Void',
    behavior: 'Releases a variadic list of local object references during procedure epilog or error unwind.',
    sideEffects: ['com_refcount', 'frees_memory', 'mutates_arg'],
    related: ['__vbaFreeObj', '__vbaFreeStrList', '__vbaFreeVarList'],
  },
  __vbaCastObj: {
    category: 'COM / Object',
    vbEquivalent: 'QueryInterface (Object Cast)',
    params: ['src: IUnknown*', 'iid: GUID*'],
    returnType: 'IUnknown*',
    behavior: 'Calls QueryInterface on src for the target IID; raises Type Mismatch (Error 13) if unsupported.',
    sideEffects: ['com_refcount', 'error_trap'],
    related: ['__vbaCastObjVar', '__vbaCheckType', '__vbaObjSet'],
  },
  __vbaLateMemCallLd: {
    category: 'COM / Object',
    vbEquivalent: 'res = obj.Member(args...) [Late-Bound]',
    callingConvention: '__cdecl',
    params: ['dest: Variant*', 'obj: IDispatch*', 'memberName: BSTR', 'argCount: Long', '...args'],
    returnType: 'Variant*',
    behavior: 'Resolves memberName via IDispatch::GetIDsOfNames and invokes it, returning the result in dest.',
    sideEffects: ['com_refcount', 'mutates_arg'],
    riskTag: 'COM_DYNAMIC',
    related: ['__vbaLateMemCall', '__vbaLateMemSt', '__vbaLateIdCallLd', 'rtcCallByName'],
  },
  __vbaLateMemCall: {
    category: 'COM / Object',
    vbEquivalent: 'obj.Method(args...) [Late-Bound]',
    callingConvention: '__cdecl',
    params: ['obj: IDispatch*', 'memberName: BSTR', 'argCount: Long', '...args'],
    returnType: 'Void',
    behavior: 'Invokes a late-bound COM method by name without capturing a return value.',
    sideEffects: ['com_refcount'],
    riskTag: 'COM_DYNAMIC',
    related: ['__vbaLateMemCallLd', '__vbaLateMemSt', 'rtcCreateObject2'],
  },

  // --- Registry ---
  rtcGetSetting: {
    category: 'Registry',
    vbEquivalent: 'GetSetting(AppName, Section, Key, [Default])',
    params: ['appName: BSTR', 'section: BSTR', 'key: BSTR', 'defaultVal: Variant*'],
    returnType: 'BSTR',
    behavior: 'Reads a string value from HKCU\\Software\\VB and VBA Program Settings\\<AppName>\\<Section>.',
    sideEffects: ['registry_io', 'allocates_memory'],
    riskTag: 'REGISTRY',
    related: ['rtcSaveSetting', 'rtcDeleteSetting', 'rtcGetAllSettings'],
  },
  rtcSaveSetting: {
    category: 'Registry',
    vbEquivalent: 'SaveSetting AppName, Section, Key, Setting',
    params: ['appName: BSTR', 'section: BSTR', 'key: BSTR', 'setting: BSTR'],
    returnType: 'Void',
    behavior: 'Writes a string value under HKCU\\Software\\VB and VBA Program Settings.',
    sideEffects: ['registry_io'],
    riskTag: 'REGISTRY',
    related: ['rtcGetSetting', 'rtcDeleteSetting'],
  },
  rtcDeleteSetting: {
    category: 'Registry',
    vbEquivalent: 'DeleteSetting AppName, [Section], [Key]',
    params: ['appName: BSTR', 'section: Variant*', 'key: Variant*'],
    returnType: 'Void',
    behavior: 'Deletes a key or section under HKCU\\Software\\VB and VBA Program Settings.',
    sideEffects: ['registry_io'],
    riskTag: 'REGISTRY',
    related: ['rtcSaveSetting', 'rtcGetSetting'],
  },

  // --- File I/O ---
  __vbaFileOpen: {
    category: 'File I/O',
    vbEquivalent: 'Open FileName For Mode As #FileNumber',
    params: ['fileName: BSTR', 'fileNum: Integer', 'mode: Long', 'recLen: Long'],
    returnType: 'Void',
    behavior: 'Opens a filesystem file handle bound to a VB6 channel number.',
    sideEffects: ['file_io', 'error_trap'],
    riskTag: 'FILESYSTEM',
    related: ['__vbaFileClose', '__vbaPrintFile', '__vbaInputFile', '__vbaGet3', '__vbaPut3'],
  },
  __vbaFileClose: {
    category: 'File I/O',
    vbEquivalent: 'Close #FileNumber',
    params: ['fileNum: Integer'],
    returnType: 'Void',
    behavior: 'Flushes and closes an open VB6 file channel.',
    sideEffects: ['file_io'],
    riskTag: 'FILESYSTEM',
    related: ['__vbaFileOpen', '__vbaFileCloseAll'],
  },
  rtcKillFiles: {
    category: 'File I/O',
    vbEquivalent: 'Kill PathName',
    params: ['pathPattern: Variant*'],
    returnType: 'Void',
    behavior: 'Deletes one or more files matching a wildcard path from disk.',
    sideEffects: ['file_io', 'error_trap'],
    riskTag: 'FILESYSTEM',
    related: ['rtcFileCopy', 'rtcDir', 'rtcSetFileAttr'],
  },
  rtcFileCopy: {
    category: 'File I/O',
    vbEquivalent: 'FileCopy Source, Destination',
    params: ['srcPath: BSTR', 'dstPath: BSTR'],
    returnType: 'Void',
    behavior: 'Copies a file on disk from srcPath to dstPath.',
    sideEffects: ['file_io', 'error_trap'],
    riskTag: 'FILESYSTEM',
    related: ['rtcKillFiles', '__vbaNameFile'],
  },
  rtcDir: {
    category: 'File I/O',
    vbEquivalent: 'Dir([PathName], [Attributes])',
    params: ['pathName: Variant*', 'attributes: Integer'],
    returnType: 'BSTR',
    behavior: 'Enumerates files or directories matching a pattern via FindFirstFile/FindNextFile.',
    sideEffects: ['file_io', 'allocates_memory'],
    riskTag: 'FILESYSTEM',
    related: ['rtcFileLen', 'rtcGetFileAttr', 'rtcKillFiles'],
  },

  // --- Strings (BSTR) ---
  __vbaStrCopy: {
    category: 'String',
    vbEquivalent: 'dst = src (BSTR copy)',
    callingConvention: '__fastcall',
    params: ['dst: BSTR* (ECX)', 'src: BSTR (EDX)'],
    returnType: 'BSTR',
    behavior: 'Frees previous *dst via SysFreeString and allocates a fresh SysAllocString copy of src.',
    sideEffects: ['allocates_memory', 'frees_memory', 'mutates_arg'],
    related: ['__vbaStrMove', '__vbaFreeStr', '__vbaStrCat'],
  },
  __vbaStrMove: {
    category: 'String',
    vbEquivalent: 'dst = tempStr (BSTR ownership transfer)',
    callingConvention: '__fastcall',
    params: ['dst: BSTR* (ECX)', 'src: BSTR (EDX)'],
    returnType: 'BSTR',
    behavior: 'Frees previous *dst and moves ownership of BSTR pointer src into *dst without copying.',
    sideEffects: ['frees_memory', 'mutates_arg'],
    related: ['__vbaStrCopy', '__vbaFreeStr', '__vbaStrCat'],
  },
  __vbaFreeStr: {
    category: 'String',
    vbEquivalent: 'SysFreeString(s)',
    callingConvention: '__fastcall',
    params: ['strPtr: BSTR* (ECX)'],
    returnType: 'Void',
    behavior: 'Calls SysFreeString(*strPtr) and zeroes *strPtr.',
    sideEffects: ['frees_memory', 'mutates_arg'],
    related: ['__vbaFreeStrList', '__vbaStrCopy', '__vbaStrMove'],
  },
  __vbaFreeStrList: {
    category: 'String',
    vbEquivalent: 'Cleanup multiple Strings',
    callingConvention: '__cdecl',
    params: ['count: Long', '...strPtrs: BSTR*'],
    returnType: 'Void',
    behavior: 'Frees a variadic list of local BSTR variables on procedure exit.',
    sideEffects: ['frees_memory', 'mutates_arg'],
    related: ['__vbaFreeStr', '__vbaFreeVarList', '__vbaFreeObjList'],
  },
  __vbaStrCat: {
    category: 'String',
    vbEquivalent: 's1 & s2',
    params: ['left: BSTR', 'right: BSTR'],
    returnType: 'BSTR',
    behavior: 'Allocates and returns a new BSTR containing the concatenation of left and right.',
    sideEffects: ['allocates_memory'],
    related: ['__vbaStrMove', '__vbaVarCat', '__vbaFreeStr'],
  },
  __vbaStrCmp: {
    category: 'String',
    vbEquivalent: 's1 = s2 (Binary compare)',
    params: ['left: BSTR', 'right: BSTR'],
    returnType: 'Long (0 if equal)',
    behavior: 'Performs an ordinal/binary comparison of two BSTRs; returns 0 when identical.',
    related: ['__vbaStrTextCmp', '__vbaStrComp', 'rtcCompareBstr'],
  },
  __vbaLenBstr: {
    category: 'String',
    vbEquivalent: 'Len(s)',
    params: ['s: BSTR'],
    returnType: 'Long',
    behavior: 'Returns the character count of a BSTR (reads the 4-byte length prefix at s - 4 divided by 2).',
    related: ['__vbaLenBstrB', '__vbaLenVar'],
  },
  __vbaStrToAnsi: {
    category: 'String',
    vbEquivalent: 'Unicode -> ANSI BSTR (for Declare API)',
    params: ['dstAnsi: BSTR*', 'srcUni: BSTR'],
    returnType: 'LPSTR',
    behavior: 'Converts a UTF-16 VB6 BSTR into an ANSI byte buffer before passing to an external Win32 A-suffix API.',
    sideEffects: ['allocates_memory', 'mutates_arg'],
    related: ['__vbaStrToUnicode', 'DllFunctionCall'],
  },
  __vbaStrToUnicode: {
    category: 'String',
    vbEquivalent: 'ANSI -> Unicode BSTR (after Declare API)',
    params: ['dstUni: BSTR*', 'srcAnsi: LPSTR'],
    returnType: 'BSTR',
    behavior: 'Converts an ANSI buffer returned by a Win32 API back into a UTF-16 VB6 BSTR.',
    sideEffects: ['allocates_memory', 'mutates_arg'],
    related: ['__vbaStrToAnsi', 'DllFunctionCall'],
  },

  // --- Variants ---
  __vbaVarCopy: {
    category: 'Variant',
    vbEquivalent: 'dstVar = srcVar',
    callingConvention: '__fastcall',
    params: ['dst: Variant* (ECX)', 'src: Variant* (EDX)'],
    returnType: 'Variant*',
    behavior: 'Deep-copies a 16-byte VARIANT (calling VariantCopy), freeing any previous content in dst.',
    sideEffects: ['allocates_memory', 'frees_memory', 'mutates_arg'],
    related: ['__vbaVarMove', '__vbaVarDup', '__vbaFreeVar'],
  },
  __vbaVarMove: {
    category: 'Variant',
    vbEquivalent: 'dstVar = tempVar (move)',
    callingConvention: '__fastcall',
    params: ['dst: Variant* (ECX)', 'src: Variant* (EDX)'],
    returnType: 'Variant*',
    behavior: 'Transfers ownership of a 16-byte VARIANT from src to dst and marks src as VT_EMPTY.',
    sideEffects: ['frees_memory', 'mutates_arg'],
    related: ['__vbaVarCopy', '__vbaFreeVar'],
  },
  __vbaFreeVar: {
    category: 'Variant',
    vbEquivalent: 'VariantClear(v)',
    callingConvention: '__fastcall',
    params: ['v: Variant* (ECX)'],
    returnType: 'Void',
    behavior: 'Clears a VARIANT (freeing any owned BSTR, SAFEARRAY, or COM object) and sets vt = VT_EMPTY.',
    sideEffects: ['frees_memory', 'mutates_arg'],
    related: ['__vbaFreeVarList', '__vbaVarCopy', '__vbaVarMove'],
  },
  __vbaFreeVarList: {
    category: 'Variant',
    vbEquivalent: 'Cleanup multiple Variants',
    callingConvention: '__cdecl',
    params: ['count: Long', '...vars: Variant*'],
    returnType: 'Void',
    behavior: 'Clears a variadic list of local VARIANT slots during procedure epilog.',
    sideEffects: ['frees_memory', 'mutates_arg'],
    related: ['__vbaFreeVar', '__vbaFreeStrList', '__vbaFreeObjList'],
  },

  // --- Arrays (SAFEARRAY) ---
  __vbaRedim: {
    category: 'Array',
    vbEquivalent: 'ReDim arr(lb To ub)',
    callingConvention: '__cdecl',
    params: ['flags: Long', 'elemSize: Long', 'arrPtr: SAFEARRAY**', 'dims: Long', '...bounds'],
    returnType: 'Void',
    behavior: 'Destroys any existing SAFEARRAY in *arrPtr and allocates a new zero-initialized SAFEARRAY.',
    sideEffects: ['allocates_memory', 'frees_memory', 'mutates_arg'],
    related: ['__vbaRedimPreserve', '__vbaAryDestruct', '__vbaErase'],
  },
  __vbaRedimPreserve: {
    category: 'Array',
    vbEquivalent: 'ReDim Preserve arr(lb To ub)',
    callingConvention: '__cdecl',
    params: ['flags: Long', 'elemSize: Long', 'arrPtr: SAFEARRAY**', 'dims: Long', '...bounds'],
    returnType: 'Void',
    behavior: 'Resizes the last dimension of an existing SAFEARRAY while preserving existing elements.',
    sideEffects: ['allocates_memory', 'mutates_arg'],
    related: ['__vbaRedim', '__vbaAryDestruct', '__vbaUbound'],
  },
  __vbaAryLock: {
    category: 'Array',
    vbEquivalent: 'SafeArrayLock(arr)',
    params: ['arrPtr: SAFEARRAY**'],
    returnType: 'SAFEARRAY*',
    behavior: 'Increments the SAFEARRAY lock count before indexed access or passing an array element ByRef.',
    sideEffects: ['mutates_arg'],
    related: ['__vbaAryUnlock', '__vbaDerefAry1'],
  },
  __vbaAryUnlock: {
    category: 'Array',
    vbEquivalent: 'SafeArrayUnlock(arr)',
    params: ['arrPtr: SAFEARRAY**'],
    returnType: 'Void',
    behavior: 'Decrements the SAFEARRAY lock count after locked access completes.',
    sideEffects: ['mutates_arg'],
    related: ['__vbaAryLock'],
  },
  __vbaAryDestruct: {
    category: 'Array',
    vbEquivalent: 'Erase arr (epilog cleanup)',
    params: ['elemFlags: Long', 'arrPtr: SAFEARRAY**'],
    returnType: 'Void',
    behavior: 'Destroys a local SAFEARRAY and releases its elements on procedure exit.',
    sideEffects: ['frees_memory', 'mutates_arg'],
    related: ['__vbaAryConstruct2', '__vbaRedim', '__vbaErase'],
  },
};

function synthesizeSpec(name: string): Omit<RuntimeFuncInfo, 'name' | 'vb6Ordinal' | 'vb5Ordinal'> {
  const c = CURATED[name];
  if (c) {
    return {
      category: c.category,
      vbEquivalent: c.vbEquivalent,
      callingConvention: c.callingConvention ?? '__stdcall',
      params: c.params,
      returnType: c.returnType,
      behavior: c.behavior,
      sideEffects: c.sideEffects ?? [],
      riskTag: c.riskTag ?? 'BENIGN',
      related: c.related ?? [],
      curated: true,
    };
  }

  // Rule-based classification for remaining MSVBVM60/50 exports (explicitly marked curated: false)
  if (/^__vbaVar/.test(name)) {
    const isCmp = /Cmp|Tst|Like/.test(name);
    const isLate = /LateMem/.test(name);
    return {
      category: isLate ? 'COM / Object' : 'Variant',
      vbEquivalent: isLate ? `Late-bound Variant ${name.replace('__vbaVar', '')}` : `Variant ${name.replace('__vbaVar', '')}`,
      callingConvention: isLate ? '__cdecl' : '__stdcall',
      params: isLate ? ['...args: Variant*'] : ['dstOrLeft: Variant*', 'right?: Variant*'],
      returnType: isCmp ? 'Boolean / Integer' : 'Variant*',
      behavior: isLate
        ? 'Performs late-bound IDispatch member access on a Variant holding a COM object.'
        : 'Performs a VB6 runtime operation on 16-byte VARIANT values with automatic type coercion.',
      sideEffects: isLate ? ['com_refcount', 'mutates_arg'] : ['mutates_arg'],
      riskTag: isLate ? 'COM_DYNAMIC' : 'BENIGN',
      related: ['__vbaVarCopy', '__vbaVarMove', '__vbaFreeVar'],
      curated: false,
    };
  }
  if (/^__vbaStr/.test(name)) {
    return {
      category: 'String',
      vbEquivalent: `String ${name.replace('__vbaStr', '')}`,
      callingConvention: '__stdcall',
      params: ['arg1: BSTR / Variant*', 'arg2?: Any'],
      returnType: /Cmp|Comp|Like/.test(name) ? 'Long' : 'BSTR',
      behavior: 'Performs a VB6 BSTR string conversion, comparison, or manipulation.',
      sideEffects: /Cmp|Comp|Like/.test(name) ? [] : ['allocates_memory'],
      riskTag: 'BENIGN',
      related: ['__vbaStrCopy', '__vbaStrMove', '__vbaFreeStr'],
      curated: false,
    };
  }
  if (/^__vbaAry|^__vbaRedim|^__vbaErase|^__vbaDerefAry|^__vbaLbound|^__vbaUbound/.test(name)) {
    return {
      category: 'Array',
      vbEquivalent: `Array ${name.replace('__vba', '')}`,
      callingConvention: /Redim/.test(name) ? '__cdecl' : '__stdcall',
      params: ['arrPtr: SAFEARRAY**', '...args'],
      returnType: /Lbound|Ubound/.test(name) ? 'Long' : 'Void / SAFEARRAY*',
      behavior: 'Operates on VB6 SAFEARRAY descriptors (bounds, allocation, copying, or element indexing).',
      sideEffects: ['mutates_arg'],
      riskTag: 'BENIGN',
      related: ['__vbaRedim', '__vbaAryLock', '__vbaAryDestruct'],
      curated: false,
    };
  }
  if (/^__vbaLate|^__vbaObj|^__vbaCastObj|^__vbaCheckType|^__vbaRaiseEvent|^EVENT_SINK|^BASIC_CLASS|^Zombie_/.test(name)) {
    const isLate = /^__vbaLate/.test(name);
    return {
      category: 'COM / Object',
      vbEquivalent: isLate ? `Late-bound COM ${name.replace('__vbaLate', '')}` : `COM / Object ${name}`,
      callingConvention: isLate ? '__cdecl' : '__stdcall',
      params: ['obj: IUnknown* / IDispatch*', '...args'],
      returnType: 'HRESULT / Variant*',
      behavior: isLate
        ? 'Executes a late-bound COM call or property assignment via IDispatch.'
        : 'Manages COM interface reference counts, event sinks, or type checks.',
      sideEffects: ['com_refcount'],
      riskTag: isLate ? 'COM_DYNAMIC' : 'BENIGN',
      related: ['__vbaObjSet', '__vbaFreeObj', 'rtcCallByName'],
      curated: false,
    };
  }
  if (/^__vbaFile|^__vbaGet|^__vbaPut|^__vbaPrint|^__vbaWrite|^__vbaInput|^__vbaLineInput|^__vbaNameFile|^rtcFile|^rtcEndOfFile|^rtcFreeFile|^rtcMakeDir|^rtcRemoveDir|^rtcChangeDir|^rtcChangeDrive|^rtcCurrentDir|^rtcGetFileAttr|^rtcSetFileAttr/.test(name)) {
    return {
      category: 'File I/O',
      vbEquivalent: name.replace(/^(__vba|rtc)/, ''),
      callingConvention: '__stdcall',
      params: ['fileOrPath: Any', '...args'],
      returnType: 'Void / Long',
      behavior: 'Performs VB6 filesystem or channel-based file I/O.',
      sideEffects: ['file_io'],
      riskTag: 'FILESYSTEM',
      related: ['__vbaFileOpen', '__vbaFileClose', 'rtcDir'],
      curated: false,
    };
  }
  if (/^(GetMem|PutMem|SetMem)/.test(name)) {
    return {
      category: 'Memory & Low-Level',
      vbEquivalent: name,
      callingConvention: '__stdcall',
      params: ['addr: Long', 'valueOrDst: Any*'],
      returnType: 'HRESULT',
      behavior: 'Direct memory read/write helper exported by MSVBVM60 without bounds checking.',
      sideEffects: ['direct_memory', 'mutates_arg'],
      riskTag: 'MEMORY_UNSAFE',
      related: ['GetMem4', 'PutMem4', 'VarPtr'],
      curated: false,
    };
  }
  if (/Date|Time|Month|Day|Year|Hour|Minute|Second|Weekday|Calendar/.test(name)) {
    return {
      category: 'Date & Time',
      vbEquivalent: name.replace(/^(__vba|rtc)/, ''),
      callingConvention: '__stdcall',
      params: ['dateOrVar: Variant* / Double'],
      returnType: /Var$/.test(name) ? 'Variant' : /Bstr$/.test(name) ? 'BSTR' : 'Double / Integer',
      behavior: 'Computes, formats, or parses OLE Automation Date (Double) values.',
      sideEffects: [],
      riskTag: 'BENIGN',
      related: ['rtcGetPresentDate', 'rtcDateAdd', 'rtcDateDiff'],
      curated: false,
    };
  }
  if (/^rtc(SLN|SYD|DDB|IPMT|PPMT|PMT|PV|FV|NPer|Rate|IRR|MIRR|NPV)$/.test(name)) {
    return {
      category: 'Financial',
      vbEquivalent: name.replace(/^rtc/, ''),
      callingConvention: '__stdcall',
      params: ['...args: Double'],
      returnType: 'Double',
      behavior: 'Standard VB6 financial calculation function (annuity, depreciation, or NPV/IRR).',
      sideEffects: [],
      riskTag: 'BENIGN',
      related: [],
      curated: false,
    };
  }
  if (/^(_adj_f|_CI|_allmul|__vbaFp|__vbaFP|__vbaR4|__vbaR8|__vbaCy|__vbaPower|rtcSin|rtcCos|rtcTan|rtcAtn|rtcExp|rtcLog|rtcSqr|rtcAbs|rtcFix|rtcInt|rtcSgn|rtcRound|rtcRandom)/.test(name)) {
    return {
      category: 'Math & FPU',
      vbEquivalent: name.replace(/^(__vba|rtc|_CI)/, ''),
      callingConvention: /^(_adj_|_CI)/.test(name) ? 'special' : '__stdcall',
      params: ['val: Double / Single / Currency'],
      returnType: 'Double / Long',
      behavior: 'Performs x87 FPU math, Currency arithmetic, or Pentium FDIV-safe floating-point operations.',
      sideEffects: [],
      riskTag: 'BENIGN',
      related: ['__vbaFPException', '__vbaErrorOverflow'],
      curated: false,
    };
  }
  if (/^(__vbaI2|__vbaI4|__vbaUI1|__vbaBool|rt[A-Z]|rtcIs|rtcHex|rtcOct|rtcTypeName|rtcVarType|rtcR8Val|rtcAnsiValue|rtcCharValue|rtcByteValue|rtcBstrFrom|rtcVarBstrFrom|rtcStrFrom|rtcVarStrFrom)/.test(name)) {
    return {
      category: 'Conversion',
      vbEquivalent: name.replace(/^(__vba|rtc|rt)/, ''),
      callingConvention: '__stdcall',
      params: ['src: Variant* / BSTR / Numeric'],
      returnType: /Bool|Is[A-Z]/.test(name) ? 'Boolean' : /Bstr|Str/.test(name) ? 'BSTR' : 'Long / Variant',
      behavior: 'Converts or inspects VB6 primitive/Variant data types with overflow and type-mismatch checks.',
      sideEffects: [],
      riskTag: 'BENIGN',
      related: ['__vbaI4Var', '__vbaStrVarMove', 'rtcVarType'],
      curated: false,
    };
  }
  if (/^__vba(ForEach|NextEach|ExitEach|Gosub|OnGo|ExitProc|FailedFriend|StopExe|Hresult|Free)/.test(name)) {
    return {
      category: 'Control Flow & Error',
      vbEquivalent: name.replace(/^__vba/, ''),
      callingConvention: '__stdcall',
      params: ['...args'],
      returnType: 'Void / Boolean',
      behavior: 'Runtime support helper for VB6 control-flow constructs (For Each, GoSub, error checks, or cleanup).',
      sideEffects: [],
      riskTag: 'BENIGN',
      related: ['__vbaExceptHandler', '__vbaOnError'],
      curated: false,
    };
  }
  if (/^rtc(Left|Right|Mid|Trim|Upper|Lower|Space|String|Replace|Split|Join|StrReverse|Filter|InStr|Format|StrConv|Compare|Len|Spc|Tab)/.test(name)) {
    return {
      category: 'String',
      vbEquivalent: name.replace(/^rtc/, ''),
      callingConvention: '__stdcall',
      params: ['...args: BSTR / Variant*'],
      returnType: /Bstr$/.test(name) ? 'BSTR' : /InStr|Compare|Len/.test(name) ? 'Long' : 'Variant',
      behavior: 'Built-in VB6 string library function.',
      sideEffects: ['allocates_memory'],
      riskTag: 'BENIGN',
      related: ['__vbaStrCopy', '__vbaFreeStr'],
      curated: false,
    };
  }
  if (/^rtc(Get|Save|Delete)Setting|^rtcGetAllSettings/.test(name)) {
    return {
      category: 'Registry',
      vbEquivalent: name.replace(/^rtc/, ''),
      callingConvention: '__stdcall',
      params: ['appName: BSTR', 'section: BSTR', '...args'],
      returnType: 'Variant / Void',
      behavior: 'Accesses the VB6 application settings hive in the Windows Registry (HKCU).',
      sideEffects: ['registry_io'],
      riskTag: 'REGISTRY',
      related: ['rtcGetSetting', 'rtcSaveSetting', 'rtcDeleteSetting'],
      curated: false,
    };
  }
  return {
    category: /^rtc/.test(name) ? 'UI & System' : 'Runtime Engine',
    vbEquivalent: name.replace(/^(__vba|rtc)/, ''),
    callingConvention: '__stdcall',
    params: ['...args'],
    returnType: 'Variant / Long / Void',
    behavior: 'Exported MSVBVM50/60 runtime helper routine.',
    sideEffects: [],
    riskTag: 'BENIGN',
    related: ['ThunRTMain'],
    curated: false,
  };
}

// Build complete indexed catalog once from msvbvm.json (VB6 + VB5 ordinals)
const T = table as unknown as Record<'5' | '6', Record<string, string>>;
const BY_NAME = new Map<string, RuntimeFuncInfo>();
const BY_VB6_ORD = new Map<number, RuntimeFuncInfo>();
const BY_VB5_ORD = new Map<number, RuntimeFuncInfo>();

function initCatalog() {
  if (BY_NAME.size > 0) return;
  const vb6Ords = new Map<string, number>();
  const vb5Ords = new Map<string, number>();
  for (const [ord, name] of Object.entries(T['6'])) {
    const n = Number(ord);
    if (name && n > 0) vb6Ords.set(name, n);
  }
  for (const [ord, name] of Object.entries(T['5'])) {
    const n = Number(ord);
    if (name && n > 0) vb5Ords.set(name, n);
  }
  const allNames = new Set<string>([...vb6Ords.keys(), ...vb5Ords.keys(), ...Object.keys(CURATED)]);
  for (const name of allNames) {
    const vb6Ordinal = vb6Ords.get(name);
    const vb5Ordinal = vb5Ords.get(name);
    const spec = synthesizeSpec(name);
    const info: RuntimeFuncInfo = { name, vb6Ordinal, vb5Ordinal, ...spec };
    BY_NAME.set(name.toLowerCase(), info);
    if (vb6Ordinal !== undefined) BY_VB6_ORD.set(vb6Ordinal, info);
    if (vb5Ordinal !== undefined) BY_VB5_ORD.set(vb5Ordinal, info);
  }
}

export function listAllRuntimeFunctions(): RuntimeFuncInfo[] {
  initCatalog();
  return [...BY_NAME.values()].sort((a, b) => (a.vb6Ordinal ?? 9999) - (b.vb6Ordinal ?? 9999) || a.name.localeCompare(b.name));
}

export function lookupRuntimeFunction(query: string | number, vbVersion: 5 | 6 = 6): RuntimeFuncInfo | undefined {
  initCatalog();
  if (typeof query === 'number') {
    return vbVersion === 5 ? BY_VB5_ORD.get(query) : BY_VB6_ORD.get(query);
  }
  const cleaned = query.trim().replace(/^msvbvm[56]0(?:\.dll)?!/i, '');
  if (/^#?\d+$/.test(cleaned)) {
    const ord = Number(cleaned.replace('#', ''));
    return vbVersion === 5 ? BY_VB5_ORD.get(ord) : BY_VB6_ORD.get(ord);
  }
  return BY_NAME.get(cleaned.toLowerCase());
}

export function analyzeBinaryRuntime(img: Image, an: Analysis): BinaryRuntimeProfile {
  initCatalog();
  const vbImports = img.imports.filter(im => /msvbvm[56]0/i.test(im.dll));
  const dll = vbImports[0]?.dll ?? 'MSVBVM60.DLL';
  const vbVer: 5 | 6 = /msvbvm50/i.test(dll) ? 5 : 6;

  const byCategory: Record<string, number> = {};
  const byRisk: Record<RuntimeRiskTag, number> = {
    BENIGN: 0,
    MEMORY_UNSAFE: 0,
    COM_DYNAMIC: 0,
    PROCESS_EXEC: 0,
    FILESYSTEM: 0,
    REGISTRY: 0,
  };
  const items: BinaryRuntimeUsage[] = [];
  let totalCalls = 0;

  for (const im of vbImports) {
    const info =
      (im.name ? lookupRuntimeFunction(im.name, vbVer) : undefined) ??
      (im.ordinal != null ? lookupRuntimeFunction(im.ordinal, vbVer) : undefined);
    if (!info) continue;
    const refs = an.xrefs.get(im.iatVA)?.map(x => x.from) ?? [];
    const uses = refs.length;
    totalCalls += uses;
    byCategory[info.category] = (byCategory[info.category] ?? 0) + 1;
    byRisk[info.riskTag]++;
    items.push({ info, iat: im.iatVA, uses, refs });
  }

  items.sort((a, b) => b.uses - a.uses || a.info.name.localeCompare(b.info.name));
  const flagged = items.filter(x => x.info.riskTag !== 'BENIGN');

  return {
    dll,
    totalUsed: items.length,
    totalCalls,
    byCategory,
    byRisk,
    flagged,
    items,
  };
}
