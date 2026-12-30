# VBLens Advanced Upgrade — Phase 0 Architecture & Reference Audit

**Baseline Repository:** `rkkswx/VBLens` (branch `feat/vb6-project-reconstructor`, 4 commits ahead of `SoWhatNaniv/VBLens:main` `08df543`)  
**Audit Date:** 2026-12-30  
**Scope:** Static-only VB5/VB6 reverse-engineering workstation upgrade (Phase 0 Audit; no Phase 1–6 implementation yet).

---

## 1. Current Architecture Audit

VBLens is a TypeScript/React/Vite/Electron application with a clean separation between a runtime-agnostic static analysis core (`src/core/`), a Web Worker RPC boundary (`src/worker.ts`, `src/ui/rpc.ts`), a React UI (`src/ui/`), and a bundled MCP server (`mcp/`).

### 1.1 Core Analysis Engine (`src/core/`)
| Module | Files | Existing Capabilities |
|---|---|---|
| **PE Layer** | `pe/pe.ts` | Defensive PE32 parser (`Image`), section mapping (`offsetOf`, `vaOfOffset`, `slice`), import table (`imports`, `importsByIat`), `.rsrc` resource tree (`resources: ResourceEntry[]`), `guidAt`. |
| **VB Structures** | `vb/structures.ts` | `VBHeader`, `ProjectInfo`, `ObjectTable`, `ObjectInfo`, `OptionalObjectInfo`, `ControlInfo`, `ExternalTable` (`declares`), `components` (GUID/file), P-Code vs Native detection. |
| **Forms & Reconstructor** | `vb/forms.ts`, `vb/reconstructor.ts` *(fork)* | Binary form/UserControl property stream decoder (including `CheckBox.Value` 1-byte fix), `.frm`/`.ctl` + binary `.frx`/`.ctx` builder (`lt\0\0` picture blocks, `List`, long strings), curated Win32 API Declare catalog (`modWin32Api.bas`), ActiveX OCX TypeLib catalog, PE `RT_VERSION` parser & 32-bit `.res` serializer. |
| **x86 & Native Decompiler** | `x86/decoder.ts`, `x86/format.ts`, `decompiler/native.ts`, `decompiler/ir.ts`, `decompiler/linear.ts`, `decompiler/types.ts`, `decompiler/runtime.ts` | x86-32 disassembler, CFG/dominator-based structured control flow (`If/ElseIf/Select Case`, `For/Next`, `Do/While`), IR expression builder, local variable type inference & loop counter renaming, Win32 struct argument annotation (`apiStruct`), MSVBVM50/60 runtime mapping. |
| **P-Code Engine** | `pcode/pcode.ts`, `pcode/structure.ts`, `data/pcode-opcodes.json` | `ProcDscInfo` ("RTMI") discovery, table-driven P-Code disassembler updated to `visualbasic 0.7.2` *(fork)* with variable-length operand decoders (`%F`, `%L`, `%N`, `%D`), stack-machine decompiler + structured control flow. |
| **Analysis & XRefs** | `analysis/analysis.ts`, `analysis/runtime.ts` | Function discovery, caller/callee cross-references, string probing (`probeString`), MSVBVM ordinal resolution. |
| **Type Libraries** | `typelib/msft.ts`, `data/vbclasses.ts`, `data/vb6lib.json`, `data/ocxlib.json` | MSFT TypeLib binary parser (`.tlb`/`.ocx`), 20+ bundled ActiveX control typelibs, event GUID & vtable member lookup. |
| **Session & Export** | `session.ts` | Stateful analysis facade (`Session`), rename/comment maps, search/deepCallers, `exportZip()` (`fflate`) generating VB6 IDE-ready `.vbp`, `.frm`/`.frx`, `.ctl`/`.ctx`, `.bas`, `.cls`, `modWin32Api.bas`, `.res`, and raw `resources/`. |

### 1.2 UI Layer (`src/ui/`)
- **Views:** `Overview`, `CodeView` (decompiled VB), `DisasmView` (x86/P-Code), `GraphView` (per-procedure CFG), `FormDesigner` (twips-accurate layout, Z-order fix, ActiveX classic previews, **Layers** visibility/Z-order drawer, **Embedded Assets** gallery *(fork)*), `HexView`, `Tables` (Strings, Imports, API Declares).
- **Inspector:** `ProcInspector` (callers, deep callers, callees, strings), `ControlInspector` (events, properties, embedded picture preview/download *(fork)*), `FileInspector`.
- **Persistence:** Only `src/ui/tlbstore.ts` (IndexedDB store `vblens/typelibs` for user-loaded `.ocx`/`.tlb` files). **No analysis session persistence** (renames, comments, forms, or cached analysis results are lost on reload).

### 1.3 MCP Server (`mcp/`)
Already exposes **28 tools** across `mcp/tools.ts` (24 analysis tools) and `mcp/apptools.ts` (4 live-app tools):
- File lifecycle: `vb_open_file`, `vb_list_files`, `vb_close_file`
- Inspection: `vb_get_overview`, `vb_list_objects`, `vb_list_procedures`, `vb_decompile`, `vb_decompile_object`, `vb_disassemble`, `vb_get_cfg`, `vb_get_procedure_info`, `vb_get_xrefs`, `vb_list_strings`, `vb_list_imports`, `vb_list_api_declares`, `vb_get_form`, `vb_search`, `vb_search_code`, `vb_resolve_address`, `vb_read_bytes`
- Annotations/Export: `vb_rename`, `vb_set_comment`, `vb_load_type_library`, `vb_export_project`
- Live UI sync: `vb_app_status`, `vb_open_app`, `vb_get_user_view`, `vb_show_in_app`

### 1.4 Fork vs Upstream Delta (`rkkswx/VBLens` vs `SoWhatNaniv/VBLens`)
Working baseline is **`rkkswx/VBLens`** (`feat/vb6-project-reconstructor`), which preserves 100% of upstream and adds 4 verified commits:
1. `0619511` — `CheckBox.Value` 1-byte fix, `ScaleMode=3` twips scaling fix, sibling Z-order fix, popup-only menu bar fix, ActiveX classic visual previews (open as upstream PR #1).
2. `b02c6ba` — Upgrade `pcode-opcodes.json` from `visualbasic 0.2.1` → `0.7.2` + variable-length operand decoders (`%F`, `%L`, `%N`, `%D`).
3. `950bd39` — `reconstructor.ts`: binary `.frx`/`.ctx` builder, Win32 API catalog (`modWin32Api.bas`), OCX GUID catalog, PE `RT_VERSION` + 32-bit `.res` builder.
4. `de4eb2b` — Form Designer **Layers** (visibility + Bring-to-Front) and **Embedded Assets** gallery + `ControlInspector` image preview/download.

### 1.5 Current Test Coverage
- `tests/unit-test.ts`: 13 unit checks (native `Select Case`, IR negation, expression types, local decls, Win32 structs, ActiveX typelibs, P-Code `0.7.2` opcodes, `.frx`/reconstructor).
- Sample/corpus scripts: `tests/forms-test.ts`, `tests/session-test.ts`, `tests/corpus.ts`, `mcp/smoke.ts`.

---

## 2. Reference Repository Comparison & Licensing Assessment

| Reference | License | Language | Safe to Reuse? | Key Architectural Ideas to Adopt (Independently) |
|---|---|---|---|---|
| **SoWhatNaniv/VBLens** | MIT | TypeScript | Primary codebase | Core PE/VB/x86/P-Code/UI/MCP architecture. |
| **rkkswx/VBLens** | MIT | TypeScript | Active baseline | Fork fixes: `.frx`/`.ctx`, P-Code 0.7.2, Form Designer Layers/Assets, Win32/OCX/PE `.res`. |
| **Technoetic/vb6-recovery** | MIT | JavaScript | Concepts & MIT patterns | Structured evidence CSV/JSON provenance, distinguishing confirmed binary facts vs inferred outputs, SHA-256 verification, review filters, reproducible HTML/offline reports, benchmark scoring. Avoid duplicating VBLens's native engine. |
| **game76420/vb6-decompiler** | MIT | Python | Concepts & algorithms | Internal safe P-Code tracing simulator (stack/locals/args/call-stack/breakpoints/stubs), unsupported-opcode reporting, resource/FRX inspection, MAP/IDC symbol export. Do **not** port its monolithic structure. |
| **VBGAMER45/Semi-VB-Decompiler** | None (All Rights Reserved) | VB6 | **Study only — never copy code** | Historical VB6 header/form/control stream layout cross-checking. |
| **commanderz/vb6_decompilers** | None (All Rights Reserved) | Archive | **Study only — never copy code** | Historical VB6 internal structure & prototype recovery research notes. |
| **VB Decompiler (vb-decompiler.org)** | Proprietary / Commercial | — | **Public docs/UX inspiration only** | Persistent analysis database workflow, unified Resource Explorer, fast procedure/string navigation, code/disasm sync. Never copy proprietary code. |
| **VbDec (sandsprite.com/vbdec)** | Proprietary / Freeware | — | **Public docs/research only** | Constant pool & Variant/array inspection concepts, function prototype recovery paper. |
| **visualbasic crate (0.7.2)** | Apache-2.0 | Rust (data CSVs) | Data tables (Apache-2.0 attribution in `THIRD_PARTY_NOTICES.md`) | Already synced `opcodes.csv`; `msvbvm60_exports.csv` and `vb6_constants.csv` can further enrich runtime signatures and constant naming. |

### Dependency Assessment
- **Keep zero native Node addons** (`better-sqlite3` is **not recommended** for the core bundle because VBLens ships as a single-file browser app via `vite-plugin-singlefile`, an Electron desktop app, and an MCP CLI).
- **Recommended persistence stack:**
  - **Browser / Electron UI:** IndexedDB (`vblens` DB, extending the existing `tlbstore.ts` pattern) + portable `.vblens` project snapshot export/import (gzipped JSON via existing `fflate` dependency).
  - **Node / MCP CLI:** Content-addressed SHA-256 JSON/gzip cache on disk (`~/.vblens/cache/<sha256>.vblens.gz`) with schema versioning and atomic write-then-rename for crash safety.
- **Zero new external runtime dependencies required** for Phases 1–6 (all core algorithms—evidence, P-Code simulator, IndexedDB/gzip persistence, project graph, resource explorer, binary diff, benchmark—can be built cleanly on TypeScript + React + `fflate` + Web Crypto / Node `crypto` SHA-256).

---

## 3. Feature Gap Analysis & Proposed File Changes

### New Modular Core Layout (`src/core/`)
```text
src/core/
  evidence/
    model.ts          # EvidenceItem, ConfidenceLevel, ReconstructionStatus, rule docs
    collector.ts      # Collects binary facts vs inferred facts from Session/Analysis/Forms
    export.ts         # JSON, CSV, and Markdown/HTML summary report exporters
  tracing/
    simulator.ts      # Pure internal P-Code VM (stepInto, stepOver, continue, breakpoints, limits)
    stubs.ts          # Explicit MSVBVM60 / Win32 / COM stubs (never executes target binary)
  database/
    schema.ts         # Versioned snapshot schema (v1), SHA-256 verification, migrations
    store.ts          # IndexedDB adapter (UI) + portable .vblens (fflate gzip JSON) import/export
  graph/
    projectGraph.ts   # Project-wide nodes (Forms/Modules/Classes/Procs/Controls/APIs/Resources) & typed edges
  resources/
    explorer.ts       # Unified Resource Explorer model (PE .rsrc + FRX/CTX + invalid-ref detection)
  diff/
    binaryDiff.ts     # Semantic diff between two Sessions (PE, VB objects, procs, CFG, forms, resources)
  benchmark/
    runner.ts         # Reproducible ground-truth harness & accuracy metrics
```

### UI & MCP Extensions
- **UI (`src/ui/views/`):**
  - `EvidenceView.tsx` — Evidence & Review filter panel (filter by `confidence`, `status`, jump to source/disasm, mark reviewed, export JSON/CSV).
  - `PCodeTracerView.tsx` — Interactive P-Code debugger (Step Into/Over, Continue/Pause/Reset, Breakpoints, Evaluation Stack, Locals, Args, Call Stack, Trace export).
  - `ProjectGraphView.tsx` — Interactive project intelligence graph with search, node/edge filtering, and unreachable-candidate markers.
  - `ResourceExplorerView.tsx` — Unified PE `.rsrc` + Form `.frx`/`.ctx` explorer (preview, hex offset/size, individual export, cross-reference navigation).
  - `DiffView.tsx` — Side-by-side binary/procedure/form diff viewer.
- **MCP (`mcp/tools.ts`):** Add 9 tools (`vb_get_evidence`, `vb_trace_pcode`, `vb_get_execution_state`, `vb_get_project_graph`, `vb_get_dependencies`, `vb_get_resources`, `vb_compare_binaries`, `vb_get_analysis_report`, `vb_get_review_items`), all returning structured provenance tags (`exact` / `reconstructed` / `inferred` / `approximate` / `unresolved`).

---

## 4. Proposed Implementation Plan & Complexity Estimates

| Phase | Deliverables | Key Dependencies | Est. Complexity |
|---|---|---|---|
| **Phase 1 — Quality Foundation** | `src/core/evidence/*` (provenance model, rule-based confidence, JSON/CSV export), `EvidenceView.tsx`, `src/core/benchmark/*` (ground-truth test harness + metrics). | None (builds directly on `Session`, `Analysis`, `forms.ts`) | **Medium** |
| **Phase 2 — P-Code Tracing Simulator** | `src/core/tracing/*` (safe internal VM using `pcode-opcodes.json` 0.7.2, explicit runtime stubs, step/breakpoint/history/limits), `PCodeTracerView.tsx`, trace JSON export. | `src/core/pcode/pcode.ts` | **High** |
| **Phase 3 — Persistent Analysis Database** | `src/core/database/*` (schema v1 + migrations, SHA-256 verification, IndexedDB + `.vblens` compressed project file, atomic recovery), UI Open/Save Project & auto-restore. | `fflate`, `tlbstore.ts` pattern | **Medium** |
| **Phase 4 — Intelligence & Resources** | `src/core/graph/projectGraph.ts` + `ProjectGraphView.tsx`; `src/core/resources/explorer.ts` + `ResourceExplorerView.tsx` (merging PE `.rsrc` + `.frx`/`.ctx` + XRefs). | Phase 1 Evidence edges | **Medium–High** |
| **Phase 5 — Binary & Procedure Diff** | `src/core/diff/binaryDiff.ts` (semantic matching by object/name/signature/CFG/opcode fingerprint, not raw VA) + `DiffView.tsx` + HTML/Markdown analysis report. | Phase 1 Evidence, Phase 4 Graph/Resources | **Medium–High** |
| **Phase 6 — MCP Expansion** | 9 new MCP tools in `mcp/tools.ts` + provenance-tagged compact responses + `mcp/smoke.ts` coverage. | Phases 1–5 | **Medium** |

---

## 5. Risks & Regression Test Plan

### Key Risks & Mitigations
1. **Browser single-file bundle size & memory:** Large binaries (e.g., 5–20 MB VB6 EXEs) can bloat IndexedDB or UI memory if full disassembly rows are cached eagerly.  
   *Mitigation:* Store compact raw annotations + metadata + lazy/incremental procedure caches; enforce per-session memory and simulator step limits (`maxSteps`, `maxCallDepth`).
2. **Fabricated confidence scores:** Assigning arbitrary percentages undermines trust.  
   *Mitigation:* Derive `ConfidenceLevel` and `ReconstructionStatus` strictly from deterministic rules (e.g., `EXACT`/`HIGH` for direct PE/VB header fields and TypeLib-matched DISPIDs; `INFERRED`/`MEDIUM` for heuristic native attribution `attributionGuess` or untyped local inference; `UNRESOLVED`/`UNKNOWN` for unknown opcodes or indirect calls).
3. **False dead-code claims in Project Graph:** VB6 supports `CallByName`, `Timer`, event sinks, and `AddressOf` callbacks.  
   *Mitigation:* Label procedures with zero static callers strictly as *"Unreachable candidate (may be called dynamically)"*, never confirmed dead code.
4. **P-Code simulator divergence or infinite loops:** Real P-Code binaries contain unsupported COM/Win32 calls and loops.  
   *Mitigation:* Explicit stub registry, configurable instruction step cap (e.g., 10,000 steps), and explicit `UNSUPPORTED_OPCODE` / `EXTERNAL_STUB` status instead of silent fabrication.
5. **Security boundary:** Never execute target binaries, load target DLLs, or instantiate COM/ActiveX controls; validate all binary offsets/lengths before slicing.

### Regression Test Plan
- Every phase must keep `npm run typecheck`, `npm run test:unit`, `tests/forms-test.ts`, `npm run build`, and `npm run build:mcp` passing with zero errors.
- Add dedicated unit tests in `tests/` for each new core module:
  - `evidence`: deterministic rule classification, JSON/CSV round-trip, zero fabricated exactness.
  - `tracing`: arithmetic/branch/loop/call/breakpoint/step-limit/unsupported-opcode P-Code fixtures.
  - `database`: schema migration, SHA-256 mismatch detection, `.vblens` save/reopen round-trip.
  - `graph` & `resources`: edge integrity, invalid FRX/PE offset rejection.
  - `diff`: address-independent procedure matching under shifted VAs.
  - `mcp`: smoke tests for all 9 new tools verifying provenance fields.
