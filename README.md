<div align="center">

<img src="docs/banner.png" alt="VBLens Advanced Workstation" width="100%">

# VBLens — Advanced VB5/VB6 Reverse-Engineering Workstation

**Static-only decompiler, binary form reconstructor, P-Code tracing simulator, provenance analyzer, and 37-tool MCP server for Visual Basic 5 and Visual Basic 6 executables.**

[![License: MIT](https://img.shields.io/badge/License-MIT-22d3ee?style=for-the-badge)](LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-Strict-3178c6?style=for-the-badge&logo=typescript&logoColor=white)](tsconfig.json)
[![P-Code](https://img.shields.io/badge/P--Code-visualbasic%200.7.2-8b6cff?style=for-the-badge)](THIRD_PARTY_NOTICES.md)
[![MCP Tools](https://img.shields.io/badge/MCP%20Tools-37-3ddc97?style=for-the-badge)](#mcp-server-37-tools)

[Capabilities](#core-capabilities) · [Architecture](#architecture) · [Quick Start](#quick-start) · [MCP Server](#mcp-server-37-tools) · [Security Model](#security-model) · [Attribution](#attribution-and-license)

</div>

> [!NOTE]
> This repository (`rkkswx/VBLens`) is an actively extended workstation fork of [SoWhatNaniv/VBLens](https://github.com/SoWhatNaniv/VBLens). It preserves the upstream native/P-Code decompiler, Electron desktop app, and MCP server while adding binary `.frx`/`.ctx` reconstruction, provenance-tracked evidence, a safe internal P-Code tracing simulator, persistent analysis snapshots, a project intelligence graph, a unified resource explorer, and semantic binary diffing.

---

## Core Capabilities

| Capability | Description |
|---|---|
| **Native x86 & P-Code Decompilation** | Recovers structured Visual Basic (`If/ElseIf`, `Select Case`, `For/Next`, `Do/Loop`, `Property Get/Let`, typed locals, Win32 struct arguments) from both Native IA-32 and P-Code executables. Includes the updated **`visualbasic 0.7.2`** 6-table P-Code opcode specification with variable-length operand decoding (`%F`, `%L`, `%N`, `%D`). |
| **Accurate Form Designer & Layers** | Decodes compiled VB6 binary form streams with twips-accurate geometry (including `ScaleMode = 3` containers), front-to-back sibling Z-order, classic Windows previews for ActiveX/UserControls, a collapsible **Layers** drawer (per-control visibility and Bring-to-Front for stacked tab panels), and an **Embedded Assets** gallery. |
| **VB6 IDE-Ready Project Export** | Exports a complete `.zip` workspace containing `.vbp`, `.frm` + binary **`.frx`**, `.ctl` + binary **`.ctx`** (real hex offsets for `Picture`, `Icon`, `List`, and multiline strings), `.bas`, `.cls`, curated **`modWin32Api.bas`** declarations, canonical ActiveX `Object=` versions, PE `VersionInfo` fields, and a 32-bit **`.res`** resource file. |
| **Evidence & Provenance System** | Tracks deterministic provenance rules separating confirmed binary facts (`EXACT`) from `RECONSTRUCTED`, `INFERRED`, `APPROXIMATE`, and `UNRESOLVED` items. Supports analyst verification (`VERIFIED` / `DISPUTED`), priority review filtering, JSON/CSV export, and offline HTML/Markdown reports. |
| **Safe P-Code Tracing Simulator** | Internal pure-TypeScript P-Code VM supporting Step Into, Step Over, Continue, Reset, Breakpoints, Evaluation Stack, FPU Stack, Locals/Arguments inspection, Call Stack, step limits, trace JSON export, explicit runtime stubs, and explicit `UNSUPPORTED` opcode reporting. |
| **Persistent Analysis Database** | Computes synchronous binary **SHA-256**, auto-saves and auto-restores renames, comments, and evidence reviews in **IndexedDB**, detects binary changes on mismatch, and supports portable gzip-compressed **`.vblens`** project files with versioned schema migrations. |
| **Project Intelligence Graph** | Maps Forms, Modules, Classes, UserControls, Procedures, Events, Controls, APIs, DLLs, OCX components, and Resources with evidence-backed typed edges (`OWNS`, `CALLS`, `IMPORTS`, `HANDLES_EVENT`, `USES_CONTROL`, `DEPENDS_ON`, `ACCESSES_RESOURCE`) and flags zero-static-caller procedures strictly as unreachable candidates. |
| **Unified Resource Explorer** | Combines PE `.rsrc` entries (`ICON`, `BITMAP`, `MANIFEST`, `VERSION`, `RCDATA`, etc.) and Form `.frx`/`.ctx` embedded pictures in one view with bounds validation, DIB/ICO preview wrapping, hex/text previews, cross-reference navigation, and single-click export. |
| **Semantic Binary & Procedure Diff** | Compares two VB5/VB6 executables independently of shifted virtual addresses across PE sections, procedures, events, controls, dependencies, resources, and strings, with Diff JSON export. |
| **Automated Semantic Benchmark** | Ground-truth regression harness (`npm run benchmark`) measuring exact vs approximate vs unsupported reconstruction across control flow, expressions, type recovery, P-Code encoding, `.frx` serialization, API/OCX resolution, and evidence rule integrity. |

---

## Architecture

```mermaid
flowchart LR
  BIN["VB5/VB6 Binary (.exe / .dll / .ocx)"] --> PE["PE32 & Resource Parser (src/core/pe)"]
  PE --> VB["VB Header, Object & Form Decoders (src/core/vb)"]
  VB --> NAT["Native IA-32 Disassembler & Decompiler (src/core/x86, decompiler)"]
  VB --> PC["P-Code 0.7.2 Decoder & VM Simulator (src/core/pcode, tracing)"]
  VB --> REC["IDE Project Reconstructor (.vbp/.frx/.res) (src/core/vb/reconstructor.ts)"]
  NAT --> SES["Session Facade (src/core/session.ts)"]
  PC --> SES
  REC --> SES
  SES --> EV["Evidence, Graph, Resources & Diff (src/core/evidence, graph, resources, diff)"]
  SES --> DB["Persistent Snapshots (.vblens / IndexedDB) (src/core/database)"]
  EV --> UI["React / Electron Workstation UI (src/ui)"]
  DB --> UI
  EV --> MCP["MCP Server — 37 Provenance-Aware Tools (mcp/)"]
```

---

## Quick Start

### Requirements
- Node.js 20.3 or newer

### Development (Web UI)
```bash
git clone -b feat/vb6-project-reconstructor https://github.com/rkkswx/VBLens.git
cd VBLens
npm install
npm run dev
```
Open the local URL printed by Vite (default `http://localhost:5174/`) and drop any VB5/VB6 `.exe`, `.dll`, or `.ocx` onto the window.

### Desktop App & Production Builds
```bash
npm run build        # Single-file web build (dist/index.html)
npm run build:mcp    # Standalone MCP server bundle (dist-mcp/vblens-mcp.mjs)
npm run desktop      # Launch Electron desktop app
npm run dist:win     # Package Windows x64 zip
npm run dist:linux   # Package Linux build
```

### Verification & Benchmarks
```bash
npm run typecheck    # Strict TypeScript check
npm run test:unit    # Core unit tests (native, IR, types, P-Code 0.7.2, .frx, evidence, VM, persistence, graph, diff)
npm run benchmark    # Reproducible ground-truth semantic benchmark
```

---

## MCP Server (37 Tools)

VBLens ships an embedded [Model Context Protocol](https://modelcontextprotocol.io) server (`npm run mcp` or `dist-mcp/vblens-mcp.mjs`) so AI coding and reverse-engineering agents can inspect binaries alongside the desktop workspace.

| Category | Tools |
|---|---|
| **File & Overview** | `vb_open_file`, `vb_list_files`, `vb_close_file`, `vb_get_overview`, `vb_list_objects`, `vb_list_procedures` |
| **Code & Disassembly** | `vb_decompile`, `vb_decompile_object`, `vb_disassemble`, `vb_get_cfg`, `vb_get_procedure_info`, `vb_get_xrefs`, `vb_resolve_address`, `vb_read_bytes` |
| **Search & Metadata** | `vb_list_strings`, `vb_list_imports`, `vb_list_api_declares`, `vb_get_form`, `vb_search`, `vb_search_code` |
| **Annotations & Export** | `vb_rename`, `vb_set_comment`, `vb_load_type_library`, `vb_export_project` |
| **Evidence & Reports** | `vb_get_evidence`, `vb_get_review_items`, `vb_get_analysis_report` |
| **P-Code Simulation** | `vb_trace_pcode`, `vb_get_execution_state` |
| **Intelligence & Diff** | `vb_get_project_graph`, `vb_get_dependencies`, `vb_get_resources`, `vb_compare_binaries` |
| **Live App Sync** | `vb_app_status`, `vb_open_app`, `vb_get_user_view`, `vb_show_in_app` |

---

## Security Model

VBLens is strictly a **static analysis** workstation:
- Target `.exe`, `.dll`, and `.ocx` files are parsed as raw byte buffers and are **never executed**.
- Untrusted DLLs are **never loaded** into the host process, and COM/ActiveX controls are **never instantiated**.
- The P-Code Tracing Simulator runs an isolated internal interpreter with explicit pure runtime stubs, step/call-depth limits, and explicit reporting for unsupported opcodes.
- Original input binaries are never modified in place.

---

## Documentation

- [docs/UPGRADE_AUDIT.md](docs/UPGRADE_AUDIT.md) — Architecture audit, reference comparison, licensing assessment, and phased design plan.
- [docs/REFERENCE_FEATURE_MATRIX.md](docs/REFERENCE_FEATURE_MATRIX.md) — Feature gap analysis and implementation matrix.
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — Third-party library and data table attributions.

---

## Attribution and License

- Licensed under the **MIT License** — see [LICENSE](LICENSE).
- Upstream project: [SoWhatNaniv/VBLens](https://github.com/SoWhatNaniv/VBLens) by Niv (SoWhatNaniv) and VBLens contributors.
- P-Code opcode table (`src/core/data/pcode-opcodes.json`) derived from `data/opcodes.csv` of the [`visualbasic`](https://crates.io/crates/visualbasic) Rust crate (v0.7.2, Apache-2.0) — see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [third_party/visualbasic-crate-LICENSE.txt](third_party/visualbasic-crate-LICENSE.txt).
