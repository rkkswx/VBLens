<div align="center">

<img src="docs/banner.png" alt="VBLens Advanced Workstation" width="100%">

# VBLens — Advanced VB5/VB6 Reverse-Engineering Workstation

**Static-only decompiler, binary form reconstructor, P-Code tracing simulator, provenance analyzer, and 37-tool MCP server for Visual Basic 5 and Visual Basic 6 executables.**

[![License: MIT](https://img.shields.io/badge/License-MIT-22d3ee?style=for-the-badge)](LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-Strict-3178c6?style=for-the-badge&logo=typescript&logoColor=white)](tsconfig.json)
[![Electron](https://img.shields.io/badge/Electron-45-47848f?style=for-the-badge&logo=electron&logoColor=white)](package.json)
[![P-Code](https://img.shields.io/badge/P--Code-visualbasic%200.7.2-8b6cff?style=for-the-badge)](THIRD_PARTY_NOTICES.md)
[![MCP Tools](https://img.shields.io/badge/MCP%20Tools-37-3ddc97?style=for-the-badge)](#mcp-server-37-tools)

[Showcase](#interface-showcase) · [Capabilities](#core-capabilities) · [Architecture](#architecture) · [Quick Start](#quick-start) · [MCP Server](#mcp-server-37-tools) · [Security](#security-model)

<br>

<img src="docs/code.png" alt="VBLens decompiled Visual Basic code workspace" width="100%">

</div>

> [!NOTE]
> This repository (`rkkswx/VBLens`) is an extended workstation fork of [SoWhatNaniv/VBLens](https://github.com/SoWhatNaniv/VBLens). It preserves the upstream native/P-Code decompiler, desktop app, and MCP server while adding binary `.frx`/`.ctx` reconstruction, provenance-tracked evidence, a safe internal P-Code tracing simulator, persistent analysis snapshots, a project intelligence graph, a unified resource explorer, and semantic binary diffing.

---

## Interface Showcase

<table>
<tr>
<td width="50%" valign="top">

### Project Overview & Intelligence
Inspect VB5/VB6 headers, object tables, runtime usage, SHA-256 verification, and navigate the **Project Intelligence Graph** across forms, modules, classes, procedures, events, Win32 APIs, OCX components, and resources.

</td>
<td width="50%"><img src="docs/overview.png" alt="VBLens Project Overview"></td>
</tr>
<tr>
<td width="50%"><img src="docs/designer.png" alt="VBLens Form Designer"></td>
<td width="50%" valign="top">

### Visual Form Designer, Layers & Assets
Decodes compiled binary form streams with twips-accurate geometry (including `ScaleMode = 3` containers), front-to-back sibling Z-order, classic Windows ActiveX/UserControl previews, a **Layers** drawer (per-control visibility and Bring-to-Front for stacked tab panels), and an **Embedded Assets** gallery with single-click image export.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### Synchronized Code, Disassembly & Evidence
View structured Visual Basic side-by-side with IA-32 or P-Code disassembly. Audit every recovered procedure, event, declaration, control, and resource in the **Evidence** tab—distinguishing confirmed `EXACT` binary facts from `INFERRED`, `APPROXIMATE`, and `UNRESOLVED` items with JSON/CSV and offline HTML/Markdown reports.

</td>
<td width="50%"><img src="docs/split.png" alt="VBLens split code and disassembly view"></td>
</tr>
<tr>
<td width="50%"><img src="docs/graph.png" alt="VBLens Control-Flow Graph"></td>
<td width="50%" valign="top">

### Control-Flow Graph & Safe P-Code Tracer
Explore procedure CFGs with pan, zoom, and minimap. For P-Code executables, step through instructions inside the isolated internal **P-Code Tracing Simulator** (Step Into, Step Over, Continue, Breakpoints, Evaluation Stack, Locals/Args, explicit runtime stubs, and Trace JSON export) powered by the `visualbasic 0.7.2` opcode table.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### Command Palette, Persistence & Binary Diff
Jump anywhere with `Ctrl+K`, search decompiled code with `Ctrl+Shift+F`, auto-save/restore annotations via IndexedDB or portable `.vblens` project files, explore PE `.rsrc` + `.frx` assets in the **Unified Resource Explorer**, and compare two executable versions semantically with **Binary Diff**.

</td>
<td width="50%"><img src="docs/palette.png" alt="VBLens Command Palette"></td>
</tr>
</table>

---

## Core Capabilities

| Capability | Description |
|---|---|
| **Native x86 & P-Code Decompilation** | Recovers structured Visual Basic (`If/ElseIf`, `Select Case`, `For/Next`, `Do/Loop`, `Property Get/Let`, typed locals, Win32 struct arguments) from Native IA-32 and P-Code binaries, upgraded to the `visualbasic 0.7.2` P-Code opcode specification (`%F`, `%L`, `%N`, `%D`). |
| **VB6 IDE-Ready Project Export** | Exports a `.zip` project containing `.vbp`, `.frm` + binary `.frx`, `.ctl` + binary `.ctx` (real hex offsets for `Picture`, `Icon`, `List`, and multiline strings), `.bas`, `.cls`, curated `modWin32Api.bas` Win32 declarations, canonical ActiveX `Object=` versions, PE `VersionInfo`, and a 32-bit `.res` resource file. |
| **Evidence & Provenance System** | Deterministic provenance rules separating `EXACT` binary facts from `RECONSTRUCTED`, `INFERRED`, `APPROXIMATE`, and `UNRESOLVED` artifacts, with inline analyst review (`VERIFIED` / `DISPUTED`), JSON/CSV export, and offline HTML/Markdown reports. |
| **Safe P-Code Tracing Simulator** | Pure-TypeScript internal P-Code VM with Step Into/Over, Continue, Breakpoints, Evaluation/FPU Stack, Locals/Args, Call Stack, step limits, explicit runtime stubs, and explicit `UNSUPPORTED` opcode reporting. |
| **Persistent Analysis Database** | Synchronous binary SHA-256 verification, IndexedDB auto-save/auto-restore, and gzip-compressed `.vblens` project snapshots with versioned schema migrations. |
| **Project Intelligence Graph** | Project-wide typed relationship graph (`OWNS`, `CALLS`, `IMPORTS`, `HANDLES_EVENT`, `USES_CONTROL`, `DEPENDS_ON`, `ACCESSES_RESOURCE`) with safe zero-static-caller unreachable candidate detection. |
| **Unified Resource Explorer** | Combines PE `.rsrc` (`ICON`, `BITMAP`, `MANIFEST`, `VERSION`, `RCDATA`) and Form `.frx`/`.ctx` pictures with bounds validation, DIB/ICO preview wrapping, hex/text inspection, and individual export. |
| **Semantic Binary & Procedure Diff** | Address-independent comparison across PE sections, procedures, events, controls, dependencies, resources, and strings, with Diff JSON export. |
| **Automated Semantic Benchmark** | Ground-truth harness (`npm run benchmark`) verifying control flow, expressions, type recovery, P-Code 0.7.2 encoding, `.frx` reconstruction, API/OCX resolution, and evidence integrity. |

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

## MCP Server (37 Tools)

VBLens includes an embedded [Model Context Protocol](https://modelcontextprotocol.io) server (`npm run mcp` or `dist-mcp/vblens-mcp.mjs`) allowing AI agents to inspect the same binary alongside your desktop window.

<div align="center">
<img src="docs/agent.png" alt="AI agent working alongside VBLens via MCP" width="100%">
</div>

<br>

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
