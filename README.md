<div align="center">

<img src="docs/banner.png" alt="VBLens Advanced Workstation" width="100%">

<br>

<h1>VBLens Workstation</h1>

<p>
  <strong>Static-only Visual Basic 5 &amp; 6 reverse-engineering workstation.</strong><br>
  Native IA-32 &amp; P-Code decompiler, binary form reconstructor, static symbolic &amp; P-Code tracer, MSVBVM60 runtime intelligence, provenance analyzer, and 38-tool MCP server.
</p>

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-22d3ee?style=for-the-badge" alt="License: MIT"></a>
  <a href="tsconfig.json"><img src="https://img.shields.io/badge/TypeScript-Strict-3178c6?style=for-the-badge&logo=typescript&logoColor=white" alt="TypeScript Strict"></a>
  <a href="package.json"><img src="https://img.shields.io/badge/Electron-45-47848f?style=for-the-badge&logo=electron&logoColor=white" alt="Electron 45"></a>
  <a href="THIRD_PARTY_NOTICES.md"><img src="https://img.shields.io/badge/P--Code-visualbasic%200.7.2-8b6cff?style=for-the-badge" alt="P-Code visualbasic 0.7.2"></a>
  <a href="#mcp-server-38-tools"><img src="https://img.shields.io/badge/MCP%20Tools-38-3ddc97?style=for-the-badge" alt="38 MCP Tools"></a>
</p>

<p>
  <a href="#highlights">Highlights</a> &nbsp;&bull;&nbsp;
  <a href="#interface-showcase">Showcase</a> &nbsp;&bull;&nbsp;
  <a href="#fork-comparison">Fork Comparison</a> &nbsp;&bull;&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;&bull;&nbsp;
  <a href="#mcp-server-38-tools">MCP Server</a> &nbsp;&bull;&nbsp;
  <a href="#quick-start">Quick Start</a>
</p>

<br>

<img src="docs/code.png" alt="VBLens decompiled Visual Basic code workspace" width="100%">

</div>

<br>

> [!NOTE]
> **`rkkswx/VBLens`** is an actively extended workstation fork of [SoWhatNaniv/VBLens](https://github.com/SoWhatNaniv/VBLens). It keeps the upstream static analysis core, desktop UI, and MCP architecture intact while adding IDE-ready `.frx`/`.ctx`/`.res` reconstruction, provenance-tracked evidence, a safe internal P-Code tracing simulator, persistent `.vblens` analysis snapshots, a project intelligence graph, a unified resource explorer, and semantic binary diffing.

---

## Highlights

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>VB6 IDE-Ready Project Reconstruction</h3>
      <p>Exports complete <code>.zip</code> workspaces with <code>.vbp</code>, <code>.frm</code> + binary <code>.frx</code>, <code>.ctl</code> + binary <code>.ctx</code> (real hex offsets for <code>Picture</code>, <code>Icon</code>, <code>List</code>, and multiline strings), curated <code>modWin32Api.bas</code> signatures, canonical ActiveX TypeLib headers, PE <code>VersionInfo</code>, and a 32-bit <code>.res</code> file.</p>
    </td>
    <td width="50%" valign="top">
      <h3>Evidence &amp; Provenance Tracking</h3>
      <p>Separates confirmed binary facts (<code>EXACT</code>) from <code>RECONSTRUCTED</code>, <code>INFERRED</code>, <code>APPROXIMATE</code>, and <code>UNRESOLVED</code> artifacts using deterministic rules. Supports inline analyst review (<code>VERIFIED</code> / <code>DISPUTED</code>), JSON/CSV export, and offline HTML/Markdown reports.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>Safe Internal P-Code &amp; Native x86 Symbolic Tracer</h3>
      <p>Step through P-Code or Native IA-32 procedures statically without ever executing the target binary. Tracks evaluation stacks, IA-32 registers (<code>EAX..EDI</code>), CPU flags, stack/frame slots, branch conditions (with <strong>Force Take / Skip</strong> overrides), breakpoints, explicit runtime stubs, and Trace JSON export.</p>
    </td>
    <td width="50%" valign="top">
      <h3>Intelligence Graph, Resources &amp; Diff</h3>
      <p>Explore project-wide entity relationships (with safe zero-static-caller candidate detection), inspect and export unified PE <code>.rsrc</code> + Form <code>.frx</code> resources with bounds checks, persist work via IndexedDB or portable <code>.vblens</code> files, and compare two executable versions semantically.</p>
    </td>
  </tr>
</table>

---

## Interface Showcase

<table>
  <tr>
    <td width="46%" valign="top">
      <h3>Project Overview &amp; Intelligence Graph</h3>
      <p>Inspect VB5/VB6 headers, object tables, SHA-256 verification, and runtime usage. Open the <strong>Project Graph</strong> to trace typed, evidence-backed relationships (<code>OWNS</code>, <code>CALLS</code>, <code>IMPORTS</code>, <code>HANDLES_EVENT</code>, <code>USES_CONTROL</code>, <code>DEPENDS_ON</code>, <code>ACCESSES_RESOURCE</code>) across the entire binary.</p>
    </td>
    <td width="54%"><img src="docs/overview.png" alt="VBLens Project Overview"></td>
  </tr>
  <tr>
    <td width="54%"><img src="docs/designer.png" alt="VBLens Form Designer"></td>
    <td width="46%" valign="top">
      <h3>Form Designer, Layers &amp; Embedded Assets</h3>
      <p>Renders compiled VB6 forms with twips-accurate geometry (including <code>ScaleMode = 3</code> containers), front-to-back sibling Z-order, classic Windows previews for ActiveX/UserControls, a collapsible <strong>Layers</strong> drawer (visibility toggle &amp; Bring-to-Front for stacked tab panels), and an <strong>Assets</strong> gallery with single-click download.</p>
    </td>
  </tr>
  <tr>
    <td width="46%" valign="top">
      <h3>Code, Disassembly &amp; Evidence Audit</h3>
      <p>Navigate synchronized structured Visual Basic alongside IA-32 or P-Code disassembly. Switch to the <strong>Evidence</strong> tab to filter every procedure, event, API declare, control, and resource by confidence, reconstruction status, and review state.</p>
    </td>
    <td width="54%"><img src="docs/split.png" alt="VBLens split code and disassembly view"></td>
  </tr>
  <tr>
    <td width="54%"><img src="docs/graph.png" alt="VBLens Control-Flow Graph"></td>
    <td width="46%" valign="top">
      <h3>Control-Flow Graph &amp; P-Code Tracer</h3>
      <p>Analyze procedure CFGs with pan, zoom, and minimap. On P-Code binaries, launch the <strong>P-Code Tracer</strong> to set breakpoints, inspect stack and local frames step-by-step, and export reproducible traces.</p>
    </td>
  </tr>
  <tr>
    <td width="46%" valign="top">
      <h3>Command Palette, Persistence &amp; Diff</h3>
      <p>Press <code>Ctrl+K</code> to jump to any symbol, save or load compressed <code>.vblens</code> analysis snapshots (with SHA-256 verification), inspect PE/FRX assets in the <strong>Resource Explorer</strong>, or launch <strong>Binary Diff</strong> to compare two builds semantically.</p>
    </td>
    <td width="54%"><img src="docs/palette.png" alt="VBLens Command Palette"></td>
  </tr>
</table>

---

## Fork Comparison

| Area | Upstream VBLens | `rkkswx/VBLens` Workstation |
|---|---|---|
| **Form Parser & Designer** | Intrinsic & ActiveX rendering | Fixes `CheckBox.Value` 1-byte decode, `ScaleMode=3` twips scaling, sibling Z-order, popup-only menus, ActiveX classic previews, **Layers** drawer, and **Assets** gallery |
| **P-Code Opcode Table** | `visualbasic 0.2.1` | Upgraded to **`visualbasic 0.7.2`** (14 size fixes, 145 operand formats, `%F`/`%L`/`%N`/`%D` variable decoders) |
| **Project Export (`.zip`)** | `.vbp`, `.frm`, `.bas`, `.cls`, raw pictures | Adds binary **`.frx`/`.ctx`** with real hex offsets, typed **`modWin32Api.bas`**, canonical OCX headers, PE **`VersionInfo`**, and 32-bit **`.res`** |
| **Provenance & Reporting** | Basic heuristic flag | Full **Evidence** engine (`EXACT`..`UNRESOLVED`), inline review, JSON/CSV export, offline HTML/Markdown reports, and `npm run benchmark` |
| **Static Tracing** | Static disassembly & decompile | Safe internal **P-Code Tracing Simulator** + **Native x86 Symbolic Execution Tracer** (registers, flags, stack slots, branch Force Take/Skip, breakpoints, trace JSON) |
| **Persistence** | TypeLib IndexedDB cache | **Annotation & Metadata Persistence** (SHA-256, IndexedDB auto-save/restore for renames, comments & evidence reviews, schema migrations, `.vblens` files) |
| **Graph, Resources & Diff** | Per-procedure CFG | **Project Intelligence Graph**, **Unified Resource Explorer** (PE + FRX), and **Semantic Binary Diff** |
| **Type Recovery** | Basic local `Dim` & Win32 structs | **Advanced Type Recovery**: `ByRef`/`ByVal` parameter signatures, COM ProgID (`CreateObject`), `SAFEARRAY` element types (`Split`/`Filter`/stores), `VarPtr` aliasing, and UDT field layouts |
| **Runtime Intelligence** | Ordinal name lookup | **MSVBVM50/60 Knowledge Base** (630+ exports: ordinals, signatures, return types, behavior, risk tags, related pairs, and binary risk profiler) |
| **MCP Server** | 28 tools | **38 tools** (+10 provenance, tracing, runtime intelligence, graph, dependency, resource, diff, and report tools) |

---

## Architecture

```mermaid
flowchart LR
  BIN["VB5/VB6 Binary<br/>(.exe / .dll / .ocx)"] --> PE["PE32 &amp; Resource Parser<br/>src/core/pe"]
  PE --> VB["VB Header &amp; Form Decoders<br/>src/core/vb"]
  VB --> NAT["Native IA-32 Engine<br/>src/core/x86, decompiler"]
  VB --> PC["P-Code 0.7.2 &amp; VM Tracer<br/>src/core/pcode, tracing"]
  VB --> REC["IDE Reconstructor<br/>src/core/vb/reconstructor.ts"]
  NAT --> SES["Session Facade<br/>src/core/session.ts"]
  PC --> SES
  REC --> SES
  SES --> EV["Evidence, Graph, Resources &amp; Diff<br/>src/core/{evidence,graph,resources,diff}"]
  SES --> DB["Snapshots &amp; SHA-256<br/>src/core/database"]
  EV --> UI["React / Electron Workstation<br/>src/ui"]
  DB --> UI
  EV --> MCP["MCP Server (38 Tools)<br/>mcp/"]
```

---

## MCP Server (38 Tools)

VBLens embeds a [Model Context Protocol](https://modelcontextprotocol.io) server (`npm run mcp` or `dist-mcp/vblens-mcp.mjs`) so AI agents can inspect the exact same binary alongside your desktop window.

<table>
  <tr>
    <td width="50%"><img src="docs/agent.png" alt="AI agent inspecting code in VBLens"></td>
    <td width="50%"><img src="docs/agent-settings.png" alt="VBLens MCP agent settings"></td>
  </tr>
</table>

<details>
<summary><strong>View all 38 MCP tools by category</strong></summary>

<br>

| Category | Tools |
|---|---|
| **File & Overview** | `vb_open_file`, `vb_list_files`, `vb_close_file`, `vb_get_overview`, `vb_list_objects`, `vb_list_procedures` |
| **Code & Disassembly** | `vb_decompile`, `vb_decompile_object`, `vb_disassemble`, `vb_get_cfg`, `vb_get_procedure_info`, `vb_get_xrefs`, `vb_resolve_address`, `vb_read_bytes` |
| **Search & Metadata** | `vb_list_strings`, `vb_list_imports`, `vb_list_api_declares`, `vb_get_form`, `vb_search`, `vb_search_code` |
| **Annotations & Export** | `vb_rename`, `vb_set_comment`, `vb_load_type_library`, `vb_export_project` |
| **Evidence & Reports** | `vb_get_evidence`, `vb_get_review_items`, `vb_get_analysis_report` |
| **P-Code Simulation** | `vb_trace_pcode`, `vb_get_execution_state` |
| **Intelligence & Diff** | `vb_get_runtime_info`, `vb_get_project_graph`, `vb_get_dependencies`, `vb_get_resources`, `vb_compare_binaries` |
| **Live App Sync** | `vb_app_status`, `vb_open_app`, `vb_get_user_view`, `vb_show_in_app` |

</details>

---

## Quick Start

### Prerequisites
- Node.js `>= 20.3`

### Run Locally (Web Workstation)
```bash
git clone -b workstation https://github.com/rkkswx/VBLens.git
cd VBLens
npm install
npm run dev
```
Open the local Vite URL (default `http://localhost:5174/`) and drop any VB5/VB6 `.exe`, `.dll`, or `.ocx` onto the window.

### Build & Verify
```bash
npm run typecheck    # Strict TypeScript check
npm run test:unit    # 23 core unit tests (including Corpus Benchmark, Advanced Type Recovery & MSVBVM60 intel)
npm run benchmark    # Ground-truth semantic benchmark (10/10 EXACT)
npm run benchmark:corpus -- <exe-or-dir>  # Static real-binary VB5/VB6 corpus benchmark (Markdown + JSON)
npm run build        # Single-file web bundle (dist/index.html)
npm run build:mcp    # Standalone MCP server (dist-mcp/vblens-mcp.mjs)
npm run desktop      # Launch Electron desktop app
```

<details>
<summary><strong>Keyboard shortcuts</strong></summary>

<br>

| Shortcut | Action |
|---|---|
| `Ctrl+K` / `Ctrl+P` | Open Command Palette (jump to symbol, save/load `.vblens`, export report, open Diff/Tracer) |
| `Ctrl+Shift+F` | Search decompiled code across the entire project |
| `G` | Go to virtual address or symbol name |
| `Tab` | Toggle Code / Disassembly view |
| `Space` | Open procedure Control-Flow Graph |
| `N` / `;` / `X` | Rename symbol / Add comment / Show cross-references |
| `Alt+Left` / `Alt+Right` | Navigate back / forward |

</details>

---

## Security Model

VBLens is strictly a **static analysis** workstation:
- Target `.exe`, `.dll`, and `.ocx` files are parsed purely as byte buffers and are **never executed**.
- Untrusted DLLs are **never loaded**, and COM/ActiveX controls are **never instantiated**.
- The P-Code Tracing Simulator runs an isolated internal interpreter with explicit runtime stubs, step/call-depth limits, and explicit reporting for unsupported opcodes.
- Original input binaries are never modified in place.

---

## Documentation & Attribution

- **Audit & Roadmap:** [docs/UPGRADE_AUDIT.md](docs/UPGRADE_AUDIT.md) · [docs/REFERENCE_FEATURE_MATRIX.md](docs/REFERENCE_FEATURE_MATRIX.md)
- **License:** [MIT License](LICENSE) — `Copyright (c) 2026 Niv (SoWhatNaniv) and VBLens contributors`.
- **Upstream:** [SoWhatNaniv/VBLens](https://github.com/SoWhatNaniv/VBLens).
- **Third-Party Data:** P-Code opcode table (`src/core/data/pcode-opcodes.json`) derived from `data/opcodes.csv` of the [`visualbasic`](https://crates.io/crates/visualbasic) Rust crate (v0.7.2, Apache-2.0) — see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [third_party/visualbasic-crate-LICENSE.txt](third_party/visualbasic-crate-LICENSE.txt).
