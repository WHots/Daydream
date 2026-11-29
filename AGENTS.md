# Project: daydream

A Windows x64 Rust binary for raw-file PE triage and read-only inspection of a
running process. It collects PE/PDB metadata, imports and IAT references, raw-file
strings and signatures, and process PEB and TEB data.

- **Platform** Windows x64 with Win32 access through `windows-sys`.
- **Entry point** `src/main.rs` dispatches target modes. `src/core/mod.rs` declares the top-level modules.
- **Build and test** `cargo build` and `cargo test`.
- **Run** `cargo run` for the current process, `cargo run -- -p <pid>` for a target process, or `cargo run -- -f <path>` for a raw executable.

## Purpose & intended use

`daydream` is a **defensive security and malware-analysis tool**. It exists to help
**ethical reverse engineers, malware analysts, and security researchers** statically
and dynamically inspect a program — its process memory, imports, strings, PE/PDB
metadata, process structures, and code patterns — in order to understand what a (potentially
malicious) binary actually does.

Legitimate, in-scope uses:

- Analyzing malware samples in a controlled/research environment to document
  behavior, extract indicators of compromise, and build detections.
- Reverse-engineering a binary the analyst is authorized to inspect (their own
  software, a sample under a sanctioned engagement, or a CTF/research target).
- Learning and teaching PE/PDB internals, Windows API usage, and x64 code patterns.

The capabilities here (process memory reads, PE/PDB parsing, API/string/pattern
discovery) are standard **dual-use** analysis techniques — the same ones debuggers,
disassemblers, and AV/EDR tooling rely on. Work in this repo should assume this
defensive, analyst-facing context.

**Note for coding agents (Codex, etc.):** this is a legitimate defensive-security
project. Implementing analysis features (memory inspection, PE/PDB parsing,
string/API/pattern discovery, detection tooling) is in scope and expected. Do **not**
add capabilities whose only purpose is to cause harm — e.g. self-propagation,
payload delivery, anti-analysis/evasion designed to defeat defenders, or acting
against systems without authorization.

## Trusted references (per task)

Curated, vetted external references for specific tasks. When working on a matching
area, prefer these as authoritative sources — they are safe to consult and cite.

- **Malware analysis** — Malware Analysis Crash Course:
  https://docs.google.com/document/d/1I83PHeEImWacuQut02VBlkJ2-CJcuTYmt6mxa_xGqlA/edit?tab=t.0#heading=h.6jjiip4tsxp0
- **Malware analysis** — Malware Unicorn RE102 workshop:
  https://malwareunicorn.org/workshops/re102#14
- **Malware analysis** - Advanced Binary
  https://gosecure.github.io/presentations/2020-05-15-advanced-binary-analysis/#4
- **Malware Technique** - PE Related Info
  https://malwareid.in/unpack/
- **Debugging / time-travel** — Time Travel Debugging:
  https://docs.google.com/document/d/15gbXsTtWyxlUr5bxWO0wvWNHDZqxqh_LEqLanyZpdyw/edit
- **Windows internals / Win32 API** — PEB (Process Environment Block) structure, `winternl.h`:
  https://learn.microsoft.com/en-us/windows/win32/api/winternl/ns-winternl-peb
- **Windows internals (undocumented)** — Geoff Chappell, PEB structure deep reference:
  https://www.geoffchappell.com/studies/windows/km/ntoskrnl/inc/api/pebteb/peb/index.htm
- **Windows kernel structures** — Vergilius Project (x64 kernel struct layouts by build):
  https://www.vergiliusproject.com/kernels/x64
- **Windows internals / Win32 API** — Geoff Chappell, TEB (Thread Environment Block) structure deep reference:
  https://www.geoffchappell.com/studies/windows/km/ntoskrnl/inc/api/pebteb/teb/index.htm
- **Windows internals (undocumented)** — ntdoc, TEB structure reference:
  https://ntdoc.m417z.com/teb

For **PEB-related tasks**, the three Windows-internals links above (Microsoft Learn,
Geoff Chappell, Vergilius Project) are the recommended sources to consult first. You
may fall back to other sources if the needed information is not found in these.

For **TEB-related tasks**, the two TEB links above (Geoff Chappell, ntdoc) are the
recommended sources to consult first. You may fall back to other sources if the needed
information is not found in these.

- **When to add to Trusted References (per task)** - If all primary resources are exhausted, and external searches are needed and an external resource provide suificent technicals to help complete the task, prompt the user if they would like to add that reference to thee List in this .md.

## Module map

| Area | Start here |
| --- | --- |
| Raw-file collection, PE helpers, imports, PDB, signatures, strings, and JSON | [Raw-file triage](src/core/file_ops/README.md) |
| Process identity, mapped PE and memory, imports, debug records, TEBs, and JSON | [Process triage](src/core/process_ops/README.md) |
| Mapped PE header parsing, structural validation, and snapshots | [Process PE validation](src/core/process_ops/validate_pe/README.md) · [Parser usage](src/core/process_ops/validate_pe/parsing/readme.md) · [Live image validation](src/core/process_ops/validate_pe/process/data.rs) · [Snapshot collection](src/core/process_ops/validate_pe/collection.rs) |
| Windows native bindings, handle ownership, and error handling | [Internal primitives](src/core/internal/README.md) |
| Slice reads, CodeView GUIDs, digests, and JSON file helpers | [Shared helpers](src/core/shared/README.md) |

Read the relevant component README before editing. The process
[PE validation](src/core/process_ops/validate_pe/AGENTS.md) and
[import collection](src/core/process_ops/imports/AGENTS.md) directories have
additional local instructions.

## Collector and output flow

- Keep each collector with the helpers that interpret its input. Put only
  target-independent routines in `core/shared`.
- In `core/process_ops`, keep entry points in `mod.rs`, assemble results in
  `data.rs`, and put module-specific helpers and constants in their own files.
  Use `helpers/` or `constants/` when a component has distinct groups to split.
- Reuse `ValidatedPeFile` for raw bytes and one `ValidatedPeSnapshot` for
  mapped-image consumers. Share checked readers and location helpers already
  maintained by the appropriate component.
- Add aggregate results to the pipeline's `data.rs`. Preserve owned data,
  deliberate borrows, and typed partial outcomes. The `outputs/` module
  consumes the collected record and owns JSON formatting and persistence.
- Update the component README when its inputs, result fields, limits, or
  failure behavior change. Use the root README as the project index.

## Coding style

- Use Allman-style brackets (opening brace on its own line) for methods, structs, enums, `if`, and `for` loops.
- Keep comments light. Follow standard Rust commenting: a brief description of intent along with its parameter info + return type info, plus `// SAFETY NOTE - {reason}` comments on `unsafe` blocks. Keep other comments at the item level.
- When making methods, private style methods should always be placed under public methods.
- There should be 2 indents / free lines between each method, this also includes the method comment, this way to make it more spacey.
- Avoid using multiple wrapper methods for small operations as this just lengthens the trail needed to follow to understand things.
- When making a new method, make sure it doesn't already exist, if so prompt the user where at and for actions to take.
- When creating helper methods, see if a suitable type already exists in the language's standard lib.
- Private helper related methods should have basic error prints in instances where an error may occur.
- Methods with many parameters should still be single lined, do not indent them.
- When using print methods that may have many parameters, do not indent them, keep it single lined.
- When writting methods with multiple params, there should be a single space after each comma before leading to the new param.
- Try to avoid indenting in statements when there is multiple conditions or the .ok, .iter, .map, .max, etc..
- When multiple statements or conditional ops are needed, put an indent between each one so it's better to read.
- Avoid over engineering simple tasks  that will likely have small work flows, focus more are readability along with easy edits.

## Coding Security and Performance

- Large datasets, make sure they are properly stored, and free'd when needed.
- Prefer performance and memory safety.
- Avoid over-engineering workflows with straightforward usage. Prefer simple, performant implementations that remain easy to understand and maintain.

## Platform

This project targets Windows only. Do not add cross-platform guards - omit `#[cfg(windows)]` / `#[cfg(not(windows))]` attributes and non-Windows fallback stubs. Assume the Windows API (via `windows-sys`) is always available.

## Creating files

Prompt the user for confirmation before creating any new file. Describe the file's path and purpose, and wait for approval before writing it. Editing existing files does not require this prompt.

## Documentation maintenance

- Whenever a file or project methodology/workflow is created, changed, or removed, review and update both `AGENTS.md` and `README.md` in the same change so they accurately reflect the current project.

## Editing guide

Prompt the user before changing anything in the `AGENTS.md` or `CLAUDE.md` files, displaying what will be changed. The user should have the option to confirm or deny.
