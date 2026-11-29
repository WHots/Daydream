# Process JSON output

[`save_process_triage`](json.rs) consumes a completed
[`ProcessTriageCollection`](../data.rs) and returns the created
`ProcessDumpLayout`. [`config.rs`](config.rs) defines output filenames, the
process schema version, and the content-addressed root
`<process-stem>_procdmp_<sha256>/` under the current working directory. A repeat
scan updates retained reports and removes known obsolete outputs.

| Path | Content |
| --- | --- |
| `PE/image.json` | Process and image identity, entry point, access, and unavailable ranges |
| `PE/sections.json` | Mapped-section layout and raw locations |
| `PE/pdb.json` | CodeView metadata, absence, or typed collection error |
| `Imports/imports.json` | Imports and direct IAT references, or typed error for unavailable bytes or an exceeded limit |
| `PEB/peb.json` | Validated PEB address, image base, and debug flag |
| `PEB/tebs.json` | Thread TEB records and per-thread failures, or typed collection error |

Schema version 4 is written to every process report. Native Win32 errors keep
`error` and `error_hex` and include a system message. NT failures keep `status`
and `status_hex` and include severity, the mapped Win32 code, and its message.
The mapped code and message are null when Windows has no equivalent. The
[shared JSON writer](../../shared/output.rs) preserves pretty formatting and
propagates write failures.
