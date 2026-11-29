# Raw-file triage

[`process_file`](file_processing.rs) validates an AMD64 PE32+ executable and
passes the resulting [`ValidatedPeFile`](pe/README.md) to
[`collect_file_triage`](data.rs). The target is opened read-only. Validation
reads and retains the bytes once.

`FileTriageCollection` holds a reference to the validated file, its SHA-256 and
Shannon entropy, the string threshold, and the section, import, debug, signature,
and string results. Debug payload slices borrow the same buffer. The other
collector results own their metadata. The [JSON writer](outputs/README.md)
uses the bundle and the original path for report naming and display.

| Component | Result |
| --- | --- |
| [PE](pe/README.md) | Validated input bytes, layout, and section traits |
| [Imports](imports/README.md) | Imports and direct or thunk-mediated IAT references |
| [Debug directory](pdb/README.md) | Typed debug entries and bounded raw evidence |
| [Signatures](signatures/README.md) | Named wildcard pattern hits in executable sections |
| [Strings](strings/README.md) | Decoded strings with raw offsets and optional RVAs |
| [Output](outputs/README.md) | Content-addressed raw-file JSON |

Validation, SHA-256, and persistence errors fail the command. Each collector
documents how it handles absent or malformed records.
