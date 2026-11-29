# Raw-file signature scanning

[`catalog.rs`](catalog.rs) defines named byte patterns and
`X64_FILE_SCAN_SIGNATURES`. In `x64_signature!`, `??`, `?`, and
`WILDCARD` each match exactly one byte. Add raw-file patterns to that list and
document their expected evidence and false positives.

[`data.rs`](data.rs) exposes `scan_file_signatures(&ValidatedPeFile)` for the
catalog and `scan_code_signatures` for a caller-supplied list within the module.
The scanner borrows each raw-backed executable section, counts byte frequencies,
and groups patterns by an exact anchor byte chosen for that section. It verifies
only the candidates selected by the anchor. Empty and wildcard-only patterns are
skipped.

`FileSignatureHit` records the pattern name, section name, RVA, and file offset.
The result retains repeated and overlapping hits and sorts by file offset, then
pattern name. Hits establish byte matches in the file. The
[raw-file writer](../outputs/README.md) saves them to `Scanning/signature_hits.json`.
