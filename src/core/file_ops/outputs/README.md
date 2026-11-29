# Raw-file JSON output

[`save_file_triage`](json.rs) consumes a completed
[`FileTriageCollection`](../data.rs). It uses the retained SHA-256, entropy,
PE metadata, and collector results. The input path supplies the file stem and
display path.

[`config.rs`](config.rs) selects `<file-stem>_<sha256>/` in the current
working directory. A repeat scan recreates that root. The writer uses the
[shared JSON helper](../../shared/output.rs) and propagates I/O errors.

| Path | Content |
| --- | --- |
| `PE/file_metadata.json` | File identity, digest, entropy, and PE header fields |
| `PE/sections.json` | Section layout and traits |
| `Imports/imports.json` | Import descriptors, names or ordinals, and IAT references |
| `PEB/debug_directory.json` | Debug entries, typed payload status, and bounded raw previews |
| `Scanning/signature_hits.json` | Named raw-file pattern hits |
| `strings.json` | String encodings, locations, and configured threshold |

`Imports/imports.json` marks skipped malformed records and resource limit stops
as partial. The report keeps recovered imports and identifies the exceeded
limit when one applies.
