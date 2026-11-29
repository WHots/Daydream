# Process debug information and local PDB files

[`collect_main_module_pdb_info_from_snapshot`](data.rs) collects the main
module's first supported CodeView record from a
[`ValidatedPeSnapshot`](../validate_pe/README.md). It returns
`Result<Option<PdbInfo>, PdbInfoCollectionError>`. A parsed `RSDS` or `NB10`
record includes the PDB path metadata, GUID or timestamp signature, age, and
available RVA and file locations. `Ok(None)` indicates no usable supported
record. Unavailable bytes needed for the debug directory or CodeView payload
return a typed range error. The [process writer](../outputs/README.md) saves the
outcome to `PE/pdb.json`.

[`collect_dbi_source_paths`](data.rs) handles an explicitly supplied local PDB
file. It returns owned UTF-8 source paths
in DBI order and preserves repeated occurrences. Open failures, source-substream
read failures, invalid path records, and invalid UTF-8 are typed errors. This
helper is available separately from the CLI collection. Embedded paths provide
metadata for the main-module collector.

[`mod.rs`](mod.rs) exposes the collectors and their result types.
[`helpers.rs`](helpers.rs) reads bounded CodeView fields and resolves the
record's path components. [`constants.rs`](constants.rs) defines the record offsets.
