# Raw PE validation and locations

| File | Responsibility |
| --- | --- |
| [`validate.rs`](validate.rs) | Read and validate one AMD64 PE32+ executable into `ValidatedPeFile` |
| [`locations.rs`](locations.rs) | Resolve raw-backed RVAs and map file offsets to image RVAs |
| [`sections.rs`](sections.rs) | Collect section names, ranges, characteristics, and derived traits |

`validate_target_file` opens a regular file with read access and read sharing,
limits input to 256 MiB, checks the number of bytes read against the file size,
and validates the PE headers, entry point, and section bounds. It accepts x64 EXEs
and rejects DLLs. `ValidatedPeFile` owns boxed input bytes and the checked
section table. Validate through this entry point before using layout helpers.

`rva_to_file_range` returns a raw byte offset and its containing raw range's
exclusive end. Use that end to bound reads in headers or sections. Virtual-only
bytes have no raw mapping. `file_offset_to_rva` resolves header and section
offsets for the string scanner. File overlays can still yield strings with no RVA.

Use the [shared little-endian readers](../../shared/bytes.rs) for scalar fields.
[Process PE validation](../../process_ops/validate_pe/README.md) applies separate
rules for images mapped in a target process.
