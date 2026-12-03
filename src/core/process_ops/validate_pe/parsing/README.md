# Mapped PE parser usage

Use this parser for the loaded x64 PE image of a process. A complete image buffer
is indexed by relative virtual address (RVA). Individual header readers take
offsets relative to the slice they receive.

Process triage validates the on-disk executable separately when deriving the
report hash. [Backing-file PE validation](../../../file_ops/pe/README.md)

## Choose the entry point

| Input | Entry point | Result |
| --- | --- | --- |
| Live process handle and main-image base | `validate_process_image` | `ValidatedPeImage` with the size, entry point, section count, and image identity |
| Live process handle and a `ValidatedPeImage` | `read_validated_image` | `ValidatedPeSnapshot` with RVA-indexed bytes, the parsed `PeImage`, and discarded ranges |
| Complete mapped-image buffer within the `validate_pe` module | `parsing::validate_pe` | `PeImage` with validated copies of the headers and section table |

Process identity validation obtains the initial `ValidatedPeImage`. The process
pipeline uses it to acquire one snapshot, then shares that snapshot with its
collectors. A collector can borrow `snapshot.pe` for header and section lookups.
Check required snapshot bytes with the availability helpers before reading data
that may overlap a discarded range.
[Live validation](../process/data.rs) · [Snapshot collection](../collection.rs)

## Read individual headers

Live validation reads the DOS header first and calls `validate_dos_header` to
obtain the image-relative NT-header offset. When a separate slice starts at the
PE signature, pass `0` to `read_nt_headers`. Pass the original image-relative
offset to `validate_nt_headers` so it can calculate the section table's location.

```rust
let nt_headers = parsing::read_nt_headers(&header_bytes, 0)?;
let layout = parsing::validate_nt_headers(&nt_headers, nt_headers_offset)?;
```

Read exactly `layout.section_table_size` bytes from the image at
`layout.section_table_offset`. A separate slice that starts at the section table
uses offset `0` with `read_section_headers`. Use `validate_section_layout` and
`validate_data_directory_layout` before relying on the mapped section ranges.
Bounds and structural failures propagate as `PeValidationError`.
[Checked readers](helpers.rs) · [Structural checks](collection.rs)

`read_data_value<T>` is an unsafe typed copy. Use it only with reference-free types
that accept every bit pattern. Its slice bounds check covers the
exact size of `T`.
[Typed reader](helpers.rs)

## Module layout

| File | Responsibility |
| --- | --- |
| [`mod.rs`](mod.rs) | Entry point used by the mapped-image validator |
| [`collection.rs`](collection.rs) | Assembles `PeImage` and validates the mapped PE structure |
| [`helpers.rs`](helpers.rs) | Provides checked slice reads and validates header fields and table ranges |
| [`constants.rs`](constants.rs) | Holds the parser's image, section, and alignment limits |

The parent guide documents live memory checks, image identity matching, and
the snapshot lifecycle.
[Process PE validation](../README.md)
