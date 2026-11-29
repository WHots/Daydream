# Raw-file strings

[`collect_file_strings`](mod.rs) scans the retained bytes of a
[`ValidatedPeFile`](../pe/README.md) in file-offset order. It recognizes printable
ASCII, UTF-8, and UTF-16LE runs and retains strings that meet the requested
character threshold. The function clamps a zero threshold to one. The CLI uses
a four-character threshold.

Each `FileString` owns its text and stores its encoding, raw file offset, and
optional RVA. The [PE location helper](../pe/locations.rs) resolves the RVA for
mapped headers and sections. Strings outside mapped ranges, including file
overlays, can be retained with only a raw offset.

The [raw-file writer](../outputs/README.md) saves results and the threshold to
`strings.json`.
