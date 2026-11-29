# Shared byte and output helpers

| File | Responsibility |
| --- | --- |
| [`mod.rs`](mod.rs) | Shared import collection limits and bounded name reads |
| [`bytes.rs`](bytes.rs) | Checked little-endian scalar reads from local slices |
| [`codeview.rs`](codeview.rs) | Shared RSDS GUID representation and field decoder |
| [`digest.rs`](digest.rs) | Windows CNG SHA-256 and Shannon entropy over retained bytes |
| [`output.rs`](output.rs) | Output-name validation and buffered pretty-JSON writing |

These helpers take inputs explicitly and can be reused by either triage mode.
PE address mapping belongs to the validated raw or mapped image component.
SHA-256 failures, including cleanup failures after successful hashing, return
`io::Error` values that retain the original CNG operation and NTSTATUS through
the [native error handler](../internal/README.md).
