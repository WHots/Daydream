# Process and PEB identity

[`validate_process_peb`](data.rs) takes an open process handle with query and
virtual-memory read access. It compares the ID reported by the handle with the
ID in native process basic information. It checks that the native PEB prefix
lies in a committed, readable private region before copying it through the
[shared process memory reader](../memory/README.md).

The function reads `BeingDebugged` and the main-image base from the validated
prefix. It delegates PE checks to [mapped-image validation](../validate_pe/README.md)
and compares the returned image base and size with the first Toolhelp module
entry for the same process.

`ValidatedProcessPe` owns the process ID, PEB address, debug flag, validated
image metadata, and the executable path reported by Toolhelp. A
`ProcessPeValidationError` identifies the first failed query or consistency
check. Native failures carry the Win32 code or NTSTATUS through the
[shared error types](../../internal/README.md). The PEB and module metadata
describe observations from separate reads.

[`mod.rs`](mod.rs) exposes the identity entry point and result types.
[`helpers.rs`](helpers.rs) queries native process information and the Toolhelp
main-module entry. [`constants.rs`](constants.rs) defines the information class,
snapshot retry limit, and page-protection mask.
