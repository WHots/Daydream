# Native bindings, owned handles, and error handling

[`imports.rs`](imports.rs) declares the native `ntdll` entry points used for
thread opening, object and process/thread information, and process memory reads
and queries. [`handles.rs`](handles.rs) owns Win32 handle acquisition and
granted-access checks.

`HandleGuard` owns a close-compatible handle through Rust's `OwnedHandle`.
It checks the requested rights against `NtQueryObject` and exposes the granted
mask and a borrowed raw handle value. Keep the guard alive while passing the
raw value into collectors. Handle-open and access failures retain their original
Win32 error or NTSTATUS where available.

[`error_handles.rs`](error_handles.rs) provides `Win32Error::last` for immediate
capture after a Win32 API indicates failure and `NtStatusError::check` for calls
that return NTSTATUS. The NT check accepts success and informational statuses.
Warning and error values retain the operation and raw code.

The error types implement `std::error::Error` and convert to `std::io::Error`.
Windows supplies the NT-to-Win32 mapping when available. NT conversion to a
Rust I/O error keeps the original typed status and uses the mapped I/O kind.
Collectors keep their typed outcomes. The CLI and collector diagnostics share
`report_error`, which writes directly to stderr.
