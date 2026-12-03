# Backing-file PE validation

[`validate_target_file`](validate.rs) opens the process executable path with read
access and read sharing, limits input to 256 MiB, and checks the number of bytes
read against the file size. It validates the headers, entry point, and section
bounds of an AMD64 PE32+ executable and rejects DLLs.

The function returns the complete file bytes as `Box<[u8]>` or a typed
`FileValidationError`. [Process triage](../../process_ops/data.rs) hashes the
retained file bytes for report identity. If validation or hashing fails, it
hashes the [mapped-image snapshot](../../process_ops/validate_pe/README.md).
