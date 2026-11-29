# Target memory access

[`data.rs`](data.rs) assembles memory reads and region-query results for process
collectors. [`mod.rs`](mod.rs) exposes those operations and their types.
[`helpers.rs`](helpers.rs) calls the native bindings using the caller's handle.
[`constants.rs`](constants.rs) defines the memory information class used for
region queries. [Native bindings](../../internal/README.md)

| Function | Contract |
| --- | --- |
| `query_region` | Return the region containing an address, including base, allocation base, size, state, protection, and backing type. Requires query access. |
| `read_exact` | Return owned bytes only after an exact transfer. Requires virtual-memory read access. |
| `read_value` | Copy one value after an exact transfer. The caller must choose a type that accepts every bit pattern and has no references. |
| `find_signature` | Read a caller-selected range and return the retained bytes and exact pattern hits with offsets and addresses. A successful short read retains its transfer count. This helper is available internally. |

Check the returned result before using memory locations. Read failures can retain
the native status, requested size, and actual transfer size. Native read and
query failures use the [shared NTSTATUS error](../../internal/README.md).
Each consumer applies its own bounds and region validation before requesting
remote bytes.
