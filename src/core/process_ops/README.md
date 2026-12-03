# Running-process triage

[`process_target`](process_processing.rs) delegates collection to
[`collect_process_triage`](data.rs), renders its progress callback, and passes
the results to the [JSON writer](outputs/README.md).

1. Open and check a read-only process handle, then [validate the process and
   PEB identity](identity/README.md).
2. [Validate the backing-file PE](../file_ops/pe/README.md) and hash its bytes when available.
3. Build one [validated mapped-image snapshot](validate_pe/README.md). Use
   its SHA-256 for the output identity when the backing-file hash is unavailable.
4. Collect sections and locations, [PDB metadata](debuginfo/README.md), and
   [imports and IAT references](imports/README.md) from the same snapshot.
5. Collect [per-thread TEBs](threads/README.md) through the same process handle.

`ProcessTriageCollection` owns the validated process metadata, granted access,
backing and output digests, entry-point file offset, section records, and
unavailable image ranges. Its PDB, import, and TEB fields each retain a typed
outcome. The handle and image bytes can be released once collection returns.
The JSON writer consumes this record by reference.

The identity, debug information, import, memory, and thread components expose
their entry points through `mod.rs`. Each has a `data.rs` that assembles
results and separate helpers and constants for the operations it performs.

[Memory helpers](memory/README.md) own native region queries and read checks.
The image validation guide documents when live header revalidation is required.
Process setup or snapshot failures stop collection. Collector-local failures
and unavailable data are retained when supported by the corresponding result.
