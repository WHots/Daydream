# Thread TEB collection

[`collect_process_tebs`](data.rs) takes the target process handle and a callback
for completed and total thread counts. It resolves the process ID, enumerates
owned thread IDs from a Toolhelp snapshot, and uses a validated query handle for
each thread. Native thread information identifies the TEB address and confirms
thread ownership. The [shared memory reader](../memory/README.md) copies the x64
TEB prefix.

`ProcessTebCollection` owns the process ID, successful `ThreadTebInfo` records,
and per-thread failures. A process-ID or snapshot failure returns
`ProcessTebCollectionError` for the collector as a whole. Threads may disappear
between enumeration and collection. Native failures retain their codes through
the [shared error types](../../internal/README.md). The
[process writer](../outputs/README.md) records available thread fields and
compares each reported PEB pointer with the validated process PEB address.

[`mod.rs`](mod.rs) exposes the thread collector and its result types.
[`helpers.rs`](helpers.rs) enumerates thread IDs, queries native thread
information, and reads bounded TEB prefixes. [`constants.rs`](constants.rs)
defines the thread information class and TEB prefix size.
