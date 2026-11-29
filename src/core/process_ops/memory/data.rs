use core::mem::size_of;

use windows_sys::Win32::Foundation::{HANDLE, NTSTATUS};

use crate::core::internal::error_handles::NtStatusError;

use super::helpers::{classify_region_type, create_read_buffer, find_pattern_matches, query_basic_information, read_virtual_memory};

/// Describes a single byte-pattern match in process memory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessMemoryMatch
{
    pub offset: usize,
    pub address: usize,
}


/// Contains bytes read from a process and any byte-pattern matches found in them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessMemoryRead
{
    pub starting_address: usize,
    pub bytes_requested: usize,
    pub bytes_read: usize,
    pub status: NTSTATUS,
    pub bytes: Vec<u8>,
    pub matches: Vec<ProcessMemoryMatch>,
}


/// Explains why a process-memory read could not be completed safely.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProcessMemoryReadError
{
    InvalidProcessHandle,
    NullBaseAddress,
    ZeroBytesRequested,

    AddressRangeOverflow
    {
        starting_address: usize,
        bytes_requested: usize,
    },
    BufferAllocationFailed
    {
        bytes_requested: usize,
    },
    BytesReadExceededRequest
    {
        bytes_requested: usize,
        bytes_read: usize,
    },
    ReadFailed
    {
        status: NtStatusError,
        bytes_read: usize,
    },
    ReadIncomplete
    {
        bytes_requested: usize,
        bytes_read: usize,
    },
}


/// Coarse classification of the storage that backs a virtual-memory region.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryRegionType
{
    Image,
    Mapped,
    Private,
    Unknown,
}


/// Describes the virtual-memory region that contains a queried address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryRegion
{
    pub base_address: usize,
    pub allocation_base: usize,
    pub region_size: usize,
    pub state: u32,
    pub protect: u32,
    pub region_type: MemoryRegionType,
}


/// Explains why a memory-region query could not be completed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryRegionQueryError
{
    InvalidProcessHandle,
    NullBaseAddress,
    QueryFailed
    {
        status: NtStatusError,
    },
}


/// Reads a fixed byte range from a process and searches the result for a byte pattern.
/// `process`: an open handle to the target process with virtual-memory read access.
/// `total_bytes`: the total number of bytes to read from the starting address.
/// `starting_address`: the base address in the target process to read from.
/// `search_pattern`: the symbol bytes, bytecode, or opcode bytes to search for.
///
/// Returns `Ok(ProcessMemoryRead)` with the bytes read and matches found, or
/// `ProcessMemoryReadError` if the request cannot be completed safely.
pub fn find_signature(process: HANDLE, total_bytes: usize, starting_address: usize, search_pattern: &[u8]) -> Result<ProcessMemoryRead, ProcessMemoryReadError>
{
    let mut read = read_process_memory(process, total_bytes, starting_address)?;

    read.matches = find_pattern_matches(&read.bytes, starting_address, search_pattern);

    Ok(read)
}


/// Reads an exact byte range from a target process.
/// `process`: an open handle with virtual-memory read access.
/// `total_bytes`: the exact number of bytes required by the caller.
/// `starting_address`: the first address to copy from the target process.
///
/// Returns owned bytes only when the complete requested range was copied.
pub(crate) fn read_exact(process: HANDLE, total_bytes: usize, starting_address: usize) -> Result<Vec<u8>, ProcessMemoryReadError>
{
    let read = read_process_memory(process, total_bytes, starting_address)?;

    if read.bytes_read != total_bytes
    {
        return Err(ProcessMemoryReadError::ReadIncomplete {
            bytes_requested: total_bytes,
            bytes_read: read.bytes_read,
        });
    }

    Ok(read.bytes)
}


/// Reads one plain C-compatible value from an exact target-process address.
/// `process`: an open handle with virtual-memory read access.
/// `address`: the target-process address containing the value.
///
/// `T` must permit every possible bit pattern and contain no references.
/// Returns a copied value only when every byte was read.
pub(crate) unsafe fn read_value<T: Copy>(process: HANDLE, address: usize) -> Result<T, ProcessMemoryReadError>
{
    let bytes = read_exact(process, size_of::<T>(), address)?;

    Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const T) })
}


/// Queries the virtual-memory region that contains an address in a target process.
/// `process`: an open handle to the target process with query access.
/// `address`: the address in the target process to classify.
///
/// Returns `Ok(MemoryRegion)` describing the containing region, or
/// `MemoryRegionQueryError` if the region cannot be queried.
pub fn query_region(process: HANDLE, address: usize) -> Result<MemoryRegion, MemoryRegionQueryError>
{
    if process.is_null()
    {
        return Err(MemoryRegionQueryError::InvalidProcessHandle);
    }

    if address == 0
    {
        return Err(MemoryRegionQueryError::NullBaseAddress);
    }

    let information = query_basic_information(process, address)?;

    Ok(MemoryRegion {
        base_address: information.BaseAddress as usize,
        allocation_base: information.AllocationBase as usize,
        region_size: information.RegionSize,
        state: information.State,
        protect: information.Protect,
        region_type: classify_region_type(information.Type),
    })
}


/// Reads a process-memory range without applying pattern matching.
/// `process`: an open handle to the target process with virtual-memory read access.
/// `total_bytes`: the number of bytes requested from the process.
/// `starting_address`: the first target-process address to read.
///
/// Returns the raw read result, preserving a successful partial read for callers that allow it.
fn read_process_memory(process: HANDLE, total_bytes: usize, starting_address: usize) -> Result<ProcessMemoryRead, ProcessMemoryReadError>
{
    if process.is_null()
    {
        return Err(ProcessMemoryReadError::InvalidProcessHandle);
    }

    if starting_address == 0
    {
        return Err(ProcessMemoryReadError::NullBaseAddress);
    }

    if total_bytes == 0
    {
        return Err(ProcessMemoryReadError::ZeroBytesRequested);
    }

    if starting_address.checked_add(total_bytes).is_none()
    {
        return Err(ProcessMemoryReadError::AddressRangeOverflow {
            starting_address,
            bytes_requested: total_bytes,
        });
    }

    let mut bytes = create_read_buffer(total_bytes)?;

    let (status, bytes_read) = read_virtual_memory(process, starting_address, &mut bytes);

    if let Err(status) = NtStatusError::check(status, "NtReadVirtualMemory")
    {
        return Err(ProcessMemoryReadError::ReadFailed {
            status,
            bytes_read,
        });
    }

    if bytes_read > total_bytes
    {
        return Err(ProcessMemoryReadError::BytesReadExceededRequest {
            bytes_requested: total_bytes,
            bytes_read,
        });
    }

    bytes.truncate(bytes_read);

    Ok(ProcessMemoryRead {
        starting_address,
        bytes_requested: total_bytes,
        bytes_read,
        status,
        bytes,
        matches: Vec::new(),
    })
}
