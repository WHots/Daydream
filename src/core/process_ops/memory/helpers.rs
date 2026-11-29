use core::ffi::c_void;
use core::mem::{size_of, zeroed};

use windows_sys::Win32::Foundation::{HANDLE, NTSTATUS};
use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE};

use crate::core::internal::error_handles::NtStatusError;
use crate::core::internal::imports::{nt_query_virtual_memory, nt_read_virtual_memory};

use super::constants::MEMORY_BASIC_INFORMATION_CLASS;
use super::data::{MemoryRegionQueryError, MemoryRegionType, ProcessMemoryMatch, ProcessMemoryReadError};

/// Allocates an initialized buffer for an NT memory read.
/// `total_bytes`: the exact number of bytes the caller intends to read.
///
/// Returns `Ok(Vec<u8>)` with zeroed capacity for the read, or `ProcessMemoryReadError`
/// if allocation fails.
pub(super) fn create_read_buffer(total_bytes: usize) -> Result<Vec<u8>, ProcessMemoryReadError>
{
    let mut buffer = Vec::new();

    buffer.try_reserve_exact(total_bytes).map_err(|_| ProcessMemoryReadError::BufferAllocationFailed {
        bytes_requested: total_bytes,
    })?;

    buffer.resize(total_bytes, 0);

    Ok(buffer)
}


/// Searches a byte buffer for an exact byte pattern.
/// `bytes`: the bytes returned from the target process.
/// `starting_address`: the base address corresponding to the first byte in `bytes`.
/// `search_pattern`: the exact sequence of bytes to locate.
///
/// Returns all match offsets and absolute process addresses.
pub(super) fn find_pattern_matches(bytes: &[u8], starting_address: usize, search_pattern: &[u8]) -> Vec<ProcessMemoryMatch>
{
    if search_pattern.is_empty() || search_pattern.len() > bytes.len()
    {
        return Vec::new();
    }

    let mut matches = Vec::new();

    for (offset, window) in bytes.windows(search_pattern.len()).enumerate()
    {
        if window == search_pattern
        {
            if let Some(address) = starting_address.checked_add(offset)
            {
                matches.push(ProcessMemoryMatch {
                    offset,
                    address,
                });
            }
        }
    }

    matches
}


/// Calls `NtReadVirtualMemory` with a validated target range and local output buffer.
/// `process`: an open handle to the target process.
/// `starting_address`: the process address to read from.
/// `bytes`: the initialized local output buffer that receives bytes from the target process.
///
/// Returns the raw NTSTATUS and the byte count reported by the native call.
pub(super) fn read_virtual_memory(process: HANDLE, starting_address: usize, bytes: &mut [u8]) -> (NTSTATUS, usize)
{
    let mut bytes_read = 0usize;

    // SAFETY NOTE - the destination slice is writable for its full length, and the caller validates the process handle and address range before this native read.
    let status = unsafe { nt_read_virtual_memory(process, starting_address as *const c_void, bytes.as_mut_ptr() as *mut c_void, bytes.len(), &mut bytes_read) };

    (status, bytes_read)
}


/// Queries the `MemoryBasicInformation` block for an address in a target process.
/// `process`: an open handle to the target process.
/// `address`: the address whose containing region is queried.
///
/// Returns `Ok(MEMORY_BASIC_INFORMATION)` for the containing region, or
/// `MemoryRegionQueryError` when the native call fails.
pub(super) fn query_basic_information(process: HANDLE, address: usize) -> Result<MEMORY_BASIC_INFORMATION, MemoryRegionQueryError>
{
    // SAFETY NOTE - all-zero bytes are a valid initial state for `MEMORY_BASIC_INFORMATION` before the native query initializes its fields.
    let mut information = unsafe { zeroed::<MEMORY_BASIC_INFORMATION>() };
    let mut return_length = 0usize;

    // SAFETY NOTE - `information` is a writable buffer of the exact requested size and remains valid for the duration of the native query.
    let status = unsafe { nt_query_virtual_memory(process, address as *const c_void, MEMORY_BASIC_INFORMATION_CLASS, &mut information as *mut MEMORY_BASIC_INFORMATION as *mut c_void, size_of::<MEMORY_BASIC_INFORMATION>(), &mut return_length) };

    if let Err(status) = NtStatusError::check(status, "NtQueryVirtualMemory")
    {
        return Err(MemoryRegionQueryError::QueryFailed {
            status,
        });
    }

    Ok(information)
}


/// Maps a raw `MEMORY_BASIC_INFORMATION` type field to a `MemoryRegionType`.
/// `region_type`: the raw `Type` value reported by the kernel.
///
/// Returns the coarse `MemoryRegionType` classification.
pub(super) fn classify_region_type(region_type: u32) -> MemoryRegionType
{
    match region_type
    {
        MEM_IMAGE => MemoryRegionType::Image,
        MEM_MAPPED => MemoryRegionType::Mapped,
        MEM_PRIVATE => MemoryRegionType::Private,
        _ => MemoryRegionType::Unknown,
    }
}
