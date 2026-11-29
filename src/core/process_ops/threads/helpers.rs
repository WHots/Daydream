use core::ffi::c_void;
use core::mem::{size_of, MaybeUninit};

use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32};

use crate::core::internal::error_handles::{NtStatusError, Win32Error};
use crate::core::internal::handles::HandleGuard;
use crate::core::internal::imports::nt_query_information_thread;
use crate::core::process_ops::memory;

use super::constants::{TEB_HEADER64_SIZE, THREAD_BASIC_INFORMATION_CLASS};
use super::data::{ProcessTebCollectionError, ThreadTebCollectionError};

/// Mirrors the native thread-basic-information fields used to locate a remote TEB.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct ThreadBasicInformation
{
    pub(super) exit_status: NTSTATUS,
    pub(super) teb_base_address: usize,
    pub(super) client_id: ClientId,
    pub(super) affinity_mask: usize,
    pub(super) priority: i32,
    pub(super) base_priority: i32,
}


/// Mirrors the native pointer-sized process and thread identifiers in a `CLIENT_ID`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct ClientId
{
    pub(super) unique_process: usize,
    pub(super) unique_thread: usize,
}


/// Mirrors the stable x64 TEB prefix from `NT_TIB64` through `ProcessEnvironmentBlock`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct TebHeader64
{
    pub(super) exception_list: usize,
    pub(super) stack_base: usize,
    pub(super) stack_limit: usize,
    pub(super) subsystem_tib: usize,
    pub(super) fiber_data_or_version: usize,
    pub(super) arbitrary_user_pointer: usize,
    pub(super) self_address: usize,
    pub(super) environment_pointer: usize,
    pub(super) client_process_id: usize,
    pub(super) client_thread_id: usize,
    pub(super) active_rpc_handle: usize,
    pub(super) thread_local_storage_pointer: usize,
    pub(super) process_environment_block: usize,
}


/// Enumerates every thread identifier owned by a process identifier.
/// `process_id`: the owner process identifier retained from the target process handle.
///
/// Returns an ordered vector of thread identifiers or a process-wide snapshot error.
pub(super) fn enumerate_process_thread_ids(process_id: u32) -> Result<Vec<u32>, ProcessTebCollectionError>
{
    let raw_snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };

    if raw_snapshot == INVALID_HANDLE_VALUE
    {
        let error = Win32Error::last();

        return Err(ProcessTebCollectionError::ThreadSnapshotFailed {
            error,
        });
    }

    // SAFETY NOTE - `CreateToolhelp32Snapshot` returned an owned handle closed by `CloseHandle`.
    let snapshot = unsafe { HandleGuard::from_owned_raw(raw_snapshot, 0) }.map_err(ProcessTebCollectionError::ThreadSnapshotHandleFailed)?;

    let mut thread_ids = Vec::new();
    let mut entry = THREADENTRY32::default();

    entry.dwSize = size_of::<THREADENTRY32>() as u32;

    let found = unsafe { Thread32First(snapshot.as_raw(), &mut entry) };

    if found == 0
    {
        let error = Win32Error::last();

        if error.code() == ERROR_NO_MORE_FILES
        {
            return Ok(thread_ids);
        }

        return Err(ProcessTebCollectionError::ThreadSnapshotIterationFailed {
            error,
        });
    }

    loop
    {
        if entry.th32OwnerProcessID == process_id
        {
            thread_ids.push(entry.th32ThreadID);
        }

        entry.dwSize = size_of::<THREADENTRY32>() as u32;

        let found = unsafe { Thread32Next(snapshot.as_raw(), &mut entry) };

        if found != 0
        {
            continue;
        }

        let error = Win32Error::last();

        if error.code() == ERROR_NO_MORE_FILES
        {
            break;
        }

        return Err(ProcessTebCollectionError::ThreadSnapshotIterationFailed {
            error,
        });
    }

    thread_ids.sort_unstable();

    Ok(thread_ids)
}


/// Queries the native basic-information record for a thread handle.
/// `thread`: an open thread handle with query-information access.
///
/// Returns the initialized native record or a thread-scoped collection error.
pub(super) fn query_thread_basic_information(thread: HANDLE) -> Result<ThreadBasicInformation, ThreadTebCollectionError>
{
    let mut information = MaybeUninit::<ThreadBasicInformation>::uninit();
    let mut return_length = 0u32;
    let information_length = size_of::<ThreadBasicInformation>() as u32;

    let status = unsafe { nt_query_information_thread(thread, THREAD_BASIC_INFORMATION_CLASS, information.as_mut_ptr() as *mut c_void, information_length, &mut return_length) };

    if let Err(status) = NtStatusError::check(status, "NtQueryInformationThread")
    {
        return Err(ThreadTebCollectionError::ThreadInformationQueryFailed {
            status,
            return_length,
        });
    }

    if return_length != 0 && return_length < information_length
    {
        return Err(ThreadTebCollectionError::ThreadInformationTooSmall {
            return_length,
        });
    }

    Ok(unsafe { information.assume_init() })
}


/// Reads the stable x64 TEB prefix from a remote process.
/// `process`: an open process handle with virtual-memory read access.
/// `teb_address`: the remote base address returned by `ThreadBasicInformation`.
///
/// Returns the copied TEB header or a thread-scoped collection error.
pub(super) fn read_teb_header(process: HANDLE, teb_address: usize) -> Result<TebHeader64, ThreadTebCollectionError>
{
    let read = memory::find_signature(process, TEB_HEADER64_SIZE, teb_address, &[]).map_err(ThreadTebCollectionError::TebReadFailed)?;

    if read.bytes.len() < TEB_HEADER64_SIZE
    {
        return Err(ThreadTebCollectionError::TebReadIncomplete {
            bytes_requested: TEB_HEADER64_SIZE,
            bytes_read: read.bytes.len(),
        });
    }

    Ok(unsafe { std::ptr::read_unaligned(read.bytes.as_ptr() as *const TebHeader64) })
}
