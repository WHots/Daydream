use windows_sys::Win32::Foundation::{HANDLE, NTSTATUS};
use windows_sys::Win32::System::Threading::{GetProcessId, THREAD_QUERY_INFORMATION};

use crate::core::internal::error_handles::{NtStatusError, Win32Error};
use crate::core::internal::handles::{HandleGuard, HandleGuardError};
use crate::core::process_ops::memory::ProcessMemoryReadError;

use super::helpers::{enumerate_process_thread_ids, query_thread_basic_information, read_teb_header};

/// Contains every TEB record collected for a process and any thread-scoped failures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessTebCollection
{
    pub process_id: u32,
    pub tebs: Vec<ThreadTebInfo>,
    pub failures: Vec<ThreadTebFailure>,
}


/// Describes the useful x64 TEB header fields collected for one process thread.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ThreadTebInfo
{
    pub thread_id: u32,
    pub teb_address: usize,
    pub exit_status: NTSTATUS,
    pub affinity_mask: usize,
    pub priority: i32,
    pub base_priority: i32,
    pub exception_list: usize,
    pub stack_base: usize,
    pub stack_limit: usize,
    pub stack_size_bytes: Option<usize>,
    pub subsystem_tib: usize,
    pub fiber_data_or_version: usize,
    pub arbitrary_user_pointer: usize,
    pub self_address: usize,
    pub environment_pointer: usize,
    pub client_process_id: usize,
    pub client_thread_id: usize,
    pub active_rpc_handle: usize,
    pub thread_local_storage_pointer: usize,
    pub process_environment_block: usize,
    pub self_pointer_matches: bool,
    pub client_process_id_matches: bool,
    pub client_thread_id_matches: bool,
}


/// Associates a thread identifier with the reason its TEB could not be collected.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ThreadTebFailure
{
    pub thread_id: u32,
    pub error: ThreadTebCollectionError,
}


/// Explains why process-wide TEB enumeration could not start or finish.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProcessTebCollectionError
{
    InvalidProcessHandle,
    ProcessIdUnavailable
    {
        error: Win32Error,
    },
    ThreadSnapshotFailed
    {
        error: Win32Error,
    },
    ThreadSnapshotHandleFailed(HandleGuardError),
    ThreadSnapshotIterationFailed
    {
        error: Win32Error,
    },
}


/// Explains why one enumerated thread did not produce a TEB record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ThreadTebCollectionError
{
    ThreadOpenFailed(HandleGuardError),
    ThreadInformationQueryFailed
    {
        status: NtStatusError,
        return_length: u32,
    },
    ThreadInformationTooSmall
    {
        return_length: u32,
    },
    ThreadIdentityMismatch
    {
        expected_process_id: u32,
        actual_process_id: usize,
        expected_thread_id: u32,
        actual_thread_id: usize,
    },
    TebAddressUnavailable,
    TebReadFailed(ProcessMemoryReadError),
    TebReadIncomplete
    {
        bytes_requested: usize,
        bytes_read: usize,
    },
}


/// Collects the x64 TEB header for every thread owned by a target process.
/// `process`: an open handle to the target process with query and virtual-memory read access.
/// `progress`: callback receiving completed and total thread counts.
///
/// Returns `Ok(ProcessTebCollection)` with successful TEB records and thread-scoped failures,
/// or `ProcessTebCollectionError` when the process or system thread snapshot cannot be queried.
pub fn collect_process_tebs(process: HANDLE, progress: &mut impl FnMut(usize, usize)) -> Result<ProcessTebCollection, ProcessTebCollectionError>
{
    if process.is_null()
    {
        return Err(ProcessTebCollectionError::InvalidProcessHandle);
    }

    let process_id = unsafe { GetProcessId(process) };

    if process_id == 0
    {
        let error = Win32Error::last();

        return Err(ProcessTebCollectionError::ProcessIdUnavailable {
            error,
        });
    }

    let thread_ids = enumerate_process_thread_ids(process_id)?;
    let thread_count = thread_ids.len();
    let mut collection = ProcessTebCollection {
        process_id,
        tebs: Vec::with_capacity(thread_ids.len()),
        failures: Vec::new(),
    };

    progress(0, thread_count);

    for (index, thread_id) in thread_ids.into_iter().enumerate()
    {
        match collect_thread_teb_for_process(process, process_id, thread_id)
        {
            Ok(teb) => collection.tebs.push(teb),
            Err(error) =>
            {
                collection.failures.push(ThreadTebFailure {
                    thread_id,
                    error,
                });
            }
        }

        progress(index + 1, thread_count);
    }

    Ok(collection)
}


/// Collects one TEB after opening and validating an enumerated target thread.
/// `process`: an open handle to the process that owns the thread.
/// `process_id`: the expected owner process identifier.
/// `thread_id`: the enumerated target thread identifier.
///
/// Returns `Ok(ThreadTebInfo)` when the native thread information and TEB header are readable.
fn collect_thread_teb_for_process(process: HANDLE, process_id: u32, thread_id: u32) -> Result<ThreadTebInfo, ThreadTebCollectionError>
{
    let thread = HandleGuard::open_thread(process_id, thread_id, THREAD_QUERY_INFORMATION).map_err(ThreadTebCollectionError::ThreadOpenFailed)?;
    let basic_information = query_thread_basic_information(thread.as_raw())?;

    if basic_information.client_id.unique_process != process_id as usize || basic_information.client_id.unique_thread != thread_id as usize
    {
        return Err(ThreadTebCollectionError::ThreadIdentityMismatch {
            expected_process_id: process_id,
            actual_process_id: basic_information.client_id.unique_process,
            expected_thread_id: thread_id,
            actual_thread_id: basic_information.client_id.unique_thread,
        });
    }

    let teb_address = basic_information.teb_base_address;

    if teb_address == 0
    {
        return Err(ThreadTebCollectionError::TebAddressUnavailable);
    }

    let header = read_teb_header(process, teb_address)?;

    Ok(ThreadTebInfo {
        thread_id,
        teb_address,
        exit_status: basic_information.exit_status,
        affinity_mask: basic_information.affinity_mask,
        priority: basic_information.priority,
        base_priority: basic_information.base_priority,
        exception_list: header.exception_list,
        stack_base: header.stack_base,
        stack_limit: header.stack_limit,
        stack_size_bytes: header.stack_base.checked_sub(header.stack_limit),
        subsystem_tib: header.subsystem_tib,
        fiber_data_or_version: header.fiber_data_or_version,
        arbitrary_user_pointer: header.arbitrary_user_pointer,
        self_address: header.self_address,
        environment_pointer: header.environment_pointer,
        client_process_id: header.client_process_id,
        client_thread_id: header.client_thread_id,
        active_rpc_handle: header.active_rpc_handle,
        thread_local_storage_pointer: header.thread_local_storage_pointer,
        process_environment_block: header.process_environment_block,
        self_pointer_matches: header.self_address == teb_address,
        client_process_id_matches: header.client_process_id == process_id as usize,
        client_thread_id_matches: header.client_thread_id == thread_id as usize,
    })
}
