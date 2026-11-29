use core::ffi::c_void;
use core::mem::{size_of, zeroed, MaybeUninit};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{ERROR_BAD_LENGTH, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Module32FirstW, MODULEENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32};

use crate::core::internal::error_handles::{report_error, NtStatusError, Win32Error};
use crate::core::internal::handles::HandleGuard;
use crate::core::internal::imports::nt_query_information_process;

use super::constants::{PROCESS_BASIC_INFORMATION_CLASS, TOOLHELP_SNAPSHOT_RETRY_LIMIT};
use super::data::ProcessPeValidationError;

/// Mirrors the native process-basic-information fields needed to locate the target PEB.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct ProcessBasicInformation
{
    _exit_status: NTSTATUS,
    pub(super) peb_base_address: *mut c_void,
    _affinity_mask: usize,
    _base_priority: i32,
    pub(super) unique_process_id: usize,
    _inherited_from_unique_process_id: usize,
}


/// Mirrors the initial PEB bytes through the main-image base slot.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct PebImageBaseBlock
{
    _reserved1: [u8; 2],
    pub(super) being_debugged: u8,
    _reserved2: [u8; 1],
    pub(super) reserved3: [*mut c_void; 2],
}


/// Contains the independent main-image identity returned by Toolhelp.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct ToolhelpMainImage
{
    pub(super) base_address: usize,
    pub(super) image_size: usize,
    pub(super) path: PathBuf,
}


/// Queries `ProcessBasicInformation` for a target process handle.
/// `process`: an open target-process handle with query access.
///
/// Returns a complete native basic-information record or a typed query failure.
pub(super) fn query_process_basic_information(process: HANDLE) -> Result<ProcessBasicInformation, ProcessPeValidationError>
{
    let mut information = MaybeUninit::<ProcessBasicInformation>::uninit();
    let mut return_length = 0u32;
    let information_length = size_of::<ProcessBasicInformation>() as u32;

    // SAFETY NOTE - the output buffer has the exact requested size and lives through the native call.
    let status = unsafe { nt_query_information_process(process, PROCESS_BASIC_INFORMATION_CLASS, information.as_mut_ptr() as *mut c_void, information_length, &mut return_length) };

    if let Err(status) = NtStatusError::check(status, "NtQueryInformationProcess")
    {
        report_error(format_args!("failed to query native process basic information"));
        return Err(ProcessPeValidationError::ProcessBasicInformationQueryFailed {
            status,
            return_length,
        });
    }

    if return_length < information_length
    {
        report_error(format_args!("native process basic information was shorter than expected"));
        return Err(ProcessPeValidationError::ProcessBasicInformationTooSmall {
            return_length,
        });
    }

    // SAFETY NOTE - a successful query reporting the full structure size initialized the output buffer.
    Ok(unsafe { information.assume_init() })
}


/// Retrieves the first Toolhelp module as an independent main-image identity source.
/// `process_id`: the validated identifier of the target process.
///
/// Returns the first module base, size, and executable path after bounded retries.
pub(super) fn query_toolhelp_main_image(process_id: u32) -> Result<ToolhelpMainImage, ProcessPeValidationError>
{
    let mut attempts_remaining = TOOLHELP_SNAPSHOT_RETRY_LIMIT;

    let snapshot = loop
    {
        // SAFETY NOTE - the snapshot flags and validated process identifier are passed by value.
        let raw_snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, process_id) };

        if raw_snapshot != INVALID_HANDLE_VALUE
        {
            // SAFETY NOTE - `CreateToolhelp32Snapshot` returned an owned handle closed by `CloseHandle`.
            break unsafe { HandleGuard::from_owned_raw(raw_snapshot, 0) }.map_err(ProcessPeValidationError::ModuleSnapshotHandleFailed)?;
        }

        let error = Win32Error::last();

        if error.code() != ERROR_BAD_LENGTH
        {
            report_error(format_args!("failed to create the target process module snapshot"));
            return Err(ProcessPeValidationError::ModuleSnapshotFailed {error});
        }

        attempts_remaining -= 1;

        if attempts_remaining == 0
        {
            report_error(format_args!("target process module snapshot retries were exhausted"));
            return Err(ProcessPeValidationError::ModuleSnapshotFailed {error});
        }
    };

    // SAFETY NOTE - all-zero bytes are a valid initial state before the required `dwSize` assignment.
    let mut entry: MODULEENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<MODULEENTRY32W>() as u32;

    // SAFETY NOTE - `snapshot` is valid, and `entry` is a writable buffer with its required size set.
    let found = unsafe { Module32FirstW(snapshot.as_raw(), &mut entry) };
    let entry_error = (found == 0).then(Win32Error::last);

    drop(snapshot);

    if let Some(error) = entry_error
    {
        report_error(format_args!("target process module snapshot did not contain a main module"));
        return Err(ProcessPeValidationError::MainModuleEntryUnavailable {error});
    }

    if entry.th32ProcessID != process_id
    {
        report_error(format_args!("Toolhelp main-module entry belongs to a different process"));
        return Err(ProcessPeValidationError::ToolhelpProcessIdentityMismatch {
            expected_process_id: process_id,
            actual_process_id: entry.th32ProcessID,
        });
    }

    let path_length = entry.szExePath.iter().position(|character| *character == 0).unwrap_or(entry.szExePath.len());

    if path_length == 0
    {
        report_error(format_args!("Toolhelp main-module entry did not contain an executable path"));
        return Err(ProcessPeValidationError::MainImagePathUnavailable);
    }

    Ok(ToolhelpMainImage {
        base_address: entry.modBaseAddr as usize,
        image_size: entry.modBaseSize as usize,
        path: PathBuf::from(OsString::from_wide(&entry.szExePath[..path_length])),
    })
}
