use core::mem::{align_of, size_of};
use std::path::PathBuf;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Memory::{MEM_COMMIT, PAGE_GUARD, PAGE_NOACCESS};
use windows_sys::Win32::System::Threading::GetProcessId;

use crate::core::internal::error_handles::{NtStatusError, Win32Error};
use crate::core::internal::handles::HandleGuardError;
use crate::core::process_ops::memory::{self, MemoryRegionQueryError, MemoryRegionType, ProcessMemoryReadError};
use crate::core::process_ops::validate_pe::{self, PeValidationError, ValidatedPeImage};

use super::constants::PAGE_BASE_PROTECTION_MASK;
use super::helpers::{query_process_basic_information, query_toolhelp_main_image, PebImageBaseBlock};

/// Describes the process identity, PEB, and validated main image proven by one strict pass.
#[derive(Debug, Eq, PartialEq)]
pub struct ValidatedProcessPe
{
    pub process_id: u32,
    pub peb_address: usize,
    pub being_debugged: bool,
    pub image: ValidatedPeImage,
    pub image_path: PathBuf,
}


/// Explains why process identity, PEB discovery, or loaded-image validation failed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProcessPeValidationError
{
    InvalidProcessHandle,
    ProcessIdUnavailable
    {
        error: Win32Error,
    },
    ProcessBasicInformationQueryFailed
    {
        status: NtStatusError,
        return_length: u32,
    },
    ProcessBasicInformationTooSmall
    {
        return_length: u32,
    },
    ProcessIdentityMismatch
    {
        handle_process_id: u32,
        basic_information_process_id: usize,
    },
    ModuleSnapshotFailed
    {
        error: Win32Error,
    },
    ModuleSnapshotHandleFailed(HandleGuardError),
    MainModuleEntryUnavailable
    {
        error: Win32Error,
    },
    MainImagePathUnavailable,
    ToolhelpProcessIdentityMismatch
    {
        expected_process_id: u32,
        actual_process_id: u32,
    },
    PebAddressUnavailable,
    PebAddressMisaligned
    {
        peb_address: usize,
    },
    PebRangeOverflow
    {
        peb_address: usize,
        bytes_required: usize,
    },
    PebRegionQueryFailed
    {
        peb_address: usize,
        error: MemoryRegionQueryError,
    },
    InvalidPebRegion
    {
        peb_address: usize,
        region_base_address: usize,
        region_size: usize,
        state: u32,
        protect: u32,
        region_type: MemoryRegionType,
    },
    PebReadFailed(ProcessMemoryReadError),
    PeValidationFailed(PeValidationError),
    MainImageBaseMismatch
    {
        peb_image_base: usize,
        toolhelp_image_base: usize,
    },
    MainImageSizeMismatch
    {
        validated_image_size: usize,
        toolhelp_image_size: usize,
    },
}


/// Strictly validates a process handle, its native PEB location, and its loaded x64 main image.
/// `process`: an open target-process handle with query and virtual-memory read access.
///
/// Returns a point-in-time validated process/PE snapshot or a typed validation failure.
pub fn validate_process_peb(process: HANDLE) -> Result<ValidatedProcessPe, ProcessPeValidationError>
{
    if process.is_null()
    {
        return Err(ProcessPeValidationError::InvalidProcessHandle);
    }

    // SAFETY NOTE - `process` is non-null, and the API reads only the supplied handle value.
    let process_id = unsafe { GetProcessId(process) };

    if process_id == 0
    {
        let error = Win32Error::last();

        return Err(ProcessPeValidationError::ProcessIdUnavailable {
            error,
        });
    }

    let process_information = query_process_basic_information(process)?;

    if process_information.unique_process_id != process_id as usize
    {
        return Err(ProcessPeValidationError::ProcessIdentityMismatch {
            handle_process_id: process_id,
            basic_information_process_id: process_information.unique_process_id,
        });
    }

    let peb_address = process_information.peb_base_address as usize;

    if peb_address == 0
    {
        return Err(ProcessPeValidationError::PebAddressUnavailable);
    }

    if peb_address % align_of::<usize>() != 0
    {
        return Err(ProcessPeValidationError::PebAddressMisaligned {
            peb_address,
        });
    }

    let peb_bytes_required = size_of::<PebImageBaseBlock>();
    let peb_end = peb_address.checked_add(peb_bytes_required).ok_or(ProcessPeValidationError::PebRangeOverflow {
        peb_address,
        bytes_required: peb_bytes_required,
    })?;
    let peb_region = memory::query_region(process, peb_address).map_err(|error| ProcessPeValidationError::PebRegionQueryFailed {
        peb_address,
        error,
    })?;
    let peb_region_end = peb_region.base_address.checked_add(peb_region.region_size).ok_or(ProcessPeValidationError::PebRangeOverflow {
        peb_address: peb_region.base_address,
        bytes_required: peb_region.region_size,
    })?;

    if peb_region.base_address > peb_address || peb_end > peb_region_end || peb_region.state != MEM_COMMIT || peb_region.region_type != MemoryRegionType::Private || peb_region.protect & PAGE_GUARD != 0 || peb_region.protect & PAGE_BASE_PROTECTION_MASK == PAGE_NOACCESS
    {
        return Err(ProcessPeValidationError::InvalidPebRegion {
            peb_address,
            region_base_address: peb_region.base_address,
            region_size: peb_region.region_size,
            state: peb_region.state,
            protect: peb_region.protect,
            region_type: peb_region.region_type,
        });
    }

    // SAFETY NOTE - `PebImageBaseBlock` contains only byte arrays and raw pointers, so every copied bit pattern is valid.
    let peb = unsafe { memory::read_value::<PebImageBaseBlock>(process, peb_address) }.map_err(ProcessPeValidationError::PebReadFailed)?;
    let image = validate_pe::validate_process_image(process, peb.reserved3[1] as usize).map_err(ProcessPeValidationError::PeValidationFailed)?;
    let toolhelp_image = query_toolhelp_main_image(process_id)?;

    if toolhelp_image.base_address != image.base_address
    {
        return Err(ProcessPeValidationError::MainImageBaseMismatch {
            peb_image_base: image.base_address,
            toolhelp_image_base: toolhelp_image.base_address,
        });
    }

    if toolhelp_image.image_size != image.image_size
    {
        return Err(ProcessPeValidationError::MainImageSizeMismatch {
            validated_image_size: image.image_size,
            toolhelp_image_size: toolhelp_image.image_size,
        });
    }

    Ok(ValidatedProcessPe {
        process_id,
        peb_address,
        being_debugged: peb.being_debugged != 0,
        image,
        image_path: toolhelp_image.path,
    })
}
