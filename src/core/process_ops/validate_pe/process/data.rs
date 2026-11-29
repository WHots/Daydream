use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Diagnostics::Debug::{IMAGE_NT_HEADERS64, IMAGE_SECTION_HEADER};
use windows_sys::Win32::System::SystemServices::IMAGE_DOS_HEADER;

use crate::core::internal::error_handles::report_error;

use super::super::parsing::{validate_data_directory_layout, validate_dos_header, validate_nt_headers, validate_pe, validate_section_layout};
use super::super::{PeImage, PeReadTarget, PeValidationError, ValidatedPeImage};
use super::helpers::{create_pe_identity, read_remote_nt_headers, read_remote_section_headers, read_remote_value, validate_image_identity, validate_process_image_mapping};

/// Owns the strict remote-image facts needed while validating or copying a snapshot.
pub(in crate::core::process_ops::validate_pe) struct ValidatedProcessImageDetails
{
    pub(in crate::core::process_ops::validate_pe) validation: ValidatedPeImage,
    pub(in crate::core::process_ops::validate_pe) nt_headers: IMAGE_NT_HEADERS64,
    pub(in crate::core::process_ops::validate_pe) sections: Vec<IMAGE_SECTION_HEADER>,
}


/// Strictly validates a loaded PE image in a target process.
/// `process`: an open handle with query and virtual-memory read access.
/// `image_base_address`: the candidate loaded-image allocation base.
///
/// Returns validated image facts only after headers, sections, and every mapped region agree.
pub(crate) fn validate_process_image(process: HANDLE, image_base_address: usize) -> Result<ValidatedPeImage, PeValidationError>
{
    Ok(validate_process_image_details(process, image_base_address)?.validation)
}


/// Strictly validates copied mapped-image bytes against previously validated image facts.
/// `validation`: facts returned by strict remote-image validation.
/// `pe_data`: subsequently copied mapped-image bytes indexed by RVA.
///
/// Returns the parsed image only when strict validation and critical image identity agree.
pub(crate) fn validate_matching_image(validation: &ValidatedPeImage, pe_data: &[u8]) -> Result<PeImage, PeValidationError>
{
    if pe_data.len() != validation.image_size
    {
        return Err(PeValidationError::ValidatedImageSizeMismatch {
            expected_size: validation.image_size,
            actual_size: pe_data.len(),
        });
    }

    let pe = validate_pe(pe_data)?;
    let actual_image_size = pe.nt_headers.OptionalHeader.SizeOfImage as usize;
    let actual_entry_point_rva = pe.nt_headers.OptionalHeader.AddressOfEntryPoint as usize;
    let actual_section_count = pe.nt_headers.FileHeader.NumberOfSections;

    let actual_validation = ValidatedPeImage {
        base_address: validation.base_address,
        image_size: actual_image_size,
        entry_point_rva: actual_entry_point_rva,
        section_count: actual_section_count,
        identity: create_pe_identity(&pe.nt_headers, &pe.sections)?,
    };

    validate_image_identity(validation, &actual_validation)?;

    Ok(pe)
}


/// Revalidates a remote image and retains the copied headers needed for sparse reads.
/// `process`: an open target-process handle with query and virtual-memory read access.
/// `image_base_address`: candidate loaded-image allocation base.
///
/// Returns validated image facts and their exact header/section source.
pub(in crate::core::process_ops::validate_pe) fn validate_process_image_details(process: HANDLE, image_base_address: usize) -> Result<ValidatedProcessImageDetails, PeValidationError>
{
    if process.is_null()
    {
        report_error(format_args!("cannot validate a PE through a null process handle"));
        return Err(PeValidationError::InvalidProcessHandle);
    }

    if image_base_address == 0
    {
        report_error(format_args!("cannot validate a PE at a null image base"));
        return Err(PeValidationError::ImageBaseUnavailable);
    }

    let dos_header = unsafe { read_remote_value::<IMAGE_DOS_HEADER>(process, image_base_address, PeReadTarget::DosHeader) }?;
    let nt_headers_offset = validate_dos_header(&dos_header)?;

    let nt_headers_address = image_base_address.checked_add(nt_headers_offset).ok_or_else(|| {
        report_error(format_args!("remote PE NT-header address overflowed"));

        PeValidationError::NtHeadersAddressOverflow {
            base_address: image_base_address,
            nt_headers_offset,
        }
    })?;

    let nt_headers = read_remote_nt_headers(process, nt_headers_address)?;
    let validated_headers = validate_nt_headers(&nt_headers, nt_headers_offset)?;

    if image_base_address.checked_add(validated_headers.image_size).is_none()
    {
        report_error(format_args!("remote PE image range overflowed"));
        return Err(PeValidationError::ImageRangeOverflow {
            base_address: image_base_address,
            image_size: validated_headers.image_size,
        });
    }

    let sections = read_remote_section_headers(process, image_base_address, &nt_headers, &validated_headers)?;

    validate_section_layout(&nt_headers, &sections)?;
    validate_data_directory_layout(&nt_headers, &sections)?;
    validate_process_image_mapping(process, image_base_address, &nt_headers, &sections)?;

    let validation = ValidatedPeImage {
        base_address: image_base_address,
        image_size: validated_headers.image_size,
        entry_point_rva: nt_headers.OptionalHeader.AddressOfEntryPoint as usize,
        section_count: nt_headers.FileHeader.NumberOfSections,
        identity: create_pe_identity(&nt_headers, &sections)?,
    };

    Ok(ValidatedProcessImageDetails {
        validation,
        nt_headers,
        sections,
    })
}
