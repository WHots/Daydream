use windows_sys::Win32::System::Diagnostics::Debug::{IMAGE_DIRECTORY_ENTRY_ARCHITECTURE, IMAGE_DIRECTORY_ENTRY_GLOBALPTR, IMAGE_DIRECTORY_ENTRY_SECURITY, IMAGE_FILE_EXECUTABLE_IMAGE, IMAGE_NT_HEADERS64, IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SECTION_HEADER};
use windows_sys::Win32::System::SystemServices::IMAGE_DOS_HEADER;

use crate::core::internal::error_handles::report_error;

use super::super::locations::{get_mapped_section_size, is_image_data_range};
use super::super::{PeImage, PeValidationError};
use super::constants::{IMAGE_BASE_ALIGNMENT, IMAGE_PAGE_SIZE, MAXIMUM_IMAGE_SIZE, MAX_FILE_ALIGNMENT, MIN_FILE_ALIGNMENT, PE_HEADER_ALIGNMENT, RESERVED_DATA_DIRECTORY_INDEX};
use super::helpers::{get_section_table_range, read_data_value, read_nt_headers, read_section_headers, validate_dos_header, validate_header_fields};

/// Stores the strict NT-header facts needed to read and validate a section table.
pub(in crate::core::process_ops::validate_pe) struct ValidatedNtHeaders
{
    pub(in crate::core::process_ops::validate_pe) section_table_offset: usize,
    pub(in crate::core::process_ops::validate_pe) section_table_size: usize,
    pub(in crate::core::process_ops::validate_pe) image_size: usize,
}


/// Strictly validates a complete mapped x64 PE image.
/// `pe_data`: mapped-image bytes indexed by RVA.
///
/// Returns copied validated headers and sections, or the first structural failure.
pub(in crate::core::process_ops::validate_pe) fn validate_pe(pe_data: &[u8]) -> Result<PeImage, PeValidationError>
{
    let pe = parse_pe(pe_data)?;

    validate_parsed_pe(&pe, pe_data.len())?;

    Ok(pe)
}


/// Validates section ordering, alignment, ranges, overlap, and entry-point containment.
/// `nt_headers`: copied x64 NT headers defining the loaded image.
/// `sections`: the complete section table associated with the headers.
///
/// Returns `Ok(())` only when every mapped section fits the declared loaded image.
pub(in crate::core::process_ops::validate_pe) fn validate_section_layout(nt_headers: &IMAGE_NT_HEADERS64, sections: &[IMAGE_SECTION_HEADER]) -> Result<(), PeValidationError>
{
    let image_size = nt_headers.OptionalHeader.SizeOfImage as usize;
    let size_of_headers = nt_headers.OptionalHeader.SizeOfHeaders as usize;
    let section_alignment = nt_headers.OptionalHeader.SectionAlignment as usize;
    let file_alignment = nt_headers.OptionalHeader.FileAlignment as usize;
    let entry_point_rva = nt_headers.OptionalHeader.AddressOfEntryPoint as usize;
    let base_of_code_rva = nt_headers.OptionalHeader.BaseOfCode as usize;
    let mut previous_end_rva = None;
    let mut previous_raw_end = None;
    let mut entry_point_is_executable = entry_point_rva == 0;
    let mut first_code_section_rva = None;

    let mut expected_section_rva = size_of_headers.checked_next_multiple_of(section_alignment).ok_or_else(|| {
        report_error(format_args!("PE first-section alignment overflowed"));
        PeValidationError::SectionTableRangeOverflow
    })?;

    for (index, section) in sections.iter().enumerate()
    {
        let section_rva = section.VirtualAddress as usize;

        if section_rva < expected_section_rva
        {
            report_error(format_args!("PE mapped section overlaps the preceding aligned section range"));
            return Err(PeValidationError::OverlappingSections {
                index,
                previous_end_rva: previous_end_rva.unwrap_or(size_of_headers),
                section_rva,
            });
        }

        if section_rva != expected_section_rva
        {
            report_error(format_args!("PE mapped sections are not aligned and adjacent"));
            return Err(PeValidationError::InvalidSectionLayout {
                index,
                section_rva,
            });
        }

        let mapped_size = get_mapped_section_size(section);

        if mapped_size == 0
        {
            report_error(format_args!("PE section has no mapped extent"));
            return Err(PeValidationError::InvalidSectionRange {
                index,
                section_rva,
                mapped_size,
                image_size,
            });
        }

        let maximum_raw_size = mapped_size.checked_next_multiple_of(file_alignment).ok_or_else(|| {
            report_error(format_args!("PE aligned section raw-data limit overflowed"));

            PeValidationError::InvalidSectionRawLayout {
                index,
                raw_size: section.SizeOfRawData as usize,
                raw_pointer: section.PointerToRawData as usize,
                file_alignment,
            }
        })?;

        let raw_size = section.SizeOfRawData as usize;
        let raw_pointer = section.PointerToRawData as usize;
        let raw_layout_invalid = if raw_size == 0 { raw_pointer != 0 } else { raw_size > maximum_raw_size || raw_pointer < size_of_headers || raw_pointer % file_alignment != 0 || raw_size % file_alignment != 0 || (section_alignment < IMAGE_PAGE_SIZE && raw_pointer != section_rva) };

        if raw_layout_invalid
        {
            report_error(format_args!("PE section raw-data metadata is invalid"));

            return Err(PeValidationError::InvalidSectionRawLayout {
                index,
                raw_size,
                raw_pointer,
                file_alignment,
            });
        }

        if raw_size != 0
        {
            let raw_end = raw_pointer.checked_add(raw_size).ok_or_else(|| {
                report_error(format_args!("PE section raw-data range overflowed"));
                PeValidationError::InvalidSectionRawLayout {
                    index,
                    raw_size,
                    raw_pointer,
                    file_alignment,
                }
            })?;

            if previous_raw_end.is_some_and(|end| raw_pointer < end)
            {
                report_error(format_args!("PE section raw-data ranges overlap or are out of order"));
                return Err(PeValidationError::InvalidSectionRawLayout {
                    index,
                    raw_size,
                    raw_pointer,
                    file_alignment,
                });
            }

            previous_raw_end = Some(raw_end);
        }

        if first_code_section_rva.is_none() && section.Characteristics & IMAGE_SCN_CNT_CODE != 0
        {
            first_code_section_rva = Some(section_rva);
        }

        let end_rva = match section_rva.checked_add(mapped_size)
        {
            Some(value) if value <= image_size => value,
            _ =>
            {
                report_error(format_args!("PE mapped section extends beyond SizeOfImage"));
                return Err(PeValidationError::InvalidSectionRange {
                    index,
                    section_rva,
                    mapped_size,
                    image_size,
                });
            }
        };

        if entry_point_rva >= section_rva && entry_point_rva < end_rva && section.Characteristics & IMAGE_SCN_MEM_EXECUTE != 0
        {
            entry_point_is_executable = true;
        }

        previous_end_rva = Some(end_rva);
        expected_section_rva = end_rva.checked_next_multiple_of(section_alignment).ok_or_else(|| {
            report_error(format_args!("PE aligned section end overflowed"));
            PeValidationError::InvalidSectionRange {
                index,
                section_rva,
                mapped_size,
                image_size,
            }
        })?;
    }

    if !entry_point_is_executable
    {
        report_error(format_args!("PE entry point is not contained by an executable section"));
        return Err(PeValidationError::InvalidEntryPoint {
            entry_point_rva,
            image_size,
        });
    }

    let expected_base_of_code_rva = first_code_section_rva.unwrap_or(0);

    if base_of_code_rva != expected_base_of_code_rva
    {
        report_error(format_args!("PE BaseOfCode does not identify the first code section"));
        return Err(PeValidationError::InvalidBaseOfCode {
            base_of_code_rva,
            expected_base_of_code_rva,
        });
    }

    if expected_section_rva != image_size
    {
        report_error(format_args!("PE SizeOfImage does not equal the aligned end of the final section"));
        return Err(PeValidationError::InvalidFinalImageSize {
            expected_image_size: expected_section_rva,
            actual_image_size: image_size,
        });
    }

    Ok(())
}


/// Validates that every mapped data directory occupies actual headers or section data.
/// `nt_headers`: copied x64 NT headers declaring the data directories.
/// `sections`: complete validated section table defining actual mapped extents.
///
/// Returns unit only when no directory points into image-alignment padding.
pub(in crate::core::process_ops::validate_pe) fn validate_data_directory_layout(nt_headers: &IMAGE_NT_HEADERS64, sections: &[IMAGE_SECTION_HEADER]) -> Result<(), PeValidationError>
{
    for (index, directory) in nt_headers.OptionalHeader.DataDirectory.iter().take(nt_headers.OptionalHeader.NumberOfRvaAndSizes as usize).enumerate()
    {
        let virtual_address = directory.VirtualAddress as usize;
        let size = directory.Size as usize;

        if virtual_address == 0 && size == 0 || index == IMAGE_DIRECTORY_ENTRY_SECURITY as usize
        {
            continue;
        }

        let required_size = if index == IMAGE_DIRECTORY_ENTRY_GLOBALPTR as usize { 1 } else { size };

        if !is_image_data_range(nt_headers, sections, virtual_address, required_size)
        {
            report_error(format_args!("PE data directory points into image-alignment padding"));
            return Err(PeValidationError::InvalidDataDirectoryRange {
                index,
                virtual_address,
                size,
                image_size: nt_headers.OptionalHeader.SizeOfImage as usize,
            });
        }
    }

    Ok(())
}


/// Validates strict x64 NT-header fields and section-table bounds.
/// `nt_headers`: copied NT headers from a mapped image.
/// `nt_headers_offset`: DOS-header-relative NT-header offset.
///
/// Returns the validated section-table range and image size.
pub(in crate::core::process_ops::validate_pe) fn validate_nt_headers(nt_headers: &IMAGE_NT_HEADERS64, nt_headers_offset: usize) -> Result<ValidatedNtHeaders, PeValidationError>
{
    let (section_count, image_size, size_of_headers) = validate_header_fields(nt_headers)?;
    let section_alignment = nt_headers.OptionalHeader.SectionAlignment as usize;
    let file_alignment = nt_headers.OptionalHeader.FileAlignment as usize;

    if nt_headers.FileHeader.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE == 0
    {
        report_error(format_args!("PE COFF header does not identify an executable image"));

        return Err(PeValidationError::MissingExecutableImageCharacteristic {
            characteristics: nt_headers.FileHeader.Characteristics,
        });
    }

    if nt_headers.OptionalHeader.Win32VersionValue != 0 || nt_headers.OptionalHeader.LoaderFlags != 0
    {
        report_error(format_args!("PE optional header contains nonzero reserved fields"));

        return Err(PeValidationError::NonZeroReservedOptionalHeaderFields {
            win32_version_value: nt_headers.OptionalHeader.Win32VersionValue,
            loader_flags: nt_headers.OptionalHeader.LoaderFlags,
        });
    }

    if !section_alignment.is_power_of_two() || !file_alignment.is_power_of_two() || section_alignment < file_alignment || (section_alignment < IMAGE_PAGE_SIZE && section_alignment != file_alignment) || (section_alignment >= IMAGE_PAGE_SIZE && !(MIN_FILE_ALIGNMENT..=MAX_FILE_ALIGNMENT).contains(&file_alignment)) || image_size % section_alignment != 0
    {
        report_error(format_args!("PE image or file alignment is invalid"));

        return Err(PeValidationError::InvalidImageAlignment {
            section_alignment,
            file_alignment,
        });
    }

    if size_of_headers % file_alignment != 0
    {
        report_error(format_args!("PE SizeOfHeaders is not file aligned"));
        return Err(PeValidationError::InvalidHeadersSize {
            size_of_headers,
            image_size,
        });
    }

    let image_base = nt_headers.OptionalHeader.ImageBase;

    if image_base % IMAGE_BASE_ALIGNMENT != 0
    {
        report_error(format_args!("PE preferred image base is not 64-KiB aligned"));
        return Err(PeValidationError::InvalidImageBase {
            image_base,
        });
    }

    if image_size > MAXIMUM_IMAGE_SIZE
    {
        report_error(format_args!("PE32+ SizeOfImage exceeds the 2-GiB format limit"));
        return Err(PeValidationError::ImageSizeExceedsMaximum {
            image_size,
            maximum_image_size: MAXIMUM_IMAGE_SIZE,
        });
    }

    for (index, directory) in nt_headers.OptionalHeader.DataDirectory.iter().take(nt_headers.OptionalHeader.NumberOfRvaAndSizes as usize).enumerate()
    {
        let virtual_address = directory.VirtualAddress as usize;
        let size = directory.Size as usize;

        if index == IMAGE_DIRECTORY_ENTRY_ARCHITECTURE as usize || index == RESERVED_DATA_DIRECTORY_INDEX
        {
            if virtual_address != 0 || size != 0
            {
                report_error(format_args!("PE reserved data directory is not zero"));
                return Err(PeValidationError::InvalidDataDirectoryRange {
                    index,
                    virtual_address,
                    size,
                    image_size,
                });
            }

            continue;
        }

        if index == IMAGE_DIRECTORY_ENTRY_GLOBALPTR as usize
        {
            if size != 0 || virtual_address >= image_size && virtual_address != 0
            {
                report_error(format_args!("PE global-pointer directory has an invalid RVA or nonzero size"));
                return Err(PeValidationError::InvalidDataDirectoryRange {
                    index,
                    virtual_address,
                    size,
                    image_size,
                });
            }

            continue;
        }

        if virtual_address == 0 && size == 0
        {
            continue;
        }

        if virtual_address == 0 || size == 0
        {
            report_error(format_args!("PE data directory has an incomplete range"));
            return Err(PeValidationError::InvalidDataDirectoryRange {
                index,
                virtual_address,
                size,
                image_size,
            });
        }

        if index == IMAGE_DIRECTORY_ENTRY_SECURITY as usize
        {
            if virtual_address % PE_HEADER_ALIGNMENT != 0 || directory.VirtualAddress.checked_add(directory.Size).is_none()
            {
                report_error(format_args!("PE certificate-table file range is misaligned or overflowing"));
                return Err(PeValidationError::InvalidDataDirectoryRange {
                    index,
                    virtual_address,
                    size,
                    image_size,
                });
            }

            continue;
        }

        if virtual_address.checked_add(size).is_none_or(|end| end > image_size)
        {
            report_error(format_args!("PE data directory extends beyond SizeOfImage"));
            return Err(PeValidationError::InvalidDataDirectoryRange {
                index,
                virtual_address,
                size,
                image_size,
            });
        }
    }

    let (section_table_offset, section_table_size, _) = get_section_table_range(nt_headers, nt_headers_offset, section_count, size_of_headers)?;
    let entry_point_rva = nt_headers.OptionalHeader.AddressOfEntryPoint as usize;

    if entry_point_rva >= image_size && entry_point_rva != 0
    {
        report_error(format_args!("PE entry point extends beyond SizeOfImage"));
        return Err(PeValidationError::InvalidEntryPoint {
            entry_point_rva,
            image_size,
        });
    }

    Ok(ValidatedNtHeaders {
        section_table_offset,
        section_table_size,
        image_size,
    })
}


/// Safely parses bounded PE headers and section entries without requiring a valid loaded layout.
/// `pe_data`: mapped-image bytes containing the complete PE headers.
///
/// Returns copied headers and sections, or a typed bounds/identity failure.
fn parse_pe(pe_data: &[u8]) -> Result<PeImage, PeValidationError>
{
    // SAFETY NOTE - `IMAGE_DOS_HEADER` permits every bit pattern and contains no references.
    let dos_header = unsafe { read_data_value::<IMAGE_DOS_HEADER>(pe_data, 0) }?;
    let nt_headers_offset = validate_dos_header(&dos_header)?;
    let nt_headers = read_nt_headers(pe_data, nt_headers_offset)?;
    let (section_count, _image_size, size_of_headers) = validate_header_fields(&nt_headers)?;

    if size_of_headers > pe_data.len()
    {
        return Err(PeValidationError::HeadersOutsideData {
            size_of_headers,
            data_size: pe_data.len(),
        });
    }

    let (section_table_offset, section_table_size, section_table_end) = get_section_table_range(&nt_headers, nt_headers_offset, section_count, size_of_headers)?;

    if section_table_end > pe_data.len()
    {
        return Err(PeValidationError::SectionTableOutsideData {
            section_table_end,
            data_size: pe_data.len(),
        });
    }

    let sections = read_section_headers(pe_data, section_table_offset, section_table_size, section_count)?;

    Ok(PeImage {
        nt_headers,
        nt_headers_offset,
        sections,
    })
}


/// Strictly validates an already parsed mapped PE image.
/// `pe`: safely copied headers and sections returned by `parse_pe`.
/// `data_size`: complete mapped-image byte length available to the caller.
///
/// Returns unit when header alignment, image bounds, sections, and entry point all agree.
fn validate_parsed_pe(pe: &PeImage, data_size: usize) -> Result<(), PeValidationError>
{
    let validated_headers = validate_nt_headers(&pe.nt_headers, pe.nt_headers_offset)?;

    if validated_headers.image_size > data_size
    {
        return Err(PeValidationError::ImageOutsideData {
            image_size: validated_headers.image_size,
            data_size,
        });
    }

    validate_section_layout(&pe.nt_headers, &pe.sections)?;
    validate_data_directory_layout(&pe.nt_headers, &pe.sections)?;

    Ok(())
}
