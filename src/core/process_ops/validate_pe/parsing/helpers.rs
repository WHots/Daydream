use core::mem::{size_of, zeroed};

use windows_sys::Win32::System::Diagnostics::Debug::{IMAGE_DATA_DIRECTORY, IMAGE_FILE_HEADER, IMAGE_NT_HEADERS64, IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_OPTIONAL_HEADER64, IMAGE_SECTION_HEADER};
use windows_sys::Win32::System::SystemInformation::IMAGE_FILE_MACHINE_AMD64;
use windows_sys::Win32::System::SystemServices::{IMAGE_DOS_HEADER, IMAGE_DOS_SIGNATURE, IMAGE_NT_SIGNATURE};

use crate::core::internal::error_handles::report_error;

use super::super::PeValidationError;
use super::constants::{PE_HEADER_ALIGNMENT, WINDOWS_IMAGE_SECTION_LIMIT};

/// Validates the DOS header and returns its bounded non-negative NT-header offset.
/// `dos_header`: copied DOS header from mapped bytes or target-process memory.
///
/// Returns the NT-header offset, or a signature/offset failure.
pub(in crate::core::process_ops::validate_pe) fn validate_dos_header(dos_header: &IMAGE_DOS_HEADER) -> Result<usize, PeValidationError>
{
    if dos_header.e_magic != IMAGE_DOS_SIGNATURE
    {
        report_error(format_args!("PE DOS signature is invalid"));
        return Err(PeValidationError::InvalidDosSignature {
            signature: dos_header.e_magic,
        });
    }

    let nt_headers_offset = usize::try_from(dos_header.e_lfanew).map_err(|_| {
        report_error(format_args!("PE NT-header offset is negative"));

        PeValidationError::InvalidNtHeadersOffset {
            offset: dos_header.e_lfanew,
        }
    })?;

    if nt_headers_offset < size_of::<IMAGE_DOS_HEADER>() || nt_headers_offset % PE_HEADER_ALIGNMENT != 0
    {
        report_error(format_args!("PE NT-header offset is outside the aligned DOS-stub range"));

        return Err(PeValidationError::InvalidNtHeadersOffset {
            offset: dos_header.e_lfanew,
        });
    }

    Ok(nt_headers_offset)
}


/// Reads the signature, COFF header, and only the declared optional-header bytes.
/// `bytes`: source bytes containing a bounded PE header.
/// `nt_headers_offset`: offset of the four-byte PE signature.
///
/// Returns an initialized fixed-size NT-header view without probing beyond the declared optional header.
pub(in crate::core::process_ops::validate_pe) fn read_nt_headers(bytes: &[u8], nt_headers_offset: usize) -> Result<IMAGE_NT_HEADERS64, PeValidationError>
{
    // SAFETY NOTE - `u32` permits every bit pattern and contains no references.
    let signature = unsafe { read_data_value::<u32>(bytes, nt_headers_offset) }?;

    let file_header_offset = match nt_headers_offset.checked_add(size_of::<u32>())
    {
        Some(value) => value,
        None =>
        {
            report_error(format_args!("PE file-header offset overflowed"));
            return Err(PeValidationError::SectionTableRangeOverflow);
        }
    };

    // SAFETY NOTE - `IMAGE_FILE_HEADER` permits every bit pattern and contains no references.
    let file_header = unsafe { read_data_value::<IMAGE_FILE_HEADER>(bytes, file_header_offset) }?;
    let optional_header_offset = match file_header_offset.checked_add(size_of::<IMAGE_FILE_HEADER>())
    {
        Some(value) => value,
        None =>
        {
            report_error(format_args!("PE optional-header offset overflowed"));
            return Err(PeValidationError::SectionTableRangeOverflow);
        }
    };

    let optional_header_size = file_header.SizeOfOptionalHeader as usize;

    let optional_header_end = match optional_header_offset.checked_add(optional_header_size)
    {
        Some(value) => value,
        None =>
        {
            report_error(format_args!("PE optional-header range overflowed"));
            return Err(PeValidationError::SectionTableRangeOverflow);
        }
    };

    let optional_header_bytes = match bytes.get(optional_header_offset..optional_header_end)
    {
        Some(value) => value,
        None =>
        {
            report_error(format_args!("PE optional header exceeds the available bytes"));
            return Err(PeValidationError::DataTooSmall {
                offset: optional_header_offset,
                bytes_requested: optional_header_size,
                data_size: bytes.len(),
            });
        }
    };

    // SAFETY NOTE - all-zero bytes are valid for the integer-only Windows NT-header structure.
    let mut nt_headers: IMAGE_NT_HEADERS64 = unsafe { zeroed() };
    
    nt_headers.Signature = signature;
    nt_headers.FileHeader = file_header;

    let copied_optional_size = optional_header_bytes.len().min(size_of::<IMAGE_OPTIONAL_HEADER64>());

    // SAFETY NOTE - both buffers are valid for `copied_optional_size`, do not overlap, and the destination remains initialized beyond the copied prefix.
    unsafe { std::ptr::copy_nonoverlapping(optional_header_bytes.as_ptr(), &mut nt_headers.OptionalHeader as *mut IMAGE_OPTIONAL_HEADER64 as *mut u8, copied_optional_size) };

    Ok(nt_headers)
}


/// Reads copied section headers from a bounded byte range.
/// `bytes`: source bytes containing the complete section table.
/// `section_table_offset`: first section-header byte in the source.
/// `section_table_size`: complete section-table byte length.
/// `section_count`: validated number of section entries.
///
/// Returns owned section headers parsed with unaligned reads.
pub(in crate::core::process_ops::validate_pe) fn read_section_headers(bytes: &[u8], section_table_offset: usize, section_table_size: usize, section_count: usize) -> Result<Vec<IMAGE_SECTION_HEADER>, PeValidationError>
{
    let expected_table_size = section_count.checked_mul(size_of::<IMAGE_SECTION_HEADER>()).ok_or_else(|| {
        report_error(format_args!("PE section count overflows the section-table size"));
        PeValidationError::SectionTableRangeOverflow
    })?;

    if section_table_size != expected_table_size
    {
        report_error(format_args!("PE section-table size does not match its section count"));
        return Err(PeValidationError::SectionTableSizeMismatch {
            expected_size: expected_table_size,
            actual_size: section_table_size,
        });
    }

    let section_table_end = section_table_offset.checked_add(section_table_size).ok_or_else(|| {
        report_error(format_args!("PE section-table byte range overflowed"));
        PeValidationError::SectionTableRangeOverflow
    })?;

    if section_table_end > bytes.len()
    {
        report_error(format_args!("PE section table extends beyond the available bytes"));
        return Err(PeValidationError::SectionTableOutsideData {
            section_table_end,
            data_size: bytes.len(),
        });
    }

    let mut sections = Vec::new();

    sections.try_reserve_exact(section_count).map_err(|_| {
        report_error(format_args!("failed to allocate the PE section-header buffer"));

        PeValidationError::SectionBufferAllocationFailed {
            section_count,
        }
    })?;

    for index in 0..section_count
    {
        let offset = section_table_offset + index * size_of::<IMAGE_SECTION_HEADER>();

        // SAFETY NOTE - the complete section-table range is checked above, and unaligned reads are permitted.
        let section = unsafe { std::ptr::read_unaligned(bytes.as_ptr().add(offset) as *const IMAGE_SECTION_HEADER) };

        sections.push(section);
    }

    Ok(sections)
}


/// Reads one bounded plain C-compatible value from local image bytes.
/// `bytes`: source mapped-image bytes.
/// `offset`: byte offset at which the value begins.
///
/// `T` must permit every possible bit pattern and contain no references.
/// Returns a copied value, or a precise range failure.
pub(in crate::core::process_ops::validate_pe) unsafe fn read_data_value<T: Copy>(bytes: &[u8], offset: usize) -> Result<T, PeValidationError>
{
    let bytes_requested = size_of::<T>();
    let value_end = offset.checked_add(bytes_requested).ok_or_else(|| {
        report_error(format_args!("PE typed-read range overflowed"));

        PeValidationError::DataRangeOverflow {
            offset,
            bytes_requested,
        }
    })?;
    let value_bytes = bytes.get(offset..value_end).ok_or_else(|| {
        report_error(format_args!("PE typed read exceeds the available bytes"));

        PeValidationError::DataTooSmall {
            offset,
            bytes_requested,
            data_size: bytes.len(),
        }
    })?;

    // SAFETY NOTE - the checked slice contains a complete `T`, and unaligned reads are permitted.
    Ok(unsafe { std::ptr::read_unaligned(value_bytes.as_ptr() as *const T) })
}


/// Validates PE identity fields and the header values required by every parser.
/// `nt_headers`: copied x64 NT headers.
///
/// Returns the declared section count, image size, and header size.
pub(super) fn validate_header_fields(nt_headers: &IMAGE_NT_HEADERS64) -> Result<(usize, usize, usize), PeValidationError>
{
    if nt_headers.Signature != IMAGE_NT_SIGNATURE
    {
        report_error(format_args!("PE NT signature is invalid"));
        return Err(PeValidationError::InvalidNtSignature {
            signature: nt_headers.Signature,
        });
    }

    if nt_headers.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64
    {
        report_error(format_args!("PE machine type is not x86-64"));
        return Err(PeValidationError::UnsupportedMachine {
            machine: nt_headers.FileHeader.Machine,
        });
    }

    let required_optional_header_size = std::mem::offset_of!(IMAGE_OPTIONAL_HEADER64, NumberOfRvaAndSizes).checked_add(size_of::<u32>()).ok_or_else(|| {
        report_error(format_args!("PE required optional-header size overflowed"));
        PeValidationError::SectionTableRangeOverflow
    })?;

    if (nt_headers.FileHeader.SizeOfOptionalHeader as usize) < required_optional_header_size
    {
        report_error(format_args!("PE optional header is too small for its required fields"));
        return Err(PeValidationError::InvalidOptionalHeaderSize {
            size: nt_headers.FileHeader.SizeOfOptionalHeader,
        });
    }

    if nt_headers.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC
    {
        report_error(format_args!("PE optional-header magic is not PE32+"));
        return Err(PeValidationError::UnsupportedOptionalHeaderMagic {
            magic: nt_headers.OptionalHeader.Magic,
        });
    }

    let data_directory_offset = std::mem::offset_of!(IMAGE_OPTIONAL_HEADER64, DataDirectory);
    let available_directory_bytes = (nt_headers.FileHeader.SizeOfOptionalHeader as usize).saturating_sub(data_directory_offset);
    let available_directory_count = (available_directory_bytes / size_of::<IMAGE_DATA_DIRECTORY>()).min(nt_headers.OptionalHeader.DataDirectory.len());
    let declared_directory_count = nt_headers.OptionalHeader.NumberOfRvaAndSizes as usize;

    if declared_directory_count > available_directory_count
    {
        report_error(format_args!("PE declares more data directories than its optional header contains"));
        return Err(PeValidationError::InvalidDataDirectoryCount {
            declared_count: declared_directory_count,
            available_count: available_directory_count,
        });
    }

    let section_count = nt_headers.FileHeader.NumberOfSections as usize;

    if section_count == 0 || section_count > WINDOWS_IMAGE_SECTION_LIMIT
    {
        report_error(format_args!("PE section count is outside the Windows loader limit"));
        return Err(PeValidationError::InvalidSectionCount {
            count: nt_headers.FileHeader.NumberOfSections,
        });
    }

    let image_size = nt_headers.OptionalHeader.SizeOfImage as usize;

    if image_size == 0
    {
        report_error(format_args!("PE SizeOfImage is zero"));
        return Err(PeValidationError::InvalidImageSize);
    }

    let size_of_headers = nt_headers.OptionalHeader.SizeOfHeaders as usize;

    if size_of_headers == 0 || size_of_headers > image_size
    {
        report_error(format_args!("PE SizeOfHeaders is zero or exceeds SizeOfImage"));
        return Err(PeValidationError::InvalidHeadersSize {
            size_of_headers,
            image_size,
        });
    }

    Ok((section_count, image_size, size_of_headers))
}


/// Computes and validates the complete PE section-table range.
/// `nt_headers`: copied NT headers declaring the optional-header and section counts.
/// `nt_headers_offset`: DOS-header-relative NT-header offset.
/// `section_count`: validated number of section entries.
/// `size_of_headers`: validated mapped-header size.
///
/// Returns the table offset, byte size, and exclusive end.
pub(super) fn get_section_table_range(nt_headers: &IMAGE_NT_HEADERS64, nt_headers_offset: usize, section_count: usize, size_of_headers: usize) -> Result<(usize, usize, usize), PeValidationError>
{
    let section_table_offset = nt_headers_offset.checked_add(std::mem::offset_of!(IMAGE_NT_HEADERS64, OptionalHeader)).and_then(|value| value.checked_add(nt_headers.FileHeader.SizeOfOptionalHeader as usize)).ok_or_else(|| {
        report_error(format_args!("PE section-table offset overflowed"));
        PeValidationError::SectionTableRangeOverflow
    })?;
    let section_table_size = section_count.checked_mul(size_of::<IMAGE_SECTION_HEADER>()).ok_or_else(|| {
        report_error(format_args!("PE section-table size overflowed"));
        PeValidationError::SectionTableRangeOverflow
    })?;
    let section_table_end = section_table_offset.checked_add(section_table_size).ok_or_else(|| {
        report_error(format_args!("PE section-table range overflowed"));
        PeValidationError::SectionTableRangeOverflow
    })?;

    if section_table_end > size_of_headers
    {
        report_error(format_args!("PE section table extends beyond SizeOfHeaders"));
        return Err(PeValidationError::SectionTableOutsideHeaders {
            section_table_end,
            size_of_headers,
        });
    }

    Ok((section_table_offset, section_table_size, section_table_end))
}
