use std::borrow::Cow;
use std::sync::Arc;

use super::types::{FileApiImport, FileImportCollection};
use crate::core::internal::error_handles::report_error;
use crate::core::file_ops::pe::locations::rva_to_file_range;
use crate::core::shared::bytes::{read_u16, read_u32, read_u64};
use crate::core::shared::{ImportBudget, ImportLimit};
use crate::core::file_ops::pe::validate::ValidatedPeFile;

const PE_SIGNATURE_SIZE: usize = 4;
const COFF_HEADER_SIZE: usize = 20;
const OPTIONAL_HEADER_DATA_DIRECTORY_COUNT_OFFSET: usize = 108;
const OPTIONAL_HEADER_DATA_DIRECTORY_OFFSET: usize = 112;
const DATA_DIRECTORY_SIZE: usize = 8;
const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
const IMPORT_DESCRIPTOR_SIZE: usize = 20;
const IMPORT_LOOKUP_ENTRY_SIZE: usize = 8;
const IMPORT_BY_NAME_HINT_SIZE: usize = 2;
const IMAGE_ORDINAL_FLAG64: u64 = 0x8000_0000_0000_0000;

/// Walks the validated file's import directory and appends accepted imports to the collection.
/// Returns the resource limit that stopped parsing, with earlier imports available to the caller.
pub(super) fn collect_imports(file: &ValidatedPeFile, budget: &mut ImportBudget, collection: &mut FileImportCollection) -> Result<(), ImportLimit>
{
    let Some((directory_rva, directory_size)) = get_import_directory(file) else
    {
        return Ok(());
    };
    let descriptor_count = (directory_size / IMPORT_DESCRIPTOR_SIZE).min(file.bytes.len() / IMPORT_DESCRIPTOR_SIZE);

    for index in 0..descriptor_count
    {
        budget.descriptors.consume(1)?;

        let Some(rva) = directory_rva.checked_add(index * IMPORT_DESCRIPTOR_SIZE) else
        {
            collection.skipped_records += 1;
            break;
        };
        let Some((offset, end)) = map_import_rva(file, rva, budget)? else
        {
            collection.skipped_records += 1;
            break;
        };
        let Some(descriptor) = file.bytes[offset..end].get(..IMPORT_DESCRIPTOR_SIZE) else
        {
            collection.skipped_records += 1;
            break;
        };

        let original_first_thunk = read_u32(descriptor, 0).unwrap_or_default() as usize;
        let library_name_rva = read_u32(descriptor, 12).unwrap_or_default() as usize;
        let first_thunk = read_u32(descriptor, 16).unwrap_or_default() as usize;

        if original_first_thunk == 0 && library_name_rva == 0 && first_thunk == 0
        {
            break;
        }

        if library_name_rva == 0 || first_thunk == 0
        {
            collection.skipped_records += 1;
            continue;
        }

        let Some(library_name) = read_mapped_name(file, library_name_rva, budget)? else
        {
            collection.skipped_records += 1;
            continue;
        };
        let lookup_rva = if original_first_thunk != 0 { original_first_thunk } else { first_thunk };

        collect_descriptor_imports(file, library_name, lookup_rva, first_thunk, budget, collection)?;
    }

    Ok(())
}


/// Appends accepted thunks from one raw descriptor, sharing the DLL name between records.
/// Returns the resource limit that stopped the walk.
fn collect_descriptor_imports(file: &ValidatedPeFile, library_name: &str, lookup_rva: usize, first_thunk: usize, budget: &mut ImportBudget, collection: &mut FileImportCollection) -> Result<(), ImportLimit>
{
    let Some((offset, end)) = map_import_rva(file, lookup_rva, budget)? else
    {
        collection.skipped_records += 1;
        return Ok(());
    };
    let library_name: Arc<str> = Arc::from(library_name);

    for (index, thunk_bytes) in file.bytes[offset..end].chunks_exact(IMPORT_LOOKUP_ENTRY_SIZE).enumerate()
    {
        budget.thunks.consume(1)?;
        let thunk = read_u64(thunk_bytes, 0).unwrap_or_default();

        if thunk == 0
        {
            break;
        }

        let name = if thunk & IMAGE_ORDINAL_FLAG64 != 0
        {
            Cow::Owned(format!("#{}", thunk & 0xFFFF))
        }
        else
        {
            let Some(name_rva) = (thunk as usize).checked_add(IMPORT_BY_NAME_HINT_SIZE) else
            {
                collection.skipped_records += 1;
                continue;
            };
            let Some(name) = read_mapped_name(file, name_rva, budget)? else
            {
                collection.skipped_records += 1;
                continue;
            };

            Cow::Borrowed(name)
        };

        let Some(iat_rva) = first_thunk.checked_add(index * IMPORT_LOOKUP_ENTRY_SIZE) else
        {
            collection.skipped_records += 1;
            break;
        };
        budget.retained_name_bytes.consume(library_name.len() + name.len())?;
        let file_offset = map_import_rva(file, iat_rva, budget)?.and_then(|(offset, end)| {
            (end - offset >= IMPORT_LOOKUP_ENTRY_SIZE).then_some(offset)
        });

        collection.imports.push(FileApiImport {
            library_name: Arc::clone(&library_name),
            import_name: name.into_owned().into_boxed_str(),
            iat_rva,
            file_offset,
            xrefs: Vec::new(),
        });
    }

    Ok(())
}


/// Reads the normal import data-directory RVA and size from the optional header.
/// `file`: the validated EXE or DLL whose optional header should be read.
///
/// Returns the directory RVA and size when the entry exists inside the optional
/// header, is non-zero, and holds at least one descriptor; `None` otherwise,
/// with the failure reported on stderr.
fn get_import_directory(file: &ValidatedPeFile) -> Option<(usize, usize)>
{
    let nt_header_offset = match read_u32(&file.bytes, 0x3C)
    {
        Some(value) => value as usize,
        None =>
        {
            report_error(format_args!("failed to read the NT header offset at 0x3C"));
            return None;
        }
    };

    let optional_header_offset = match nt_header_offset.checked_add(PE_SIGNATURE_SIZE).and_then(|offset| offset.checked_add(COFF_HEADER_SIZE))
    {
        Some(value) => value,
        None =>
        {
            report_error(format_args!("optional header offset overflowed from NT header offset 0x{:08X}", nt_header_offset));
            return None;
        }
    };

    let optional_header_size = match nt_header_offset.checked_add(PE_SIGNATURE_SIZE + 16).and_then(|offset| read_u16(&file.bytes, offset))
    {
        Some(value) => value as usize,
        None =>
        {
            report_error(format_args!("failed to read the optional header size from the COFF header"));
            return None;
        }
    };

    let optional_header_end = match optional_header_offset.checked_add(optional_header_size)
    {
        Some(value) => value,
        None =>
        {
            report_error(format_args!("optional header end overflowed at offset 0x{:08X}", optional_header_offset));
            return None;
        }
    };

    let directory_count = match optional_header_offset.checked_add(OPTIONAL_HEADER_DATA_DIRECTORY_COUNT_OFFSET).and_then(|offset| read_u32(&file.bytes, offset))
    {
        Some(value) => value as usize,
        None =>
        {
            report_error(format_args!("failed to read the data-directory count from the optional header"));
            return None;
        }
    };

    if directory_count <= IMAGE_DIRECTORY_ENTRY_IMPORT
    {
        report_error(format_args!("data-directory count {} has no import directory entry", directory_count));
        return None;
    }

    let import_directory_offset = match IMAGE_DIRECTORY_ENTRY_IMPORT.checked_mul(DATA_DIRECTORY_SIZE).and_then(|offset| OPTIONAL_HEADER_DATA_DIRECTORY_OFFSET.checked_add(offset)).and_then(|offset| optional_header_offset.checked_add(offset))
    {
        Some(value) => value,
        None =>
        {
            report_error(format_args!("import data-directory entry offset overflowed"));
            return None;
        }
    };

    let import_directory_end = match import_directory_offset.checked_add(DATA_DIRECTORY_SIZE)
    {
        Some(value) => value,
        None =>
        {
            report_error(format_args!("import data-directory entry end overflowed at offset 0x{:08X}", import_directory_offset));
            return None;
        }
    };

    if import_directory_end > optional_header_end
    {
        report_error(format_args!("import data-directory entry ends outside the optional header"));
        return None;
    }

    let import_directory_rva = match read_u32(&file.bytes, import_directory_offset)
    {
        Some(value) => value as usize,
        None =>
        {
            report_error(format_args!("failed to read the import directory RVA at offset 0x{:08X}", import_directory_offset));
            return None;
        }
    };

    let import_directory_size = match read_u32(&file.bytes, import_directory_offset + 4)
    {
        Some(value) => value as usize,
        None =>
        {
            report_error(format_args!("failed to read the import directory size at offset 0x{:08X}", import_directory_offset + 4));
            return None;
        }
    };

    if import_directory_rva == 0 || import_directory_size < IMPORT_DESCRIPTOR_SIZE
    {
        report_error(format_args!("import directory RVA 0x{:08X} with size 0x{:08X} holds no descriptors", import_directory_rva, import_directory_size));
        return None;
    }

    Some((import_directory_rva, import_directory_size))
}


/// Resolves a raw import RVA after charging the maximum section checks it can require.
/// Returns the raw file range or the exceeded limit.
fn map_import_rva(file: &ValidatedPeFile, rva: usize, budget: &mut ImportBudget) -> Result<Option<(usize, usize)>, ImportLimit>
{
    if rva >= file.size_of_headers
    {
        budget.section_checks.consume(file.sections.len())?;
    }

    Ok(rva_to_file_range(file, rva))
}


/// Borrows a nonempty UTF-8 name from the validated raw mapping within the name budgets.
fn read_mapped_name<'a>(file: &'a ValidatedPeFile, rva: usize, budget: &mut ImportBudget) -> Result<Option<&'a str>, ImportLimit>
{
    let Some((offset, end)) = map_import_rva(file, rva, budget)? else
    {
        return Ok(None);
    };
    let name = budget.read_name(&file.bytes[offset..end])?;

    Ok(name.and_then(|name| name.to_str().ok()).filter(|name| !name.is_empty()))
}


#[cfg(test)]
mod tests
{
    use super::{collect_imports, FileImportCollection, ImportBudget, ValidatedPeFile, IMAGE_ORDINAL_FLAG64};
    use std::sync::Arc;

    #[test]
    fn shares_dll_names_and_reuses_validated_iat_offsets()
    {
        let file = file_with_two_imports();
        let mut budget = ImportBudget::default();
        let mut collection = FileImportCollection::default();

        collect_imports(&file, &mut budget, &mut collection).unwrap();

        assert_eq!(collection.skipped_records, 0);
        assert_eq!(collection.imports.len(), 2);
        let named = &collection.imports[0];
        let ordinal = &collection.imports[1];
        assert!(Arc::ptr_eq(&named.library_name, &ordinal.library_name));
        assert_eq!(named.library_name.as_ref(), "library.dll");
        assert_eq!(named.import_name.as_ref(), "Function");
        assert_eq!(named.file_offset, Some(0x160));
        assert_eq!(ordinal.import_name.as_ref(), "#7");
        assert_eq!(ordinal.file_offset, Some(0x168));
    }


    #[test]
    fn stops_at_the_scan_wide_thunk_limit_and_keeps_recovered_imports()
    {
        let file = file_with_two_imports();
        let mut budget = ImportBudget::default();
        let mut collection = FileImportCollection::default();
        budget.thunks.consume(65_535).unwrap();

        let limit = collect_imports(&file, &mut budget, &mut collection).unwrap_err();

        assert_eq!(limit.kind, "thunk_count");
        assert_eq!(collection.imports.len(), 1);
        assert_eq!(collection.imports[0].import_name.as_ref(), "Function");
    }


    fn file_with_two_imports() -> ValidatedPeFile
    {
        let mut bytes = vec![0; 0x200];
        bytes[0x3c..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
        bytes[0x54..0x56].copy_from_slice(&0x80_u16.to_le_bytes());
        bytes[0xc4..0xc8].copy_from_slice(&2_u32.to_le_bytes());
        bytes[0xd0..0xd4].copy_from_slice(&0x100_u32.to_le_bytes());
        bytes[0xd4..0xd8].copy_from_slice(&40_u32.to_le_bytes());
        bytes[0x100..0x104].copy_from_slice(&0x140_u32.to_le_bytes());
        bytes[0x10c..0x110].copy_from_slice(&0x180_u32.to_le_bytes());
        bytes[0x110..0x114].copy_from_slice(&0x160_u32.to_le_bytes());
        bytes[0x140..0x148].copy_from_slice(&0x1a0_u64.to_le_bytes());
        bytes[0x148..0x150].copy_from_slice(&(IMAGE_ORDINAL_FLAG64 | 7).to_le_bytes());
        bytes[0x180..0x18b].copy_from_slice(b"library.dll");
        bytes[0x1a2..0x1aa].copy_from_slice(b"Function");

        ValidatedPeFile {
            bytes: bytes.into_boxed_slice(),
            machine: 0x8664,
            timestamp: 0,
            characteristics: 2,
            entry_point_rva: 0,
            image_base: 0x140_000_000,
            section_alignment: 0x1000,
            file_alignment: 0x200,
            size_of_image: 0x1000,
            size_of_headers: 0x200,
            sections: Box::new([]),
        }
    }
}
