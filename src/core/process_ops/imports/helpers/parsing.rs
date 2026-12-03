use std::borrow::Cow;
use std::sync::Arc;

use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_DIRECTORY_ENTRY_IMPORT;

use crate::core::process_ops::validate_pe::{self, ValidatedPeSnapshot};
use crate::core::shared::bytes::{read_u32, read_u64};
use crate::core::shared::ImportBudget;

use super::super::constants::parsing::{IMAGE_ORDINAL_FLAG64, IMPORT_BY_NAME_HINT_SIZE, IMPORT_DESCRIPTOR_SIZE, IMPORT_LOOKUP_ENTRY_SIZE};
use super::super::{PeImportEntry, ProcessImportCollectionError};




/// Walks the mapped image's standard import directory and checks required bytes as they are used.
/// Returns accumulated imports, the first required discarded range, or the exceeded resource limit.
pub(in crate::core::process_ops::imports) fn collect_import_entries_from_pe(snapshot: &ValidatedPeSnapshot, budget: &mut ImportBudget) -> Result<Vec<PeImportEntry>, ProcessImportCollectionError>
{
    let Some(directory) = validate_pe::get_data_directory(&snapshot.pe, IMAGE_DIRECTORY_ENTRY_IMPORT as usize) else
    {
        return Ok(Vec::new());
    };
    let directory_rva = directory.VirtualAddress as usize;
    let directory_size = directory.Size as usize;

    if directory_rva == 0 || directory_size == 0
    {
        return Ok(Vec::new());
    }

    let Some(directory_end) = directory_rva.checked_add(directory_size) else
    {
        return Ok(Vec::new());
    };
    let Some(descriptors) = snapshot.bytes.get(directory_rva..directory_end) else
    {
        return Ok(Vec::new());
    };
    require_snapshot_range(snapshot, directory_rva, directory_size)?;

    let mut imports = Vec::new();

    for descriptor in descriptors.chunks_exact(IMPORT_DESCRIPTOR_SIZE)
    {
        budget.descriptors.consume(1)?;
        let original_first_thunk = read_u32(descriptor, 0).unwrap_or_default() as usize;
        let library_name_rva = read_u32(descriptor, 12).unwrap_or_default() as usize;
        let first_thunk = read_u32(descriptor, 16).unwrap_or_default() as usize;

        if original_first_thunk == 0 && library_name_rva == 0 && first_thunk == 0
        {
            break;
        }

        if library_name_rva == 0 || first_thunk == 0
        {
            continue;
        }

        let Some(library_name) = read_snapshot_name(snapshot, library_name_rva, 0, budget)? else
        {
            continue;
        };
        let lookup_rva = if original_first_thunk != 0 { original_first_thunk } else { first_thunk };

        collect_import_entries_from_descriptor(snapshot, library_name, lookup_rva, first_thunk, budget, &mut imports)?;
    }

    Ok(imports)
}


/// Checks a bounded snapshot range for loader-discarded bytes before using it.
pub(super) fn require_snapshot_range(snapshot: &ValidatedPeSnapshot, rva: usize, size: usize) -> Result<(), ProcessImportCollectionError>
{
    let end = rva.saturating_add(size);
    let unavailable = validate_pe::next_snapshot_unavailable_range(snapshot, rva);

    if let Some(range) = unavailable.filter(|range| size != 0 && range.rva < end)
    {
        return Err(range.into());
    }

    Ok(())
}


/// Appends valid thunks from one mapped descriptor and shares its DLL name between records.
fn collect_import_entries_from_descriptor(snapshot: &ValidatedPeSnapshot, library_name: &str, lookup_rva: usize, first_thunk: usize, budget: &mut ImportBudget, imports: &mut Vec<PeImportEntry>) -> Result<(), ProcessImportCollectionError>
{
    let Some(lookup_bytes) = snapshot.bytes.get(lookup_rva..) else
    {
        return Ok(());
    };
    let library_name: Arc<str> = Arc::from(library_name);

    for (index, thunk_bytes) in lookup_bytes.chunks_exact(IMPORT_LOOKUP_ENTRY_SIZE).enumerate()
    {
        budget.thunks.consume(1)?;
        let offset = index * IMPORT_LOOKUP_ENTRY_SIZE;
        require_snapshot_range(snapshot, lookup_rva + offset, IMPORT_LOOKUP_ENTRY_SIZE)?;

        let thunk = read_u64(thunk_bytes, 0).unwrap_or_default();

        if thunk == 0
        {
            break;
        }

        let Some(iat_rva) = first_thunk.checked_add(offset) else
        {
            break;
        };

        if iat_rva.checked_add(IMPORT_LOOKUP_ENTRY_SIZE).is_none_or(|end| end > snapshot.bytes.len())
        {
            break;
        }

        require_snapshot_range(snapshot, iat_rva, IMPORT_LOOKUP_ENTRY_SIZE)?;

        let (name, ordinal) = if thunk & IMAGE_ORDINAL_FLAG64 != 0
        {
            let ordinal = (thunk & 0xFFFF) as u16;
            (Cow::Owned(format!("#{}", ordinal)), Some(ordinal))
        }
        else
        {
            let Some(name) = read_snapshot_name(snapshot, thunk as usize, IMPORT_BY_NAME_HINT_SIZE, budget)? else
            {
                continue;
            };

            (Cow::Borrowed(name), None)
        };

        budget.retained_name_bytes.consume(library_name.len() + name.len())?;

        if iat_rva >= snapshot.pe.nt_headers.OptionalHeader.SizeOfHeaders as usize
        {
            budget.section_checks.consume(snapshot.pe.sections.len())?;
        }

        imports.push(PeImportEntry {
            library_name: Arc::clone(&library_name),
            function_name: name.into_owned().into_boxed_str(),
            ordinal,
            iat_rva,
            file_offset: validate_pe::get_file_offset_from_pe(&snapshot.pe, iat_rva),
        });
    }

    Ok(())
}


/// Searches for a UTF-8 name without interpreting unavailable snapshot bytes as a terminator.
/// Includes the optional import-by-name hint in the discarded-range check.
fn read_snapshot_name<'a>(snapshot: &'a ValidatedPeSnapshot, rva: usize, hint_size: usize, budget: &mut ImportBudget) -> Result<Option<&'a str>, ProcessImportCollectionError>
{
    let Some(name_rva) = rva.checked_add(hint_size) else
    {
        return Ok(None);
    };

    if name_rva >= snapshot.bytes.len()
    {
        return Ok(None);
    }

    let unavailable = validate_pe::next_snapshot_unavailable_range(snapshot, rva);
    let end = unavailable.map_or(snapshot.bytes.len(), |range| range.rva);

    if let Some(range) = unavailable.filter(|_| end <= name_rva)
    {
        return Err(range.into());
    }

    let Some(bytes) = snapshot.bytes.get(name_rva..end) else
    {
        return Ok(None);
    };

    if let Some(name) = budget.read_name(bytes)?
    {
        return Ok(name.to_str().ok().filter(|name| !name.is_empty()));
    }

    if let Some(range) = unavailable
    {
        return Err(range.into());
    }

    Ok(None)
}
