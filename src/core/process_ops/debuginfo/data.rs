use core::mem::size_of;
use std::path::Path;

use ms_pdb::Pdb;
use windows_sys::Win32::System::Diagnostics::Debug::{IMAGE_DEBUG_DIRECTORY, IMAGE_DEBUG_TYPE_CODEVIEW, IMAGE_DIRECTORY_ENTRY_DEBUG};

use crate::core::internal::error_handles::report_error;
use crate::core::process_ops::validate_pe::{self, ValidatedPeSnapshot};
use crate::core::shared::bytes::read_u32;
use crate::core::shared::codeview::{read_guid, PdbGuid};

use super::constants::{CODEVIEW_SIGNATURE_SIZE, NB10_AGE_OFFSET, NB10_PATH_OFFSET, NB10_SIGNATURE_OFFSET, RSDS_AGE_OFFSET, RSDS_GUID_OFFSET, RSDS_PATH_OFFSET};
use super::helpers::{build_path_info, read_pdb_path, read_value};

/// Describes the supported CodeView record format used to reference a PDB.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PdbCodeViewFormat
{
    Rsds,
    Nb10,
}


/// Describes the file-system parts extracted from a PDB path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdbPathInfo
{
    pub full_path: Box<str>,
    pub directory: Option<Box<str>>,
    pub file_name: Option<Box<str>>,
    pub file_stem: Option<Box<str>>,
    pub extension: Option<Box<str>>,
    pub exists_on_disk: bool,
}


/// Describes PDB metadata extracted from a PE CodeView debug record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdbInfo
{
    pub format: PdbCodeViewFormat,
    pub path: PdbPathInfo,
    pub guid: Option<PdbGuid>,
    pub signature: Option<u32>,
    pub age: u32,
    pub debug_directory_rva: usize,
    pub debug_directory_file_offset: Option<usize>,
    pub codeview_rva: usize,
    pub codeview_file_offset: Option<usize>,
    pub codeview_size: usize,
}


/// Explains why main-module PDB collection could not complete.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PdbInfoCollectionError
{
    IncompleteMainModuleSnapshot
    {
        rva: usize, size: usize
    },
}


/// Owns every source-path occurrence stored in the DBI Sources substream.
#[allow(dead_code)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DbiSourcePaths
{
    pub paths: Vec<Box<str>>,
}


/// Explains why DBI source-path collection could not complete.
#[allow(dead_code)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DbiSourcePathCollectionError
{
    PdbOpen
    {
        message: Box<str>,
    },
    SourcesRead
    {
        message: Box<str>,
    },
    InvalidSourcePath
    {
        source_index: usize,
    },
    InvalidSourcePathEncoding
    {
        source_index: usize,
    },
}


/// Collects PDB metadata from an already validated main-module snapshot.
/// `snapshot`: the validated mapped-image bytes, PE layout, and unavailable ranges.
///
/// Returns supported CodeView metadata, absence, or the original unavailable-range error.
pub(crate) fn collect_main_module_pdb_info_from_snapshot(snapshot: &ValidatedPeSnapshot) -> Result<Option<PdbInfo>, PdbInfoCollectionError>
{
    collect_pdb_info_from_pe(&snapshot.bytes, &snapshot.pe, Some(snapshot)).map_err(|range| PdbInfoCollectionError::IncompleteMainModuleSnapshot {
        rva: range.rva,
        size: range.size,
    })
}


/// Opens an explicit local PDB and retains every DBI source-path occurrence.
/// `pdb_path`: local PDB path supplied by the caller.
///
/// Returns source paths in DBI order, including repeated paths.
#[allow(dead_code)]
pub(crate) fn collect_dbi_source_paths(pdb_path: &Path) -> Result<DbiSourcePaths, DbiSourcePathCollectionError>
{
    let pdb = Pdb::open(pdb_path).map_err(|error| DbiSourcePathCollectionError::PdbOpen {
        message: error.to_string().into_boxed_str(),
    })?;

    let sources = pdb.sources().map_err(|error| DbiSourcePathCollectionError::SourcesRead {
        message: error.to_string().into_boxed_str(),
    })?;

    let expected_path_count = sources.file_name_offsets().len();

    let mut paths = Vec::with_capacity(expected_path_count);

    for (source_index, (_, source_path)) in sources.iter_sources().enumerate()
    {
        let source_path = std::str::from_utf8(source_path.as_ref()).map_err(|_| DbiSourcePathCollectionError::InvalidSourcePathEncoding {
            source_index,
        })?;

        paths.push(source_path.into());
    }

    if paths.len() != expected_path_count
    {
        return Err(DbiSourcePathCollectionError::InvalidSourcePath { source_index: paths.len()});
    }

    Ok(DbiSourcePaths {paths})
}


/// Collects PDB metadata from a PE image that has already passed strict validation.
/// `module_bytes`: mapped PE bytes indexed by RVA.
/// `pe`: copied validated headers and sections for `module_bytes`.
/// `snapshot`: process snapshot whose discarded ranges must remain distinguishable.
///
/// Returns CodeView metadata, absence, or the first unavailable required range.
fn collect_pdb_info_from_pe(module_bytes: &[u8], pe: &validate_pe::PeImage, snapshot: Option<&validate_pe::ValidatedPeSnapshot>) -> Result<Option<PdbInfo>, validate_pe::UnavailablePeRange>
{
    let debug_directory = match validate_pe::get_data_directory(pe, IMAGE_DIRECTORY_ENTRY_DEBUG as usize)
    {
        Some(value) => value,
        None => return Ok(None),
    };

    let debug_directory_rva = debug_directory.VirtualAddress as usize;
    let debug_directory_size = debug_directory.Size as usize;

    if debug_directory_rva == 0 || debug_directory_size == 0
    {
        return Ok(None);
    }

    if snapshot.is_some_and(|value| !validate_pe::is_snapshot_range_available(value, debug_directory_rva, debug_directory_size))
    {
        report_error(format_args!("process PDB debug-directory bytes are unavailable"));

        return Err(validate_pe::UnavailablePeRange {rva: debug_directory_rva, size: debug_directory_size});
    }

    let debug_directory_end = match debug_directory_rva.checked_add(debug_directory_size)
    {
        Some(value) => value,
        None => return Ok(None),
    };

    if module_bytes.get(debug_directory_rva..debug_directory_end).is_none()
    {
        return Ok(None);
    }

    let entry_size = size_of::<IMAGE_DEBUG_DIRECTORY>();
    let entry_count = debug_directory_size / entry_size;

    for entry_index in 0..entry_count
    {
        let entry_rva = match entry_index.checked_mul(entry_size).and_then(|offset| debug_directory_rva.checked_add(offset))
        {
            Some(value) => value,
            None => continue,
        };

        let entry = match read_value::<IMAGE_DEBUG_DIRECTORY>(module_bytes, entry_rva)
        {
            Some(value) => value,
            None => continue,
        };

        if entry.Type != IMAGE_DEBUG_TYPE_CODEVIEW || entry.SizeOfData == 0 || entry.AddressOfRawData == 0
        {
            continue;
        }

        let codeview_rva = entry.AddressOfRawData as usize;
        let codeview_size = entry.SizeOfData as usize;

        if snapshot.is_some_and(|value| !validate_pe::is_snapshot_range_available(value, codeview_rva, codeview_size))
        {
            report_error(format_args!("process PDB CodeView bytes are unavailable"));
            return Err(validate_pe::UnavailablePeRange {
                rva: codeview_rva,
                size: codeview_size,
            });
        }

        let codeview_end = match codeview_rva.checked_add(codeview_size)
        {
            Some(value) => value,
            None => continue,
        };

        let codeview_data = match module_bytes.get(codeview_rva..codeview_end)
        {
            Some(value) => value,
            None => continue,
        };

        let codeview_signature = match codeview_data.get(..CODEVIEW_SIGNATURE_SIZE)
        {
            Some(value) => value,
            None => continue,
        };

        let pdb_record = if codeview_signature == b"RSDS"
        {
            match (read_guid(codeview_data, RSDS_GUID_OFFSET), read_u32(codeview_data, RSDS_AGE_OFFSET), read_pdb_path(codeview_data, RSDS_PATH_OFFSET))
            {
                (Some(guid), Some(age), Some(pdb_path)) => Some((PdbCodeViewFormat::Rsds, Some(guid), None, age, pdb_path)),
                _ => None,
            }
        }
        else if codeview_signature == b"NB10"
        {
            match (read_u32(codeview_data, NB10_SIGNATURE_OFFSET), read_u32(codeview_data, NB10_AGE_OFFSET), read_pdb_path(codeview_data, NB10_PATH_OFFSET))
            {
                (Some(signature), Some(age), Some(pdb_path)) => Some((PdbCodeViewFormat::Nb10, None, Some(signature), age, pdb_path)),
                _ => None,
            }
        }
        else
        {
            continue;
        };

        let (format, guid, signature, age, pdb_path) = match pdb_record
        {
            Some(value) => value,
            None => continue,
        };

        return Ok(Some(PdbInfo {
            format,
            path: build_path_info(pdb_path),
            guid,
            signature,
            age,
            debug_directory_rva: entry_rva,
            debug_directory_file_offset: validate_pe::get_file_offset_from_pe(pe, entry_rva),
            codeview_rva,
            codeview_file_offset: validate_pe::get_file_offset_from_pe(pe, codeview_rva).or_else(|| {
                if entry.PointerToRawData == 0
                {
                    None
                }
                else
                {
                    Some(entry.PointerToRawData as usize)
                }
            }),
            codeview_size,
        }));
    }

    Ok(None)
}
