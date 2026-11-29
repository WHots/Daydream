use std::fmt;
use std::io;

use windows_sys::Win32::System::Threading::{PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

use super::debuginfo::{collect_main_module_pdb_info_from_snapshot, PdbInfo, PdbInfoCollectionError};
use super::identity::{self, ProcessPeValidationError, ValidatedProcessPe};
use super::imports::{collect_process_imports_from_snapshot, ProcessImportCollection, ProcessImportCollectionError};
use super::threads::{self, ProcessTebCollection, ProcessTebCollectionError};
use super::validate_pe::{self, PeSectionInfo, PeValidationError, UnavailablePeRange};
use crate::core::internal::error_handles::report_error;
use crate::core::file_ops::pe::validate::validate_target_file;
use crate::core::internal::handles::{HandleGuard, HandleGuardError};
use crate::core::shared::digest::get_data_sha256;

/// Access rights required by the process-memory collectors.
const PROCESS_MEMORY_INSPECTION_ACCESS: u32 = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;

/// Owns every retained structured result produced by one process-memory triage scan.
#[derive(Debug)]
pub struct ProcessTriageCollection
{
    pub validated_process: ValidatedProcessPe,
    pub backing_file_sha256: Option<Box<str>>,
    pub output_identity_sha256: Box<str>,
    pub granted_access: u32,
    pub entry_point_file_offset: Option<usize>,
    pub unavailable_image_ranges: Vec<UnavailablePeRange>,
    pub sections: Vec<PeSectionInfo>,
    pub pdb: Result<Option<PdbInfo>, PdbInfoCollectionError>,
    pub imports: Result<ProcessImportCollection, ProcessImportCollectionError>,
    pub tebs: Result<ProcessTebCollection, ProcessTebCollectionError>,
}


/// Explains why a complete process scan could not be opened, validated, or read.
#[derive(Debug)]
pub enum ProcessCollectionError
{
    HandleFailed(HandleGuardError),
    ProcessIdentityMismatch
    {
        expected_process_id: u32,
        actual_process_id: u32,
    },
    ProcessValidationFailed(ProcessPeValidationError),
    MainImageReadFailed(PeValidationError),
    OutputIdentityHashFailed(io::Error),
}


/// Validates one process and collects triage data from one mapped-image snapshot.
/// `process_id`: the target process identifier.
/// `progress`: receives the current phase and overall percentage.
///
/// Returns owned results with typed PDB, import, and TEB outcomes.
pub(crate) fn collect_process_triage(process_id: u32, progress: &mut impl FnMut(&'static str, usize)) -> Result<ProcessTriageCollection, ProcessCollectionError>
{
    progress("Opening process", 0);

    let process = HandleGuard::open_process(process_id, PROCESS_MEMORY_INSPECTION_ACCESS).map_err(ProcessCollectionError::HandleFailed)?;
    progress("Checking process access", 3);

    progress("Validating process", 5);


    // This is basically validating the correct process will be processed, and that the PEB an stuff is ready to go.
    let validated_process = identity::validate_process_peb(process.as_raw()).map_err(ProcessCollectionError::ProcessValidationFailed)?;

    if validated_process.process_id != process_id
    {
        return Err(ProcessCollectionError::ProcessIdentityMismatch {
            expected_process_id: process_id,
            actual_process_id: validated_process.process_id,
        });
    }

    progress("Hashing backing image", 8);

    let backing_file_sha256 = match validate_target_file(&validated_process.image_path)
    {
        Ok(file) => match get_data_sha256(&file.bytes)
        {
            Ok(value) => Some(value.into_boxed_str()),
            Err(error) =>
            {
                report_error(format_args!("backing executable hash is unavailable: {error}"));
                None
            }
        },
        Err(error) =>
        {
            report_error(format_args!("backing executable hash is unavailable: {error}"));
            None
        }
    };

    progress("Reading main image", 10);

    let snapshot = validate_pe::read_validated_image(process.as_raw(), &validated_process.image).map_err(ProcessCollectionError::MainImageReadFailed)?;
    let output_identity_sha256 = match backing_file_sha256.as_deref()
    {
        Some(value) => Box::<str>::from(value),
        None => get_data_sha256(&snapshot.bytes).map_err(ProcessCollectionError::OutputIdentityHashFailed)?.into_boxed_str(),
    };
    progress("Collecting PE metadata", 15);

    let sections = validate_pe::collect_sections_from_pe(&snapshot.pe);
    let entry_point_file_offset = validate_pe::get_file_offset_from_pe(&snapshot.pe, validated_process.image.entry_point_rva);

    progress("Collecting PDB metadata", 20);

    let pdb = collect_main_module_pdb_info_from_snapshot(&snapshot);

    progress("Scanning imports and IAT", 20);

    let imports = collect_process_imports_from_snapshot(&validated_process, &snapshot, &mut |completed, total| {
        progress("Scanning imports and IAT", phase_percentage(20, 85, completed, total));
    });

    progress("Collecting thread TEBs", 85);

    let tebs = threads::collect_process_tebs(process.as_raw(), &mut |completed, total| {
        progress("Collecting thread TEBs", phase_percentage(85, 97, completed, total));
    });

    progress("Collecting thread TEBs", 97);

    Ok(ProcessTriageCollection {
        validated_process,
        backing_file_sha256,
        output_identity_sha256,
        granted_access: process.granted_access(),
        entry_point_file_offset,
        unavailable_image_ranges: snapshot.unavailable_ranges,
        sections,
        pdb,
        imports,
        tebs,
    })
}


impl fmt::Display for ProcessCollectionError
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self
        {
            Self::HandleFailed(error) => write!(formatter, "process handle validation failed: {}", error),
            Self::ProcessIdentityMismatch {
                expected_process_id,
                actual_process_id,
            } => write!(formatter, "process handle resolved to process {} instead of {}", actual_process_id, expected_process_id),
            Self::ProcessValidationFailed(error) => write!(formatter, "process PEB/PE validation failed: {:?}", error),
            Self::MainImageReadFailed(error) => write!(formatter, "validated main-image snapshot failed: {:?}", error),
            Self::OutputIdentityHashFailed(error) => write!(formatter, "process output identity could not be hashed: {}", error),
        }
    }
}

impl std::error::Error for ProcessCollectionError
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)>
    {
        match self
        {
            Self::HandleFailed(error) => Some(error),
            Self::OutputIdentityHashFailed(error) => Some(error),
            _ => None,
        }
    }
}


/// Maps completed collector work into one inclusive overall progress range.
/// `phase_start`: the overall percentage where the phase begins.
/// `phase_end`: the overall percentage where the phase completes.
/// `completed`: the collector work completed so far.
/// `total`: the collector's total work.
///
/// Returns the clamped overall percentage for the current phase.
fn phase_percentage(phase_start: usize, phase_end: usize, completed: usize, total: usize) -> usize
{
    if total == 0
    {
        return phase_end.min(100);
    }

    let phase_start = phase_start.min(100);
    let phase_end = phase_end.max(phase_start).min(100);
    let completed = completed.min(total);
    let span = phase_end - phase_start;
    let scaled = (completed as u128 * span as u128 / total as u128) as usize;

    phase_start + scaled
}
