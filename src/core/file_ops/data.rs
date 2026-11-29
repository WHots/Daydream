use std::io;

use super::imports::{collect_file_api_imports, FileImportCollection};
use super::pdb::{collect_file_debug_directory, FileDebugEntry};
use super::pe::sections::{collect_file_sections, PeSectionInfo};
use super::pe::validate::ValidatedPeFile;
use super::signatures::{scan_file_signatures, FileSignatureHit};
use super::strings::{collect_file_strings, FileString};
use crate::core::shared::digest::{get_data_entropy, get_data_sha256};

/// Retains the validated input and the results of one raw-file triage scan.
#[derive(Debug)]
pub(crate) struct FileTriageCollection<'a>
{
    pub file: &'a ValidatedPeFile,
    pub sha256: String,
    pub entropy: f64,
    pub minimum_string_chars: usize,
    pub sections: Vec<PeSectionInfo>,
    pub imports: FileImportCollection,
    pub debug_entries: Vec<FileDebugEntry<'a>>,
    pub signature_hits: Vec<FileSignatureHit>,
    pub strings: Vec<FileString>,
}


/// Runs every raw-file collector against the same validated bytes.
/// `file`: the validated input that also backs borrowed debug payloads.
/// `minimum_string_chars`: the threshold for retained decoded strings.
///
/// Returns the combined results, or the error from hashing the input bytes.
pub(crate) fn collect_file_triage(file: &ValidatedPeFile, minimum_string_chars: usize) -> io::Result<FileTriageCollection<'_>>
{
    Ok(FileTriageCollection {
        file,
        sha256: get_data_sha256(&file.bytes)?,
        entropy: get_data_entropy(&file.bytes),
        minimum_string_chars,
        sections: collect_file_sections(file),
        imports: collect_file_api_imports(file),
        debug_entries: collect_file_debug_directory(file),
        signature_hits: scan_file_signatures(file),
        strings: collect_file_strings(file, minimum_string_chars),
    })
}
