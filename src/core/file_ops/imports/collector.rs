use std::collections::HashSet;

use super::parsing::collect_imports;
use super::types::FileImportCollection;
use super::xrefs::collect_iat_xrefs;
use crate::core::file_ops::pe::validate::ValidatedPeFile;
use crate::core::internal::error_handles::report_error;
use crate::core::shared::ImportBudget;

/// Collects imports and their supported x64 IAT call or jump references from a raw PE file.
/// `file`: the validated EXE or DLL whose import directory and executable sections should be read.
///
/// Returns recovered imports, supported xrefs, and any partial-result information.
pub fn collect_file_api_imports(file: &ValidatedPeFile) -> FileImportCollection
{
    let mut budget = ImportBudget::default();
    let mut collection = FileImportCollection::default();
    collection.limit = collect_imports(file, &mut budget, &mut collection).err();

    if collection.limit.is_none() && !collection.imports.is_empty()
    {
        let iat_rvas: HashSet<usize> = collection.imports.iter().map(|api_import| api_import.iat_rva).collect();

        match collect_iat_xrefs(file, &iat_rvas, &mut budget)
        {
            Ok(mut xrefs_by_iat) =>
            {
                for api_import in &mut collection.imports
                {
                    api_import.xrefs = xrefs_by_iat.remove(&api_import.iat_rva).unwrap_or_default();
                }
            }
            Err(limit) => collection.limit = Some(limit),
        }
    }

    if let Some(limit) = collection.limit
    {
        report_error(format_args!("raw import collection reached its {} limit of {} ({} malformed records skipped)", limit.kind, limit.maximum, collection.skipped_records));
    }
    else if collection.skipped_records != 0
    {
        report_error(format_args!("raw import collection skipped {} malformed records", collection.skipped_records));
    }

    collection
}
