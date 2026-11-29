use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::core::internal::error_handles::report_error;
use crate::core::shared::output::{get_validated_file_stem, validate_sha256_digest};

/// Contains the fixed output locations created for one raw-file triage scan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileTriageLayout
{
    pub root: PathBuf,
    pub pe: PathBuf,
    pub imports: PathBuf,
    pub peb: PathBuf,
    pub scanning: PathBuf,
}


/// Recreates one file-triage output tree under Daydream's current working directory.
/// `target_file`: the scanned file whose extension-free name prefixes the root folder.
/// `sha256`: the lowercase or uppercase 64-character SHA-256 digest for the target.
///
/// Returns the recreated root and category paths. An existing scan root is removed
/// before the new `PE`, `Imports`, `PEB`, and `Scanning` directories are created.
pub fn prepare_file_triage_layout(target_file: &Path, sha256: &str) -> io::Result<FileTriageLayout>
{
    let file_stem = get_validated_file_stem(target_file)?;
    validate_sha256_digest(sha256)?;

    let working_directory = std::env::current_dir()?;
    let root = working_directory.join(format!("{}_{}", file_stem, sha256));
    let pe = root.join("PE");
    let imports = root.join("Imports");
    let peb = root.join("PEB");
    let scanning = root.join("Scanning");

    overwrite_existing_path(&root)?;

    fs::create_dir_all(&pe)?;
    fs::create_dir_all(&imports)?;
    fs::create_dir_all(&peb)?;
    fs::create_dir_all(&scanning)?;

    Ok(FileTriageLayout {
        root,
        pe,
        imports,
        peb,
        scanning,
    })
}


/// Removes one existing scan-root file, link, or directory before recreation.
/// `path`: the exact direct-child scan-root path selected by the public layout method.
///
/// Returns success when the path is absent or removed, or the underlying I/O error.
fn overwrite_existing_path(path: &Path) -> io::Result<()>
{
    let metadata = match fs::symlink_metadata(path)
    {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) =>
        {
            report_error(format_args!("failed to inspect existing triage output path {:?}: {}", path, error));
            return Err(error);
        }
    };

    if metadata.file_type().is_dir() && !metadata.file_type().is_symlink()
    {
        fs::remove_dir_all(path)
    }
    else
    {
        fs::remove_file(path)
    }
}
