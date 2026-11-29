use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::core::internal::error_handles::report_error;

/// Extracts a non-empty, extension-free name that is safe for a direct-child output path.
/// `file_path`: the source path whose final file stem should identify an output root.
///
/// Returns the lossy Unicode file stem, or an invalid-input error.
pub fn get_validated_file_stem(file_path: &Path) -> io::Result<String>
{
    let file_stem = match file_path.file_stem()
    {
        Some(value) if !value.is_empty() => value.to_string_lossy().into_owned(),
        _ =>
        {
            report_error(format_args!("failed to derive a safe file stem for an output directory"));
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "file path has no usable file stem"));
        }
    };

    if file_stem == "." || file_stem == ".."
    {
        report_error(format_args!("refusing unsafe output file stem {:?}", file_stem));
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "file stem is unsafe"));
    }

    Ok(file_stem)
}


/// Validates a SHA-256 digest before it is used as an output-path component.
/// `sha256`: the digest required to contain exactly 64 hexadecimal characters.
///
/// Returns success for a valid digest, or an invalid-input error.
pub fn validate_sha256_digest(sha256: &str) -> io::Result<()>
{
    if sha256.len() != 64 || !sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        report_error(format_args!("refusing invalid SHA-256 value for an output directory"));
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "SHA-256 must contain exactly 64 hexadecimal characters"));
    }

    Ok(())
}


/// Serializes and overwrites one pretty-formatted JSON file inside an output directory.
/// `directory`: the already-selected scan root or category directory.
/// `file_name`: one local file-name component with no traversal or subdirectories.
/// `value`: the structured JSON value to serialize.
///
/// Returns the path written on success, or an I/O error for invalid names,
/// serialization failures, directory creation failures, or file writes.
pub fn write_json_file(directory: &Path, file_name: &str, value: &Value) -> io::Result<PathBuf>
{
    validate_file_name(file_name)?;

    let output_path = directory.join(file_name);
    fs::create_dir_all(directory)?;

    let output_file = File::create(&output_path)?;
    let mut writer = BufWriter::new(output_file);

    serde_json::to_writer_pretty(&mut writer, value).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    writer.flush()?;

    Ok(output_path)
}


/// Rejects empty, absolute, nested, and traversal-based JSON output names.
/// `file_name`: the local output name required to contain one normal path component.
///
/// Returns success for a safe name, or an invalid-input error.
fn validate_file_name(file_name: &str) -> io::Result<()>
{
    let path = Path::new(file_name);
    let mut components = path.components();
    let valid = matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none();

    if !valid
    {
        report_error(format_args!("refusing unsafe triage output file name {:?}", file_name));
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "output file name must be one normal path component"));
    }

    Ok(())
}
