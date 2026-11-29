use core::mem::size_of;
use std::ffi::CStr;
use std::path::Path;

use super::data::PdbPathInfo;

/// Reads a plain C-compatible value from a possibly unaligned byte offset.
/// `bytes`: the source byte buffer.
/// `offset`: the byte offset where the value begins.
///
/// Returns the copied value when the range is present.
pub(super) fn read_value<T: Copy>(bytes: &[u8], offset: usize) -> Option<T>
{
    let value_end = offset.checked_add(size_of::<T>())?;
    let value_bytes = bytes.get(offset..value_end)?;

    // SAFETY NOTE - the range check guarantees a complete copied `T`, and `read_unaligned` permits byte-aligned PE fields.
    Some(unsafe { std::ptr::read_unaligned(value_bytes.as_ptr() as *const T) })
}


/// Reads a NUL-terminated PDB path string from CodeView bytes.
/// `bytes`: the CodeView record bytes.
/// `offset`: the byte offset where the string begins.
///
/// Returns a lossy UTF-8 path string when a non-empty NUL-terminated value exists.
pub(super) fn read_pdb_path(bytes: &[u8], offset: usize) -> Option<Box<str>>
{
    let bytes = bytes.get(offset..)?;
    let path = CStr::from_bytes_until_nul(bytes).ok()?.to_string_lossy();

    if path.is_empty()
    {
        return None;
    }

    Some(path.into_owned().into_boxed_str())
}


/// Extracts file-system parts from a PDB path string.
/// `full_path`: the PDB path extracted from CodeView data.
///
/// Returns the path split into reusable analyst-facing fields.
pub(super) fn build_path_info(full_path: Box<str>) -> PdbPathInfo
{
    let path = Path::new(full_path.as_ref());

    let directory = path.parent().map(|value| value.to_string_lossy().into_owned().into_boxed_str()).filter(|value| !value.is_empty());
    let file_name = path.file_name().map(|value| value.to_string_lossy().into_owned().into_boxed_str()).filter(|value| !value.is_empty());
    let file_stem = path.file_stem().map(|value| value.to_string_lossy().into_owned().into_boxed_str()).filter(|value| !value.is_empty());
    let extension = path.extension().map(|value| value.to_string_lossy().into_owned().into_boxed_str()).filter(|value| !value.is_empty());

    let exists_on_disk = path.is_file();

    PdbPathInfo { full_path, directory, file_name, file_stem, extension, exists_on_disk }
}
