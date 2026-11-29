/// Reads a little-endian `u16` from an exact byte offset.
/// `bytes`: the source slice to read from.
/// `offset`: the exact byte offset where the value begins.
///
/// Returns the decoded value when the slice fully contains it.
pub(crate) fn read_u16(bytes: &[u8], offset: usize) -> Option<u16>
{
    let value = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;

    Some(u16::from_le_bytes(value))
}


/// Reads a little-endian `u32` from an exact byte offset.
/// `bytes`: the source slice to read from.
/// `offset`: the exact byte offset where the value begins.
///
/// Returns the decoded value when the slice fully contains it.
pub(crate) fn read_u32(bytes: &[u8], offset: usize) -> Option<u32>
{
    let value = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;

    Some(u32::from_le_bytes(value))
}


/// Reads a little-endian `u64` from an exact byte offset.
/// `bytes`: the source slice to read from.
/// `offset`: the exact byte offset where the value begins.
///
/// Returns the decoded value when the slice fully contains it.
pub(crate) fn read_u64(bytes: &[u8], offset: usize) -> Option<u64>
{
    let value = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;

    Some(u64::from_le_bytes(value))
}
