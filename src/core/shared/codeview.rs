use super::bytes::{read_u16, read_u32};

/// Stores a CodeView RSDS GUID in display-ready PE/PDB byte order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PdbGuid
{
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}


/// Reads a CodeView GUID in PE/PDB field order.
pub(crate) fn read_guid(data: &[u8], offset: usize) -> Option<PdbGuid>
{
    let data4_offset = offset.checked_add(8)?;
    let data4_end = data4_offset.checked_add(8)?;

    Some(PdbGuid {
        data1: read_u32(data, offset)?,
        data2: read_u16(data, offset.checked_add(4)?)?,
        data3: read_u16(data, offset.checked_add(6)?)?,
        data4: data.get(data4_offset..data4_end)?.try_into().ok()?,
    })
}
