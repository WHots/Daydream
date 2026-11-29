use crate::core::file_ops::pe::validate::ValidatedPeFile;

/// Maps an RVA to its raw file offset and containing raw-region end.
/// `file`: the validated PE file whose headers and sections back the mapping.
/// `rva`: the relative virtual address to resolve against the raw bytes.
///
/// Returns the raw file offset and the exclusive end of its mapped region.
pub fn rva_to_file_range(file: &ValidatedPeFile, rva: usize) -> Option<(usize, usize)>
{
    if rva < file.size_of_headers && rva < file.bytes.len()
    {
        return Some((rva, file.size_of_headers.min(file.bytes.len())));
    }

    for section in file.sections.iter()
    {
        let virtual_span = section.virtual_size.max(section.raw_size);
        let virtual_end = match section.virtual_address.checked_add(virtual_span)
        {
            Some(value) => value,
            None => continue,
        };

        if rva < section.virtual_address || rva >= virtual_end
        {
            continue;
        }

        let section_delta = match rva.checked_sub(section.virtual_address)
        {
            Some(value) if value < section.raw_size => value,
            _ => continue,
        };
        let file_offset = section.raw_offset.checked_add(section_delta)?;
        let mapped_end = section.raw_offset.checked_add(section.raw_size)?;

        if file_offset < mapped_end && mapped_end <= file.bytes.len()
        {
            return Some((file_offset, mapped_end));
        }
    }

    None
}


/// Maps a raw PE file offset back to its section-aware RVA.
pub(crate) fn file_offset_to_rva(file: &ValidatedPeFile, file_offset: usize) -> Option<usize>
{
    if file_offset < file.size_of_headers
    {
        return Some(file_offset);
    }

    for section in file.sections.iter()
    {
        let section_end = section.raw_offset.checked_add(section.raw_size)?;

        if file_offset < section.raw_offset || file_offset >= section_end
        {
            continue;
        }

        let section_offset = file_offset.checked_sub(section.raw_offset)?;
        let rva = section.virtual_address.checked_add(section_offset)?;

        return (rva < file.size_of_image).then_some(rva);
    }

    None
}
