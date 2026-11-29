use std::collections::HashSet;

use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_SCN_MEM_EXECUTE;

use crate::core::process_ops::validate_pe;
use crate::core::shared::{ImportBudget, ImportLimit};

use super::parsing::require_snapshot_range;
use super::super::constants::xrefs::IAT_PROGRESS_BYTE_INTERVAL;
use super::super::{PeIatXref, PeIatXrefKind, ProcessImportCollectionError};

/// Scans executable sections once for every selected IAT target.
/// `snapshot`: the validated mapped image, section layout, and discarded ranges.
/// `targets`: unique IAT slot RVAs retained as references.
/// `progress`: callback receiving completed and total executable bytes.
///
/// Returns ordered xrefs, an unavailable code range, or the exceeded import limit.
pub(in crate::core::process_ops::imports) fn collect_iat_xrefs_for_targets(snapshot: &validate_pe::ValidatedPeSnapshot, targets: &HashSet<usize>, progress: &mut impl FnMut(usize, usize), budget: &mut ImportBudget) -> Result<Vec<PeIatXref>, ProcessImportCollectionError>
{
    if targets.is_empty()
    {
        progress(0, 0);
        return Ok(Vec::new());
    }

    let pe_data = &snapshot.bytes;
    let pe = &snapshot.pe;
    let total_bytes = pe.sections.iter().filter(|section| section.Characteristics & IMAGE_SCN_MEM_EXECUTE != 0).try_fold(0usize, |total, section| {
        let section_start = section.VirtualAddress as usize;
        let section_size = validate_pe::get_mapped_section_size(section);
        let section_end = section_start.saturating_add(section_size).min(pe_data.len());
        let section_bytes = section_end.saturating_sub(section_start);

        require_snapshot_range(snapshot, section_start, section_bytes)?;

        Ok::<_, ProcessImportCollectionError>(total.saturating_add(section_bytes))
    })?;
    budget.xref_scan_bytes.consume(total_bytes)?;

    let mut xrefs = Vec::new();
    let mut completed_bytes = 0usize;

    progress(0, total_bytes);

    for section in &pe.sections
    {
        if section.Characteristics & IMAGE_SCN_MEM_EXECUTE == 0
        {
            continue;
        }

        let section_start = section.VirtualAddress as usize;
        let section_size = validate_pe::get_mapped_section_size(section);

        let section_end = match section_start.checked_add(section_size)
        {
            Some(value) => value.min(pe_data.len()),
            None => continue,
        };
        let section_bytes = section_end.saturating_sub(section_start);

        let raw_location = (section.PointerToRawData as usize, section.SizeOfRawData as usize);
        collect_iat_xrefs_in_range(pe_data, section_start, section_end, raw_location, targets, &mut xrefs, completed_bytes, total_bytes, progress, budget)?;

        completed_bytes = completed_bytes.saturating_add(section_bytes);
        progress(completed_bytes, total_bytes);
    }

    Ok(xrefs)
}


/// Scans one executable image range for direct RIP-relative IAT references.
/// `pe_data`: loaded PE image bytes containing the executable range.
/// `raw_location`: the current section's raw-file offset and raw size.
/// `section_start`: inclusive RVA where scanning begins.
/// `section_end`: exclusive RVA where scanning stops.
/// `targets`: IAT RVAs retained as references.
/// `xrefs`: destination vector receiving matched references.
/// `completed_before_section`: executable bytes completed before this section.
/// `total_bytes`: total executable bytes scheduled for scanning.
/// `progress`: callback receiving completed and total executable bytes.
///
/// Returns unit after appending all references or the exceeded match limit.
fn collect_iat_xrefs_in_range(pe_data: &[u8], section_start: usize, section_end: usize, raw_location: (usize, usize), targets: &HashSet<usize>, xrefs: &mut Vec<PeIatXref>, completed_before_section: usize, total_bytes: usize, progress: &mut impl FnMut(usize, usize), budget: &mut ImportBudget) -> Result<(), ImportLimit>
{
    let mut opcode_rva = section_start;
    let mut next_progress_rva = section_start;

    while opcode_rva.checked_add(6).is_some_and(|instruction_end| instruction_end <= section_end)
    {
        if opcode_rva >= next_progress_rva
        {
            progress(completed_before_section.saturating_add(opcode_rva - section_start), total_bytes);
            next_progress_rva = opcode_rva.saturating_add(IAT_PROGRESS_BYTE_INTERVAL);
        }

        if pe_data[opcode_rva] != 0xFF
        {
            opcode_rva += 1;
            continue;
        }

        let kind = match pe_data[opcode_rva + 1]
        {
            0x15 => PeIatXrefKind::Call,
            0x25 => PeIatXrefKind::Jump,
            _ =>
            {
                opcode_rva += 1;
                continue;
            }
        };

        let displacement = i32::from_le_bytes([pe_data[opcode_rva + 2], pe_data[opcode_rva + 3], pe_data[opcode_rva + 4], pe_data[opcode_rva + 5]]);
        let next_instruction_rva = opcode_rva + 6;

        let iat_rva = match next_instruction_rva.checked_add_signed(displacement as isize)
        {
            Some(value) => value,
            None =>
            {
                opcode_rva += 6;
                continue;
            }
        };

        if targets.contains(&iat_rva)
        {
            budget.xrefs.consume(1)?;
            let instruction_rva = if opcode_rva > section_start && matches!(pe_data[opcode_rva - 1], 0x40..=0x4F) { opcode_rva - 1 } else { opcode_rva };
            let delta = instruction_rva - section_start;
            let file_offset = if delta < raw_location.1 { raw_location.0.checked_add(delta) } else { None };

            xrefs.push(PeIatXref {
                iat_rva,
                instruction_rva,
                file_offset,
                kind,
            });
        }

        opcode_rva += 6;
    }

    Ok(())
}


#[cfg(test)]
mod tests
{
    use super::{collect_iat_xrefs_in_range, HashSet, ImportBudget};

    #[test]
    fn computes_offsets_from_the_current_section_and_caps_retained_xrefs()
    {
        let bytes = [0xff, 0x15, 0x0a, 0, 0, 0, 0xff, 0x15, 0x04, 0, 0, 0];
        let targets = HashSet::from([16]);
        let mut xrefs = Vec::new();
        let mut budget = ImportBudget::default();
        collect_iat_xrefs_in_range(&bytes, 0, bytes.len(), (0x200, 6), &targets, &mut xrefs, 0, bytes.len(), &mut |_, _| {}, &mut budget).unwrap();

        assert_eq!(xrefs.len(), 2);
        assert_eq!(xrefs[0].file_offset, Some(0x200));
        assert_eq!(xrefs[1].file_offset, None);

        xrefs.clear();
        let mut budget = ImportBudget::default();
        budget.xrefs.consume(65_535).unwrap();
        let limit = collect_iat_xrefs_in_range(&bytes, 0, bytes.len(), (0x200, 6), &targets, &mut xrefs, 0, bytes.len(), &mut |_, _| {}, &mut budget).unwrap_err();
        assert_eq!(limit.kind, "xref_count");
        assert_eq!(xrefs.len(), 1);
    }
}
