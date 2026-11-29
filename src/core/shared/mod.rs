pub(crate) mod bytes;
pub(crate) mod codeview;
pub(crate) mod digest;
pub(crate) mod output;

use std::ffi::CStr;

/// Identifies an import resource limit that stopped collection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImportLimit
{
    pub kind: &'static str,
    pub maximum: usize,
}


/// Counts one kind of work before the collector performs it.
pub(crate) struct ImportAllowance
{
    limit: ImportLimit,
    remaining: usize,
}

impl ImportAllowance
{
    /// Charges `amount` units or returns the exceeded limit.
    #[inline]
    pub(crate) fn consume(&mut self, amount: usize) -> Result<(), ImportLimit>
    {
        self.remaining = self.remaining.checked_sub(amount).ok_or(self.limit)?;
        Ok(())
    }


    /// Creates an allowance with a stable report label and maximum.
    const fn new(kind: &'static str, maximum: usize) -> Self
    {
        Self {limit: ImportLimit {kind, maximum}, remaining: maximum}
    }
}


/// Independent work and output allowances shared by both import modes.
pub(crate) struct ImportBudget
{
    pub(crate) descriptors: ImportAllowance,
    pub(crate) thunks: ImportAllowance,
    pub(crate) section_checks: ImportAllowance,
    pub(crate) retained_name_bytes: ImportAllowance,
    pub(crate) xref_scan_bytes: ImportAllowance,
    pub(crate) xrefs: ImportAllowance,
    name_scan_bytes: ImportAllowance,
}

impl ImportBudget
{
    /// Searches only the permitted prefix of `bytes` and charges the bytes visited.
    /// Returns the borrowed name, absence of a terminator, or the exceeded limit.
    pub(crate) fn read_name<'a>(&mut self, bytes: &'a [u8]) -> Result<Option<&'a CStr>, ImportLimit>
    {
        const MAX_NAME_LENGTH: usize = 4096;

        let name_window = bytes.len().min(MAX_NAME_LENGTH + 1);
        let scan_length = name_window.min(self.name_scan_bytes.remaining);

        if let Ok(name) = CStr::from_bytes_until_nul(&bytes[..scan_length])
        {
            self.name_scan_bytes.consume(name.to_bytes_with_nul().len())?;
            return Ok(Some(name));
        }

        self.name_scan_bytes.consume(scan_length)?;

        if scan_length < name_window
        {
            return Err(self.name_scan_bytes.limit);
        }

        if bytes.len() > MAX_NAME_LENGTH
        {
            return Err(ImportLimit {kind: "name_length", maximum: MAX_NAME_LENGTH});
        }

        Ok(None)
    }
}

impl Default for ImportBudget
{
    fn default() -> Self
    {
        Self {
            descriptors: ImportAllowance::new("descriptor_count", 4096),
            thunks: ImportAllowance::new("thunk_count", 65_536),
            section_checks: ImportAllowance::new("section_checks", 16 * 1024 * 1024),
            retained_name_bytes: ImportAllowance::new("retained_name_bytes", 8 * 1024 * 1024),
            xref_scan_bytes: ImportAllowance::new("xref_scan_bytes", 512 * 1024 * 1024),
            xrefs: ImportAllowance::new("xref_count", 65_536),
            name_scan_bytes: ImportAllowance::new("name_scan_bytes", 8 * 1024 * 1024),
        }
    }
}


#[cfg(test)]
mod tests
{
    use super::{ImportAllowance, ImportBudget, ImportLimit};

    #[test]
    fn terminated_names_charge_only_visited_bytes()
    {
        let mut budget = ImportBudget::default();
        budget.name_scan_bytes = ImportAllowance::new("name_scan_bytes", 5);

        assert_eq!(budget.read_name(b"A\0suffix").unwrap().unwrap().to_bytes(), b"A");
        assert_eq!(budget.read_name(b"BCD\0"), Err(ImportLimit {kind: "name_scan_bytes", maximum: 5}));
    }


    #[test]
    fn enforces_name_length_before_copying_or_decoding()
    {
        let mut budget = ImportBudget::default();
        let mut bytes = [b'A'; 4097];
        assert_eq!(budget.read_name(&bytes), Err(ImportLimit {kind: "name_length", maximum: 4096}));

        bytes[4096] = 0;
        assert_eq!(budget.read_name(&bytes).unwrap().unwrap().to_bytes().len(), 4096);
    }
}
