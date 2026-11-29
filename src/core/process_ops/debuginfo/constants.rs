/// Byte length of a CodeView record signature.
pub(super) const CODEVIEW_SIGNATURE_SIZE: usize = 4;


/// Byte offset of the GUID in an RSDS CodeView record.
pub(super) const RSDS_GUID_OFFSET: usize = 4;


/// Byte offset of the age in an RSDS CodeView record.
pub(super) const RSDS_AGE_OFFSET: usize = 20;


/// Byte offset of the PDB path in an RSDS CodeView record.
pub(super) const RSDS_PATH_OFFSET: usize = 24;


/// Byte offset of the signature in an NB10 CodeView record.
pub(super) const NB10_SIGNATURE_OFFSET: usize = 8;


/// Byte offset of the age in an NB10 CodeView record.
pub(super) const NB10_AGE_OFFSET: usize = 12;


/// Byte offset of the PDB path in an NB10 CodeView record.
pub(super) const NB10_PATH_OFFSET: usize = 16;
