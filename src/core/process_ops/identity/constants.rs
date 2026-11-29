/// Native `PROCESSINFOCLASS` value selecting `ProcessBasicInformation`.
pub(super) const PROCESS_BASIC_INFORMATION_CLASS: i32 = 0;


/// Maximum attempts used for transient `ERROR_BAD_LENGTH` module-snapshot failures.
pub(super) const TOOLHELP_SNAPSHOT_RETRY_LIMIT: usize = 4;


/// Mask containing the base page-protection value without protection modifiers.
pub(super) const PAGE_BASE_PROTECTION_MASK: u32 = 0xFF;
