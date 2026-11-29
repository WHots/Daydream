/// Maximum section count accepted by the Windows image loader.
pub(super) const WINDOWS_IMAGE_SECTION_LIMIT: usize = 96;

/// Maximum mapped size accepted for one PE32+ image.
pub(super) const MAXIMUM_IMAGE_SIZE: usize = 0x8000_0000;

/// Required alignment of the PE signature and COFF header.
pub(super) const PE_HEADER_ALIGNMENT: usize = 8;

/// Minimum standard raw-file alignment for page-aligned images.
pub(super) const MIN_FILE_ALIGNMENT: usize = 0x200;

/// Maximum PE raw-file alignment accepted by the format.
pub(super) const MAX_FILE_ALIGNMENT: usize = 0x1_0000;

/// x64 page size used by the PE low-alignment rule.
pub(super) const IMAGE_PAGE_SIZE: usize = 0x1000;

/// Required alignment of the preferred PE image base.
pub(super) const IMAGE_BASE_ALIGNMENT: u64 = 0x1_0000;

/// Final PE data-directory slot reserved by the format.
pub(super) const RESERVED_DATA_DIRECTORY_INDEX: usize = 15;
