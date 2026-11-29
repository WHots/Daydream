use core::mem::size_of;

use super::helpers::TebHeader64;

/// Native `THREADINFOCLASS` value selecting `ThreadBasicInformation`.
pub(super) const THREAD_BASIC_INFORMATION_CLASS: i32 = 0;


/// Minimum bytes required to copy the x64 TEB fields through the PEB pointer.
pub(super) const TEB_HEADER64_SIZE: usize = size_of::<TebHeader64>();
