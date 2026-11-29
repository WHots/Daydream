use std::error::Error;
use std::fmt;
use std::io::{self, Write};

use windows_sys::Win32::Foundation::{GetLastError, RtlNtStatusToDosError, ERROR_MR_MID_NOT_FOUND, NTSTATUS};

/// Retains the original Win32 error code for retries, reporting, and Rust I/O errors.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Win32Error(u32);

impl Win32Error
{
    /// Captures the calling thread's Win32 error immediately after an API failure.
    #[inline]
    pub(crate) fn last() -> Self
    {
        // SAFETY NOTE - GetLastError only reads the calling thread's last-error code.
        Self(unsafe { GetLastError() })
    }


    /// Returns the original Win32 error code.
    pub(crate) const fn code(self) -> u32
    {
        self.0
    }
}

impl From<Win32Error> for io::Error
{
    fn from(error: Win32Error) -> Self
    {
        Self::from_raw_os_error(error.code() as i32)
    }
}

impl fmt::Display for Win32Error
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        write!(formatter, "Win32 0x{:08X} ({})", self.code(), io::Error::from(*self))
    }
}

impl fmt::Debug for Win32Error
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        fmt::Display::fmt(self, formatter)
    }
}

impl Error for Win32Error {}


/// Retains an NT warning or error and the native operation that returned it.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct NtStatusError
{
    code: NTSTATUS,
    operation: &'static str,
}

impl NtStatusError
{
    /// Applies NT_SUCCESS to the raw `code` from `operation`.
    /// Returns `Ok(())` for success and informational statuses, or the original failure.
    #[inline]
    pub(crate) fn check(code: NTSTATUS, operation: &'static str) -> Result<(), Self>
    {
        if code >= 0
        {
            return Ok(());
        }

        Err(Self {code, operation})
    }


    /// Returns the original signed NTSTATUS value.
    pub(crate) const fn code(self) -> NTSTATUS
    {
        self.code
    }


    /// Returns the severity encoded by the two high bits of this failure status.
    pub(crate) const fn severity(self) -> &'static str
    {
        if self.code as u32 >> 30 == 2
        {
            "warning"
        }
        else
        {
            "error"
        }
    }


    /// Returns a translated Windows system error when the OS has a mapping.
    pub(crate) fn win32_error(self) -> Option<Win32Error>
    {
        // SAFETY NOTE - RtlNtStatusToDosError takes an NTSTATUS by value and accepts unmapped codes.
        let code = unsafe { RtlNtStatusToDosError(self.code) };

        if code == ERROR_MR_MID_NOT_FOUND || code == self.code as u32
        {
            return None;
        }

        Some(Win32Error(code))
    }
}

impl From<NtStatusError> for io::Error
{
    fn from(error: NtStatusError) -> Self
    {
        let kind = error.win32_error().map_or(io::ErrorKind::Other, |mapped| io::Error::from(mapped).kind());

        Self::new(kind, error)
    }
}

impl fmt::Display for NtStatusError
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        write!(formatter, "{} returned NTSTATUS {} 0x{:08X}", self.operation, self.severity(), self.code as u32)?;

        if let Some(error) = self.win32_error()
        {
            write!(formatter, " ({error})")?;
        }

        Ok(())
    }
}

impl fmt::Debug for NtStatusError
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        fmt::Display::fmt(self, formatter)
    }
}

impl Error for NtStatusError {}


/// Writes a borrowed diagnostic to stderr without creating a formatted String.
/// A stderr write failure leaves the original application error available to the caller.
#[cold]
pub(crate) fn report_error(message: fmt::Arguments<'_>)
{
    let _ = writeln!(io::stderr().lock(), "{message}");
}