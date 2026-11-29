use std::fmt;
use std::io::{self, Write};
use std::path::PathBuf;

use super::data::{collect_process_triage, ProcessCollectionError};
use super::outputs::save_process_triage;

/// Collects process data, reports progress, and saves the result.
/// `process_id`: the CLI-selected target process identifier.
///
/// Returns the process-dump root or the collection or save error.
pub fn process_target(process_id: u32) -> Result<PathBuf, ProcessProcessingError>
{
    let mut progress = ProcessProgress::new();
    let collection = collect_process_triage(process_id, &mut |phase, percentage| progress.update(phase, percentage)).map_err(ProcessProcessingError::CollectionFailed)?;

    progress.update("Saving results", 98);
    let layout = save_process_triage(&collection).map_err(ProcessProcessingError::SaveFailed)?;

    progress.finish();

    Ok(layout.root)
}


/// Reports collection and JSON persistence failures for a process scan.
#[derive(Debug)]
pub enum ProcessProcessingError
{
    CollectionFailed(ProcessCollectionError),
    SaveFailed(io::Error),
}


impl fmt::Display for ProcessProcessingError
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self
        {
            Self::CollectionFailed(error) => fmt::Display::fmt(error, formatter),
            Self::SaveFailed(error) => write!(formatter, "process scan completed but its JSON triage output could not be saved: {}", error),
        }
    }
}

impl std::error::Error for ProcessProcessingError
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)>
    {
        match self
        {
            Self::CollectionFailed(error) => Some(error),
            Self::SaveFailed(error) => Some(error),
        }
    }
}


/// Character width of the process progress bar.
const PROCESS_PROGRESS_BAR_WIDTH: usize = 24;

/// Fixed phase-label width used to overwrite the preceding progress line completely.
const PROCESS_PROGRESS_PHASE_WIDTH: usize = 32;

/// Owns the single console line used while process triage is running.
struct ProcessProgress
{
    last_phase: &'static str,
    last_percentage: usize,
    rendered: bool,
}

impl ProcessProgress
{
    /// Creates an unrendered process progress display.
    ///
    /// Returns a reporter ready for its first phase update.
    fn new() -> Self
    {
        Self {
            last_phase: "",
            last_percentage: usize::MAX,
            rendered: false,
        }
    }


    /// Updates the process progress line when its phase or percentage changed.
    /// `phase`: the current collector or orchestration phase.
    /// `percentage`: the completed overall percentage, clamped to one hundred.
    ///
    /// Returns unit after rendering and flushing the current progress line.
    fn update(&mut self, phase: &'static str, percentage: usize)
    {
        let percentage = percentage.min(100);

        if self.rendered && self.last_phase == phase && self.last_percentage == percentage
        {
            return;
        }

        let filled = percentage * PROCESS_PROGRESS_BAR_WIDTH / 100;
        let bar = format!("{}{}", "#".repeat(filled), "-".repeat(PROCESS_PROGRESS_BAR_WIDTH - filled));

        eprint!("\r[{}] {:3}% {:<width$}", bar, percentage, phase, width = PROCESS_PROGRESS_PHASE_WIDTH);
        let _ = io::stderr().flush();

        self.last_phase = phase;
        self.last_percentage = percentage;
        self.rendered = true;
    }


    /// Completes the progress display and advances subsequent output to a fresh line.
    ///
    /// Returns unit after rendering the final one-hundred-percent phase.
    fn finish(&mut self)
    {
        self.update("Complete", 100);
        eprintln!();
        self.rendered = false;
    }
}

impl Drop for ProcessProgress
{
    fn drop(&mut self)
    {
        if self.rendered
        {
            eprintln!();
        }
    }
}
