use std::process::ExitCode;

mod core;

use crate::core::internal::error_handles::report_error;
use crate::core::process_ops::process_processing::process_target;

/// Describes the optional process target accepted by the CLI.
const TARGET_USAGE: &str = "usage: daydream [-p <process id>]";


/// Program entry point. Analyzes this running process or the supplied PID.
fn main() -> ExitCode
{
    let mut arguments = std::env::args().skip(1);
    let target_mode = match arguments.next()
    {
        Some(value) => value,
        None =>
        {
            let process_id = std::process::id();

            return match process_target(process_id)
            {
                Ok(_) => ExitCode::SUCCESS,
                Err(error) =>
                {
                    report_error(format_args!("failed to process current process {}: {}", process_id, error));
                    ExitCode::FAILURE
                }
            };
        }
    };

    let target = match arguments.next()
    {
        Some(value) => value,
        None =>
        {
            report_error(format_args!("{}", TARGET_USAGE));
            return ExitCode::FAILURE;
        }
    };

    if target_mode != "-p" || arguments.next().is_some()
    {
        report_error(format_args!("{}", TARGET_USAGE));
        return ExitCode::FAILURE;
    }

    let pid = match target.parse::<u32>()
    {
        Ok(value) => value,
        Err(_) =>
        {
            report_error(format_args!("invalid process id {:?}", target));
            return ExitCode::FAILURE;
        }
    };

    match process_target(pid)
    {
        Ok(_) => ExitCode::SUCCESS,
        Err(error) =>
        {
            report_error(format_args!("failed to process target process {}: {}", pid, error));
            ExitCode::FAILURE
        }
    }
}
