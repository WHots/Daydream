use std::process::ExitCode;
use std::path::Path;

mod core;

use crate::core::internal::error_handles::report_error;
use crate::core::file_ops::file_processing::process_file;
use crate::core::process_ops::process_processing::process_target;

/// Describes the explicit raw-file and process target modes accepted by the CLI.
const TARGET_USAGE: &str = "usage: daydream [-f <executable path> | -p <process id>]";


/// Program entry point. Defaults to analyzing this running process, or dispatches
/// an explicit raw-file or process target when arguments are supplied.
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

    if arguments.next().is_some()
    {
        report_error(format_args!("{}", TARGET_USAGE));
        return ExitCode::FAILURE;
    }

    if target_mode == "-f"
    {
        return match process_file(Path::new(&target))
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) =>
            {
                report_error(format_args!("failed to process file {:?}: {}", target, error));
                ExitCode::FAILURE
            }
        };
    }

    if target_mode != "-p"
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
