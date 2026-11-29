//! pam_exec — execute external program hook.

use alloc::string::String;
use std::process::Command;

use crate::constants::{PAM_AUTH_ERR, PAM_SUCCESS};
use crate::error::PamStatus;
use crate::handle::PamHandle;
use crate::module::{ModuleHooks, ModuleId};

/// Upstream pam_exec(8) control args, which precede the program path and
/// are not part of the command line to run.
fn is_control_arg(arg: &str) -> bool {
    matches!(
        arg,
        "debug" | "expose_authtok" | "seteuid" | "stdout" | "quiet"
    ) || arg.starts_with("log=")
        || arg.starts_with("type=")
}

fn exec_hook(pamh: &mut PamHandle, _flags: i32, args: &[String]) -> PamStatus {
    let args = match args.iter().position(|a| !is_control_arg(a)) {
        Some(idx) => &args[idx..],
        None => return PamStatus::new(PAM_AUTH_ERR),
    };

    let user = pamh.user().unwrap_or_default();

    let cmd_name = &args[0];
    let cmd_args = &args[1..];

    let mut cmd = Command::new(cmd_name);
    cmd.args(cmd_args);
    cmd.env("PAM_USER", user);
    cmd.env("PAM_SERVICE", pamh.service());

    match cmd.status() {
        Ok(status) if status.success() => PamStatus::new(PAM_SUCCESS),
        _ => PamStatus::new(PAM_AUTH_ERR),
    }
}

pub fn hooks() -> ModuleHooks {
    ModuleHooks {
        id: ModuleId::normalize("exec"),
        authenticate: Some(exec_hook),
        setcred: Some(|_, _, _| PamStatus::new(PAM_SUCCESS)),
        acct_mgmt: Some(exec_hook),
        open_session: Some(exec_hook),
        close_session: Some(exec_hook),
        chauthtok: Some(exec_hook),
    }
}
