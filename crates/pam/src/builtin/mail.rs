//! pam_mail — check user mail spool and notify session login.

use alloc::string::String;
use std::path::PathBuf;

use crate::constants::PAM_SUCCESS;
use crate::error::PamStatus;
use crate::handle::PamHandle;
use crate::module::{ModuleHooks, ModuleId};

fn check_mail(pamh: &mut PamHandle, _flags: i32, _args: &[String]) -> PamStatus {
    let user = match pamh.user() {
        Some(u) => u,
        None => return PamStatus::new(PAM_SUCCESS),
    };

    let has_mail = crate::paths::get()
        .mail_spool_dirs()
        .into_iter()
        .map(|dir| PathBuf::from(dir).join(user))
        .any(|path| path.exists() && path.metadata().map(|m| m.len() > 0).unwrap_or(false));

    if has_mail {
        println!("You have mail.");
    }

    PamStatus::new(PAM_SUCCESS)
}

pub fn hooks() -> ModuleHooks {
    ModuleHooks {
        id: ModuleId::normalize("mail"),
        authenticate: None,
        setcred: None,
        acct_mgmt: None,
        open_session: Some(check_mail),
        close_session: None,
        chauthtok: None,
    }
}
