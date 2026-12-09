//! Fristående hjälpfunktioner utan koppling till `App`: användare och behörighet, färger.

use super::*;

pub(super) fn is_root() -> bool {
    // SAFETY: geteuid har inga förutsättningar.
    unsafe { libc::geteuid() == 0 }
}

pub(super) fn tap_owner() -> Option<u32> {
    if is_root() {
        std::env::var("SUDO_UID").ok().and_then(|s| s.parse().ok())
    } else {
        // SAFETY: getuid har inga förutsättningar.
        Some(unsafe { libc::getuid() })
    }
}

pub(super) fn user_label(uid: u32) -> String {
    // SAFETY: getpwuid returnerar null eller en pekare till en post som är giltig tills nästa anrop;
    // namnet kopieras direkt.
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            format!("uid {uid}")
        } else {
            std::ffi::CStr::from_ptr((*pw).pw_name)
                .to_string_lossy()
                .into_owned()
        }
    }
}

pub(super) fn green(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(110, 210, 120)
    } else {
        Color32::from_rgb(20, 130, 40)
    }
}

pub(super) fn amber(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(235, 200, 90)
    } else {
        Color32::from_rgb(160, 110, 0)
    }
}
