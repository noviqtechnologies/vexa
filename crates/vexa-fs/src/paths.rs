#![forbid(unsafe_code)]

//! Cross-OS (Linux, macOS, Windows) cache and credentials path resolution shared across
//! `vexa-sca` and `vexa-arc` workstation CLIs.

use crate::fs_guard::user_home_dir;
use std::path::PathBuf;

/// Resolves the OS-standard Vexa cache directory, honoring `VEXA_CACHE_DIR` first.
pub fn vexa_cache_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("VEXA_CACHE_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local_app_data).join("vexa").join("cache");
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = user_home_dir() {
            return home.join("Library").join("Caches").join("vexa");
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join("vexa");
        }
    }

    if let Some(home) = user_home_dir() {
        return home.join(".cache").join("vexa");
    }

    std::env::temp_dir().join("vexa-cache")
}

/// Resolves the Vexa CLI credentials file path, honoring `VEXA_CREDENTIALS_PATH` first.
pub fn vexa_credentials_path() -> PathBuf {
    if let Ok(explicit) = std::env::var("VEXA_CREDENTIALS_PATH") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    if let Some(home) = user_home_dir() {
        return home.join(".vexa").join("credentials.json");
    }

    std::env::temp_dir().join("vexa-credentials.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_non_empty_cache_and_credentials_paths_on_all_os() {
        let cache = vexa_cache_dir();
        let creds = vexa_credentials_path();
        assert!(!cache.as_os_str().is_empty());
        assert!(!creds.as_os_str().is_empty());
    }
}
