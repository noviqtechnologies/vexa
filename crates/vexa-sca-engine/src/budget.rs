#![forbid(unsafe_code)]

//! Resource budgets and cross-OS path normalization for untrusted repository scanning.

/// Resource ceilings enforced during manifest and source-file analysis to prevent
/// multi-tenant DoS or unbounded memory growth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanBudget {
    pub max_manifest_bytes: usize,
    pub max_source_file_bytes: usize,
    pub max_source_files: usize,
}

impl Default for ScanBudget {
    fn default() -> Self {
        Self {
            max_manifest_bytes: 15 * 1024 * 1024, // 15 MB
            max_source_file_bytes: 512 * 1024,    // 512 KB
            max_source_files: 500,
        }
    }
}

/// Normalizes a repository-relative path across Windows/macOS/Linux to POSIX `/`
/// separators and strips leading `./` or `/`.
pub fn normalize_rel_path(path: &str) -> String {
    let mut s = path.trim().replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    while let Some(stripped) = s.strip_prefix('/') {
        s = stripped.to_string();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_windows_and_posix_paths() {
        assert_eq!(normalize_rel_path(r".\src\app\main.rs"), "src/app/main.rs");
        assert_eq!(
            normalize_rel_path("/crates/foo/Cargo.lock"),
            "crates/foo/Cargo.lock"
        );
        assert_eq!(
            normalize_rel_path("./package-lock.json"),
            "package-lock.json"
        );
    }
}
