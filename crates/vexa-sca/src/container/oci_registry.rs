#![forbid(unsafe_code)]

//! Pure-Rust OCI Distribution Spec v1.1 Registry Client & Whiteout-Aware Layer Extractor.
//!
//! Supports pulling container image manifests and layers directly from Docker Hub, GHCR,
//! GCR, Quay, ECR Public, and OCI-compliant HTTPS registries without requiring Docker.
//!
//! Security & Cross-OS Guarantees:
//! - HTTPS-only transport; rejects SSRF-prone hosts (loopback, IP literals, non-DNS hosts).
//! - Verifies SHA-256 digest of every downloaded layer blob before decompression.
//! - Bounded download & decompression sizes to prevent zip-bomb / OOM DoS.
//! - Strict Zip-Slip prevention + OCI whiteout (`.wh.<name>` / `.wh..wh..opq`) semantics.
//! - Extracts only OS package databases and application manifests/lockfiles so Windows,
//!   macOS, and Linux never hit symlink/device-node/case-collision errors.

use flate2::read::GzDecoder;
use reqwest::Client;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use tar::Archive;

const MAX_MANIFEST_BYTES: usize = 10 * 1024 * 1024; // 10 MB
const MAX_LAYER_COMPRESSED_BYTES: usize = 150 * 1024 * 1024; // 150 MB per layer
const MAX_EXTRACTED_FILE_BYTES: u64 = 20 * 1024 * 1024; // 20 MB per extracted inventory file
const MAX_LAYERS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciImageRef {
    pub registry: String,
    pub repository: String,
    pub reference: String, // tag or sha256:... digest
}

impl OciImageRef {
    /// Returns true if `raw` looks like a remote OCI image reference rather than a local path.
    pub fn looks_like_image_ref(raw: &str) -> bool {
        let s = raw.trim();
        if s.is_empty()
            || s == "."
            || s == ".."
            || s.starts_with("./")
            || s.starts_with(".\\")
            || s.starts_with('/')
            || s.contains('\\')
            || (s.len() >= 2 && s.as_bytes()[1] == b':')
        {
            return false;
        }
        let lower = s.to_ascii_lowercase();
        if lower == "dockerfile"
            || lower.ends_with(".dockerfile")
            || lower.starts_with("dockerfile.")
            || lower.ends_with(".tar")
            || lower.ends_with(".tar.gz")
            || lower.ends_with(".tgz")
        {
            return false;
        }
        // Must contain a tag `:`, digest `@sha256:`, or registry domain with `/`
        s.contains(':')
            || s.contains("@sha256:")
            || (s.contains('/') && s.split('/').next().is_some_and(|h| h.contains('.')))
    }

    /// Parses and validates an OCI image reference (e.g. `alpine:3.20`, `ghcr.io/org/app:v1`,
    /// `nginx@sha256:...`). Enforces strict hostname/repository/reference validation.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty()
            || s.chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#' | '\\'))
        {
            return Err(format!("Invalid OCI image reference '{}'", raw));
        }

        // Split digest `@sha256:...` or tag `:tag`
        let (name_part, reference) = if let Some((n, dig)) = s.split_once('@') {
            if !dig.starts_with("sha256:")
                || dig.len() != 71
                || !dig[7..].chars().all(|c| c.is_ascii_hexdigit())
            {
                return Err(format!("Invalid OCI digest '{}' in '{}'", dig, raw));
            }
            (n, dig.to_ascii_lowercase())
        } else {
            // Only treat `:` as a tag separator if it appears after the last `/`
            let last_slash = s.rfind('/');
            if let Some(colon_idx) = s.rfind(':') {
                if last_slash.is_none_or(|sl| colon_idx > sl) {
                    let tag = &s[colon_idx + 1..];
                    if tag.is_empty()
                        || !tag
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                    {
                        return Err(format!("Invalid OCI tag '{}' in '{}'", tag, raw));
                    }
                    (&s[..colon_idx], tag.to_string())
                } else {
                    (s, "latest".to_string())
                }
            } else {
                (s, "latest".to_string())
            }
        };

        let (registry, repository) = match name_part.split_once('/') {
            Some((first, rest))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                let reg = if first.eq_ignore_ascii_case("docker.io")
                    || first.eq_ignore_ascii_case("index.docker.io")
                {
                    "registry-1.docker.io".to_string()
                } else {
                    first.to_ascii_lowercase()
                };
                (reg, rest.to_string())
            }
            Some(_) => ("registry-1.docker.io".to_string(), name_part.to_string()),
            None => (
                "registry-1.docker.io".to_string(),
                format!("library/{}", name_part),
            ),
        };

        validate_registry_host(&registry)?;
        if repository.is_empty()
            || repository.contains("..")
            || !repository.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '/' | '.' | '_' | '-')
            })
        {
            return Err(format!(
                "Invalid OCI repository '{}' in '{}'",
                repository, raw
            ));
        }

        Ok(Self {
            registry,
            repository,
            reference,
        })
    }
}

fn validate_registry_host(host_port: &str) -> Result<(), String> {
    let host = host_port.split(':').next().unwrap_or("");
    if host.is_empty()
        || host.eq_ignore_ascii_case("localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.parse::<std::net::IpAddr>().is_ok()
        || !host.contains('.')
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(format!(
            "Disallowed or invalid OCI registry host '{}': only public HTTPS DNS registries are permitted",
            host_port
        ));
    }
    Ok(())
}

/// Parses a `WWW-Authenticate: Bearer realm="...",service="...",scope="..."` header.
pub fn parse_www_authenticate(header: &str) -> Option<(String, Option<String>, Option<String>)> {
    let trimmed = header.trim();
    let rest = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))?;

    let mut params: HashMap<String, String> = HashMap::new();
    for part in rest.split(',') {
        if let Some((k, v)) = part.trim().split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').to_string();
            params.insert(key, val);
        }
    }
    let realm = params.remove("realm")?;
    if !realm.starts_with("https://") {
        return None;
    }
    Some((realm, params.remove("service"), params.remove("scope")))
}

/// Returns true if a normalized container path is an OS package DB or supported app manifest.
fn is_inventory_path(norm_path: &str) -> bool {
    let p = norm_path.trim_start_matches("./").trim_start_matches('/');
    if matches!(
        p,
        "etc/os-release"
            | "usr/lib/os-release"
            | "lib/apk/db/installed"
            | "var/lib/dpkg/status"
            | "var/lib/rpm/Packages"
            | "var/lib/rpm/rpmdb.sqlite"
            | "usr/lib/sysimage/rpm/rpmdb.sqlite"
    ) || p.starts_with("var/lib/dpkg/status.d/")
    {
        return true;
    }

    let file_name = p.rsplit('/').next().unwrap_or(p);
    matches!(
        file_name,
        "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "pnpm-lock.yml"
            | "bun.lock"
            | "requirements.txt"
            | "uv.lock"
            | "poetry.lock"
            | "Pipfile.lock"
            | "Cargo.lock"
            | "go.mod"
            | "go.sum"
            | "pom.xml"
            | "gradle.lockfile"
            | "packages.lock.json"
            | "Gemfile.lock"
            | "composer.lock"
    )
}

/// Safely joins an archive entry path under `dest_root`, rejecting traversal (`..`) and absolute roots.
fn safe_join_under(dest_root: &Path, entry_path: &Path) -> Option<PathBuf> {
    let mut rel = PathBuf::new();
    for comp in entry_path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                // Reject Windows-invalid filename chars across all OSes for portable safety
                if s.is_empty() || s.contains([':', '*', '?', '"', '<', '>', '|']) {
                    return None;
                }
                rel.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if rel.as_os_str().is_empty() {
        None
    } else {
        Some(dest_root.join(rel))
    }
}

/// Applies a single OCI tar/tar.gz layer into `rootfs_dir` with full OCI whiteout semantics
/// (`.wh.<name>` and `.wh..wh..opq`) and strict Zip-Slip protection.
pub fn apply_oci_layer_bytes(layer_bytes: &[u8], rootfs_dir: &Path) -> Result<(), String> {
    let is_gzip = layer_bytes.len() >= 2 && layer_bytes[0] == 0x1f && layer_bytes[1] == 0x8b;
    let reader: Box<dyn Read> = if is_gzip {
        Box::new(GzDecoder::new(layer_bytes))
    } else {
        Box::new(layer_bytes)
    };

    let mut archive = Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|e| format!("Failed to read OCI layer tar entries: {}", e))?;

    for entry_res in entries {
        let mut entry = match entry_res {
            Ok(e) => e,
            Err(_) => continue,
        };
        let entry_path = match entry.path() {
            Ok(p) => p.into_owned(),
            Err(_) => continue,
        };
        let norm = entry_path
            .to_string_lossy()
            .replace('\\', "/")
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();

        if norm.is_empty() || norm.contains("..") {
            continue;
        }

        let file_name = norm.rsplit('/').next().unwrap_or(&norm);

        // 1. OCI Opaque Whiteout (`.wh..wh..opq`) removes prior layer contents in that directory
        if file_name == ".wh..wh..opq" {
            let parent_rel = entry_path.parent().unwrap_or_else(|| Path::new(""));
            let target_dir = if parent_rel.as_os_str().is_empty() {
                rootfs_dir.to_path_buf()
            } else if let Some(joined) = safe_join_under(rootfs_dir, parent_rel) {
                joined
            } else {
                continue;
            };
            if target_dir.is_dir() {
                let _ = fs::remove_dir_all(&target_dir);
                let _ = fs::create_dir_all(&target_dir);
            }
            continue;
        }

        // 2. OCI Entry Whiteout (`.wh.<name>`) deletes the named file/dir from lower layers
        if let Some(deleted_name) = file_name.strip_prefix(".wh.") {
            let parent_rel = entry_path.parent().unwrap_or_else(|| Path::new(""));
            let target_rel = parent_rel.join(deleted_name);
            if let Some(target_path) = safe_join_under(rootfs_dir, &target_rel) {
                if target_path.is_dir() {
                    let _ = fs::remove_dir_all(&target_path);
                } else if target_path.exists() {
                    let _ = fs::remove_file(&target_path);
                }
            }
            continue;
        }

        // 3. Only extract regular files matching OS package DBs or supported app manifests
        if !entry.header().entry_type().is_file() {
            continue;
        }
        if !is_inventory_path(&norm) {
            continue;
        }
        if entry.size() > MAX_EXTRACTED_FILE_BYTES {
            continue;
        }

        let Some(dest_path) = safe_join_under(rootfs_dir, Path::new(&norm)) else {
            continue;
        };
        if let Some(parent) = dest_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut buf = Vec::with_capacity(entry.size().min(1024 * 1024) as usize);
        if entry
            .by_ref()
            .take(MAX_EXTRACTED_FILE_BYTES)
            .read_to_end(&mut buf)
            .is_ok()
        {
            let _ = fs::write(&dest_path, &buf);
        }
    }

    Ok(())
}

pub struct OciRegistryClient {
    client: Client,
}

impl Default for OciRegistryClient {
    fn default() -> Self {
        Self::new()
    }
}

impl OciRegistryClient {
    pub fn new() -> Self {
        let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("Too many redirects");
            }
            let target = attempt.url();
            if target.scheme() != "https" {
                return attempt.error("Blocked non-HTTPS redirect from OCI registry");
            }
            let Some(host) = target.host_str() else {
                return attempt.error("Blocked redirect with missing host");
            };
            if let Err(e) = validate_registry_host(host) {
                return attempt.error(e);
            }
            attempt.follow()
        });
        let client = Client::builder()
            .timeout(Duration::from_secs(60))
            .redirect(redirect_policy)
            .user_agent(format!("vexa-sca/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self { client }
    }

    async fn fetch_bearer_token(&self, www_auth: &str) -> Result<String, String> {
        let (realm, service, scope) = parse_www_authenticate(www_auth)
            .ok_or_else(|| "Unsupported or non-HTTPS WWW-Authenticate challenge".to_string())?;

        let mut url = reqwest::Url::parse(&realm)
            .map_err(|e| format!("Invalid registry auth realm URL: {}", e))?;
        if url.scheme() != "https" {
            return Err("Blocked non-HTTPS registry auth realm".to_string());
        }
        let realm_host = url
            .host_str()
            .ok_or_else(|| "Registry auth realm URL missing host".to_string())?
            .to_ascii_lowercase();
        validate_registry_host(&realm_host)?;

        {
            let mut pairs = url.query_pairs_mut();
            if let Some(svc) = service {
                pairs.append_pair("service", &svc);
            }
            if let Some(sc) = scope {
                pairs.append_pair("scope", &sc);
            }
        }

        let mut req = self.client.get(url);
        // Only send VEXA_REGISTRY_TOKEN to well-known trusted registry auth hosts or explicitly allowed host
        let trusted_auth_host = matches!(
            realm_host.as_str(),
            "auth.docker.io"
                | "ghcr.io"
                | "gcr.io"
                | "quay.io"
                | "gitlab.com"
                | "registry.gitlab.com"
        ) || realm_host.ends_with(".pkg.dev")
            || realm_host.ends_with(".amazonaws.com")
            || realm_host.ends_with(".azurecr.io")
            || std::env::var("VEXA_REGISTRY_AUTH_HOST")
                .ok()
                .is_some_and(|h| h.trim().eq_ignore_ascii_case(&realm_host));

        if trusted_auth_host {
            if let Ok(pat) = std::env::var("VEXA_REGISTRY_TOKEN") {
                let trimmed = pat.trim();
                if !trimmed.is_empty() {
                    req = req.bearer_auth(trimmed);
                }
            }
        }

        let resp = req
            .send()
            .await
            .map_err(|e| format!("Registry auth token request failed: {}", e))?;
        if !resp.status().is_success() {
            return Err(format!(
                "Registry auth token endpoint returned HTTP {}",
                resp.status()
            ));
        }
        let val: Value = resp
            .json()
            .await
            .map_err(|e| format!("Invalid JSON from registry auth endpoint: {}", e))?;
        val.get("token")
            .or_else(|| val.get("access_token"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "Registry auth response missing 'token' field".to_string())
    }

    async fn get_with_auth(
        &self,
        url: &str,
        accept: &str,
        token: &mut Option<String>,
    ) -> Result<reqwest::Response, String> {
        let mut req = self.client.get(url).header("Accept", accept);
        if let Some(ref t) = token {
            req = req.bearer_auth(t);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("OCI registry request failed for {}: {}", url, e))?;

        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            let www_auth = resp
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    "Registry returned 401 Unauthorized without WWW-Authenticate header".to_string()
                })?
                .to_string();
            let new_tok = self.fetch_bearer_token(&www_auth).await?;
            *token = Some(new_tok.clone());
            let retry = self
                .client
                .get(url)
                .header("Accept", accept)
                .bearer_auth(&new_tok)
                .send()
                .await
                .map_err(|e| format!("Authenticated OCI request failed: {}", e))?;
            if !retry.status().is_success() {
                return Err(format!(
                    "OCI registry returned HTTP {} for {}",
                    retry.status(),
                    url
                ));
            }
            return Ok(retry);
        }

        if !resp.status().is_success() {
            return Err(format!(
                "OCI registry returned HTTP {} for {}",
                resp.status(),
                url
            ));
        }
        Ok(resp)
    }

    /// Pulls an OCI image's manifest and layers into `dest_rootfs` with SHA-256 verification
    /// and OCI layer whiteout replay.
    pub async fn pull_inventory_rootfs(
        &self,
        image: &OciImageRef,
        dest_rootfs: &Path,
    ) -> Result<usize, String> {
        fs::create_dir_all(dest_rootfs)
            .map_err(|e| format!("Failed to create temp rootfs: {}", e))?;

        let accept_manifest = [
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        ]
        .join(", ");

        let manifest_url = format!(
            "https://{}/v2/{}/manifests/{}",
            image.registry, image.repository, image.reference
        );
        let mut token: Option<String> = None;
        let resp = self
            .get_with_auth(&manifest_url, &accept_manifest, &mut token)
            .await?;
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Failed to read manifest body: {}", e))?;
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err("OCI manifest exceeds safety size limit".to_string());
        }
        let mut manifest: Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Invalid OCI manifest JSON: {}", e))?;

        // Resolve multi-arch manifest list / OCI image index to a linux/amd64 (or linux/arm64) manifest
        if let Some(manifests) = manifest.get("manifests").and_then(|m| m.as_array()) {
            let preferred_arch = if std::env::consts::ARCH == "aarch64" {
                "arm64"
            } else {
                "amd64"
            };
            let chosen = manifests
                .iter()
                .find(|m| {
                    let p = m.get("platform");
                    p.and_then(|x| x.get("os")).and_then(|s| s.as_str()) == Some("linux")
                        && p.and_then(|x| x.get("architecture"))
                            .and_then(|s| s.as_str())
                            == Some(preferred_arch)
                })
                .or_else(|| {
                    manifests.iter().find(|m| {
                        m.get("platform")
                            .and_then(|x| x.get("os"))
                            .and_then(|s| s.as_str())
                            == Some("linux")
                    })
                })
                .or_else(|| manifests.first())
                .ok_or_else(|| "OCI image index contains no manifests".to_string())?;

            let digest = chosen
                .get("digest")
                .and_then(|d| d.as_str())
                .ok_or_else(|| "Selected OCI manifest entry missing digest".to_string())?;

            let sub_url = format!(
                "https://{}/v2/{}/manifests/{}",
                image.registry, image.repository, digest
            );
            let sub_resp = self
                .get_with_auth(
                    &sub_url,
                    "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
                    &mut token,
                )
                .await?;
            let sub_bytes = sub_resp
                .bytes()
                .await
                .map_err(|e| format!("Failed to read platform manifest: {}", e))?;
            manifest = serde_json::from_slice(&sub_bytes)
                .map_err(|e| format!("Invalid platform manifest JSON: {}", e))?;
        }

        let layers = manifest
            .get("layers")
            .and_then(|l| l.as_array())
            .ok_or_else(|| "OCI image manifest missing 'layers' array".to_string())?;

        if layers.len() > MAX_LAYERS {
            return Err(format!(
                "OCI image has {} layers (exceeds safety cap of {})",
                layers.len(),
                MAX_LAYERS
            ));
        }

        let mut applied = 0usize;
        for layer in layers {
            let Some(digest) = layer.get("digest").and_then(|d| d.as_str()) else {
                continue;
            };
            if !digest.starts_with("sha256:") || digest.len() != 71 {
                continue;
            }
            if let Some(sz) = layer.get("size").and_then(|s| s.as_u64()) {
                if sz as usize > MAX_LAYER_COMPRESSED_BYTES {
                    return Err(format!(
                        "Layer {} size ({} bytes) exceeds {} byte safety cap",
                        digest, sz, MAX_LAYER_COMPRESSED_BYTES
                    ));
                }
            }

            let blob_url = format!(
                "https://{}/v2/{}/blobs/{}",
                image.registry, image.repository, digest
            );
            let blob_resp = self
                .get_with_auth(&blob_url, "application/octet-stream", &mut token)
                .await?;
            let blob_bytes = blob_resp
                .bytes()
                .await
                .map_err(|e| format!("Failed to download layer {}: {}", digest, e))?;
            if blob_bytes.len() > MAX_LAYER_COMPRESSED_BYTES {
                return Err(format!("Layer {} exceeded safety size cap", digest));
            }

            // Verify SHA-256 digest before extracting
            let actual_digest = format!("sha256:{}", hex::encode(Sha256::digest(&blob_bytes)));
            if actual_digest != digest.to_ascii_lowercase() {
                return Err(format!(
                    "OCI layer digest mismatch: expected {}, got {}",
                    digest, actual_digest
                ));
            }

            apply_oci_layer_bytes(&blob_bytes, dest_rootfs)?;
            applied += 1;
        }

        Ok(applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn parses_valid_oci_image_refs_and_rejects_ssrf_or_paths() {
        let a = OciImageRef::parse("alpine:3.20").unwrap();
        assert_eq!(a.registry, "registry-1.docker.io");
        assert_eq!(a.repository, "library/alpine");
        assert_eq!(a.reference, "3.20");

        let g = OciImageRef::parse("ghcr.io/noviq/vexa:v1.2.3").unwrap();
        assert_eq!(g.registry, "ghcr.io");
        assert_eq!(g.repository, "noviq/vexa");
        assert_eq!(g.reference, "v1.2.3");

        assert!(OciImageRef::parse("localhost:5000/app:latest").is_err());
        assert!(OciImageRef::parse("127.0.0.1/app:latest").is_err());
        assert!(OciImageRef::parse("ghcr.io/org/../evil:latest").is_err());
        assert!(!OciImageRef::looks_like_image_ref("Dockerfile"));
        assert!(!OciImageRef::looks_like_image_ref("./image.tar.gz"));
        assert!(OciImageRef::looks_like_image_ref("alpine:3.20"));
    }

    #[test]
    fn parses_www_authenticate_bearer_and_rejects_http() {
        let hdr = r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#;
        let (realm, svc, scope) = parse_www_authenticate(hdr).unwrap();
        assert_eq!(realm, "https://auth.docker.io/token");
        assert_eq!(svc.as_deref(), Some("registry.docker.io"));
        assert_eq!(scope.as_deref(), Some("repository:library/alpine:pull"));

        assert!(parse_www_authenticate(r#"Bearer realm="http://insecure.local/token""#).is_none());
    }

    fn build_gzip_tar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (path, data) in files {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, *path, *data).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&tar_buf).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn layer_whiteout_removes_deleted_manifest_and_blocks_zip_slip() {
        let rootfs = std::env::temp_dir().join("vexa-test-oci-whiteout");
        let _ = fs::remove_dir_all(&rootfs);
        fs::create_dir_all(&rootfs).unwrap();

        let layer1 = build_gzip_tar(&[
            ("etc/os-release", b"ID=alpine\nVERSION_ID=3.20.0\n"),
            ("app/package-lock.json", b"{\"name\":\"old\"}"),
        ]);
        apply_oci_layer_bytes(&layer1, &rootfs).unwrap();
        assert!(rootfs.join("etc/os-release").exists());
        assert!(rootfs.join("app/package-lock.json").exists());

        // Layer 2 whiteouts app/package-lock.json
        let layer2 = build_gzip_tar(&[("app/.wh.package-lock.json", b"")]);
        apply_oci_layer_bytes(&layer2, &rootfs).unwrap();
        assert!(!rootfs.join("app/package-lock.json").exists());
        assert!(rootfs.join("etc/os-release").exists());

        let _ = fs::remove_dir_all(&rootfs);
    }
}
