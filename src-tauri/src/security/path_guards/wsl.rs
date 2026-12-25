use super::{display_leaf, has_ntfs_ads_colon, reject_symlink_ancestors};
use std::fs;
use std::path::{Path, PathBuf};

pub fn is_wsl_unc_path(raw: &str) -> bool {
    if !cfg!(windows) {
        return false;
    }
    wsl_parts(raw).is_some()
}

fn wsl_parts(raw: &str) -> Option<Vec<String>> {
    let path = raw.trim().replace('/', "\\");
    let path = path.trim_end_matches('\\');
    let path = if path.to_ascii_lowercase().starts_with(r"\\?\unc\") {
        format!(r"\\{}", &path[8..])
    } else {
        path.to_string()
    };
    if !path.starts_with(r"\\") || path.starts_with("\\\\\\") {
        return None;
    }
    let parts: Vec<String> = path[2..].split('\\').map(str::to_string).collect();
    // The share is a distro; a library must name a directory beneath it.
    if parts.len() < 3
        || !matches!(
            parts[0].to_ascii_lowercase().as_str(),
            "wsl.localhost" | "wsl$"
        )
        || parts.iter().any(|p| {
            p.is_empty()
                || p == "."
                || p == ".."
                || p.chars()
                    .any(|c| c.is_control() || matches!(c, ':' | '?' | '*' | '<' | '>' | '|'))
        })
        || parts[1..]
            .iter()
            .any(|p| super::super::is_dos_device_name(p))
    {
        return None;
    }
    Some(parts)
}

fn forbidden_wsl_root(parts: &[String]) -> bool {
    let top = parts[2].to_ascii_lowercase();
    if matches!(
        top.as_str(),
        "etc"
            | "proc"
            | "sys"
            | "dev"
            | "usr"
            | "bin"
            | "sbin"
            | "var"
            | "boot"
            | "root"
            | "lib"
            | "lib64"
    ) {
        return true;
    }
    top == "home" && parts.len() <= 4
}

fn inside_wsl_root(candidate: &str, root: &Path) -> bool {
    let Some(parts) = wsl_parts(candidate) else {
        return false;
    };
    let Some(base) = wsl_parts(&root.to_string_lossy()) else {
        return false;
    };
    parts.len() >= base.len()
        && parts[1].eq_ignore_ascii_case(&base[1])
        && parts[2..base.len()] == base[2..]
}

pub(crate) fn wsl_path_matches_root(candidate: &str, root: &str) -> bool {
    inside_wsl_root(candidate, Path::new(root))
}

pub(crate) fn canonical_wsl_path(path: &Path) -> Result<PathBuf, String> {
    let canon = fs::canonicalize(path)
        .map_err(|_| format!("Path cannot be accessed: {}", display_leaf(path)))?;
    let raw = canon.to_string_lossy().replace('/', "\\");
    let clean = if raw.to_ascii_lowercase().starts_with(r"\\?\unc\") {
        format!(r"\\{}", &raw[8..])
    } else {
        raw
    };
    let mut parts = wsl_parts(&clean).ok_or("Path escaped the WSL distro")?;
    parts[0] = "wsl.localhost".to_string();
    Ok(PathBuf::from(format!(r"\\{}", parts.join(r"\"))))
}

pub fn is_safe_indexed_library_dir(raw: &str) -> Result<PathBuf, String> {
    if !is_wsl_unc_path(raw) {
        return super::is_safe_library_dir(raw);
    }
    let parts = wsl_parts(raw).ok_or("Invalid WSL library path")?;
    if forbidden_wsl_root(&parts) || has_ntfs_ads_colon(raw) {
        return Err("System or home root cannot be used as a WSL library".to_string());
    }
    let path = Path::new(raw.trim());
    reject_symlink_ancestors(path)?;
    let root = canonical_wsl_path(path)?;
    let root_parts = wsl_parts(&root.to_string_lossy()).ok_or("Invalid WSL library path")?;
    if forbidden_wsl_root(&root_parts) || !root.is_dir() {
        return Err("WSL library must be an existing audio directory".to_string());
    }
    Ok(root)
}

fn validate_wsl_path_in_library(raw: &str, root: &Path) -> Result<PathBuf, String> {
    let parts = wsl_parts(raw).ok_or("Invalid WSL audio path")?;
    if has_ntfs_ads_colon(raw) || forbidden_wsl_root(&parts) {
        return Err("Invalid WSL audio path".to_string());
    }
    if !inside_wsl_root(raw, root) {
        return Err("Path is outside the selected WSL library".to_string());
    }
    let canon = canonical_wsl_path(Path::new(raw))?;
    if !inside_wsl_root(&canon.to_string_lossy(), root) {
        return Err("Path is outside the selected WSL library".to_string());
    }
    Ok(canon)
}

pub fn validate_wsl_audio_in_library(raw: &str, root: &Path) -> Result<PathBuf, String> {
    let canon = validate_wsl_path_in_library(raw, root)?;
    if !fs::metadata(&canon)
        .map_err(|_| "WSL audio file is unavailable".to_string())?
        .is_file()
    {
        return Err("WSL audio path is not a regular file".to_string());
    }
    Ok(canon)
}

pub fn validate_wsl_dir_in_library(raw: &str, root: &Path) -> Result<PathBuf, String> {
    let canon = validate_wsl_path_in_library(raw, root)?;
    if !canon.is_dir() {
        return Err("WSL scan target is not a directory".to_string());
    }
    Ok(canon)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_wsl_hosts_and_safe_components_are_recognized() {
        assert!(wsl_parts(r"\\wsl.localhost\Ubuntu\home\me\TAKES").is_some());
        assert!(wsl_parts(r"\\wsl$\Ubuntu\home\me\TAKES").is_some());
        assert!(wsl_parts("//wsl.localhost/Ubuntu/home/me/TAKES").is_some());
        assert!(wsl_parts(r"\\?\UNC\wsl.localhost\Ubuntu\TAKES").is_some());
        for path in [
            r"\\evil\share\TAKES",
            r"\\wsl.localhost.evil\Ubuntu\TAKES",
            r"\\wsl.localhost\Ubuntu\..\TAKES",
            r"\\wsl.localhost\Ubuntu\TAKES:stream",
            r"\\wsl.localhost\Ubuntu\CON\TAKES",
            r"\\wsl.localhost\Ubuntu",
            r"\\.\PhysicalDrive0",
        ] {
            assert!(wsl_parts(path).is_none(), "{path}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn exception_does_not_reclassify_other_network_shares() {
        assert!(is_wsl_unc_path(r"\\wsl.localhost\Ubuntu\home\me\TAKES"));
        assert!(is_wsl_unc_path(r"\\wsl$\Ubuntu\home\me\TAKES"));
        assert!(!is_wsl_unc_path(r"\\server\share\TAKES"));
        assert!(super::super::is_unc_or_network_path(
            r"\\wsl.localhost\Ubuntu\home\me\TAKES"
        ));
    }

    #[test]
    fn wsl_roots_are_not_library_folders() {
        for path in [
            r"\\wsl.localhost\Ubuntu\etc\audio",
            r"\\wsl.localhost\Ubuntu\home",
            r"\\wsl.localhost\Ubuntu\home\me",
        ] {
            assert!(forbidden_wsl_root(&wsl_parts(path).unwrap()), "{path}");
        }

        assert!(!forbidden_wsl_root(
            &wsl_parts(r"\\wsl.localhost\Ubuntu\home\me\source\TAKES").unwrap()
        ));
    }

    #[test]
    fn containment_is_component_and_case_sensitive_inside_distro() {
        let root = Path::new(r"\\wsl.localhost\Ubuntu\home\me\TAKES");
        assert!(inside_wsl_root(
            r"\\wsl$\ubuntu\home\me\TAKES\hit.wav",
            root
        ));
        assert!(!inside_wsl_root(
            r"\\wsl$\Ubuntu\home\me\TAKES-old\hit.wav",
            root
        ));
        assert!(!inside_wsl_root(
            r"\\wsl$\Ubuntu\home\me\takes\hit.wav",
            root
        ));
    }
}
