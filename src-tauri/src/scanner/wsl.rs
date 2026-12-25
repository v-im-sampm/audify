use crate::scanner::{metadata_modified_ms, SUPPORTED_EXTENSIONS};
use crate::security::normalize_clean_path;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub(super) struct WslAudioFile {
    pub(super) path: PathBuf,
    pub(super) path_str: String,
    pub(super) file_size: i64,
    pub(super) file_modified_at: Option<i64>,
}

pub(super) fn collect_audio_files(
    library_root: &Path,
    scan_root: &Path,
) -> Result<Vec<WslAudioFile>, String> {
    collect_audio_files_inner(library_root, scan_root, true)
}

fn collect_audio_files_inner(
    library_root: &Path,
    scan_root: &Path,
    is_wsl: bool,
) -> Result<Vec<WslAudioFile>, String> {
    let canonical_library = canonical_directory(library_root, library_root, is_wsl)
        .map_err(|e| format!("Unable to access WSL library: {e}"))?;
    let canonical_scan = canonical_directory(scan_root, &canonical_library, is_wsl)
        .map_err(|e| format!("Unable to access WSL scan folder: {e}"))?;
    if !is_within(&canonical_scan, &canonical_library, is_wsl) {
        return Err("WSL scan folder is outside the selected library".to_string());
    }

    let mut pending_dirs = vec![scan_root.to_path_buf()];
    let mut visited_dirs = HashSet::new();
    let mut seen_files = HashSet::new();
    let mut audio_files = Vec::new();

    while let Some(dir) = pending_dirs.pop() {
        let canonical_dir = canonical_directory(&dir, &canonical_library, is_wsl)
            .map_err(|e| format!("Unable to resolve WSL library folder: {e}"))?;
        if !is_within(&canonical_dir, &canonical_library, is_wsl) {
            continue;
        }
        if !visited_dirs.insert(canonical_path_key(&canonical_dir, is_wsl)) {
            continue;
        }

        let entries =
            fs::read_dir(&dir).map_err(|e| format!("Unable to read WSL library folder: {e}"))?;
        let mut children = entries
            .map(|entry| {
                entry
                    .map(|entry| entry.path())
                    .map_err(|e| format!("Unable to read WSL library entry: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        children.sort();

        for path in children.into_iter().rev() {
            if path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case(".audify_trash"))
            {
                continue;
            }

            let link_meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("Unable to inspect WSL library entry: {e}"))?;
            let is_symlink = link_meta.file_type().is_symlink();
            let target_meta = match fs::metadata(&path) {
                Ok(meta) => meta,
                Err(error) if is_symlink && is_broken_or_looping_link(&error) => continue,
                Err(error) => {
                    return Err(format!("Unable to inspect WSL library entry: {error}"));
                }
            };

            if target_meta.is_dir() {
                let canonical_path = match canonical_directory(&path, &canonical_library, is_wsl) {
                    Ok(path) => path,
                    Err(error) if is_symlink && is_outside_wsl_scope(&error) => continue,
                    Err(error) => {
                        return Err(format!("Unable to resolve WSL library folder: {error}"));
                    }
                };
                if !is_within(&canonical_path, &canonical_library, is_wsl) {
                    continue;
                }
                pending_dirs.push(path);
                continue;
            }
            if !target_meta.is_file() {
                continue;
            }

            match path.extension().and_then(|e| e.to_str()) {
                Some(ext) if SUPPORTED_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()) => {}
                _ => continue,
            }

            let canonical_path = match canonical_audio_file(&path, &canonical_library, is_wsl) {
                Ok(path) => path,
                Err(error) if is_symlink && is_outside_wsl_scope(&error) => continue,
                Err(error) => {
                    return Err(format!("Unable to resolve WSL audio file: {error}"));
                }
            };
            match canonical_path.extension().and_then(|e| e.to_str()) {
                Some(ext) if SUPPORTED_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()) => {}
                _ => continue,
            }
            if !is_within(&canonical_path, &canonical_library, is_wsl) {
                continue;
            }
            let canonical_key = canonical_path_key(&canonical_path, is_wsl);
            if !seen_files.insert(canonical_key) {
                continue;
            }
            let path_str = normalize_clean_path(&canonical_path.to_string_lossy());
            audio_files.push(WslAudioFile {
                path: canonical_path,
                path_str,
                file_size: i64::try_from(target_meta.len()).unwrap_or(i64::MAX),
                file_modified_at: metadata_modified_ms(&target_meta),
            });
        }
    }

    Ok(audio_files)
}

fn is_broken_or_looping_link(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidInput
    ) || matches!(error.raw_os_error(), Some(40 | 1921))
}

fn is_outside_wsl_scope(error: &str) -> bool {
    error.contains("outside the selected WSL library")
}

fn canonical_directory(path: &Path, library_root: &Path, is_wsl: bool) -> Result<PathBuf, String> {
    if is_wsl {
        crate::security::validate_wsl_dir_in_library(&path.to_string_lossy(), library_root)
    } else {
        fs::canonicalize(path).map_err(|error| error.to_string())
    }
}

fn canonical_audio_file(path: &Path, library_root: &Path, is_wsl: bool) -> Result<PathBuf, String> {
    if is_wsl {
        crate::security::validate_wsl_audio_in_library(&path.to_string_lossy(), library_root)
    } else {
        fs::canonicalize(path).map_err(|error| error.to_string())
    }
}

fn is_within(candidate: &Path, root: &Path, is_wsl: bool) -> bool {
    if !is_wsl {
        return candidate.starts_with(root);
    }
    let candidate_parts = wsl_components(candidate);
    let root_parts = wsl_components(root);
    root_parts.len() >= 3
        && candidate_parts.len() >= root_parts.len()
        && candidate_parts[0].eq_ignore_ascii_case(&root_parts[0])
        && candidate_parts[1].eq_ignore_ascii_case(&root_parts[1])
        && candidate_parts[2..root_parts.len()] == root_parts[2..]
}

fn wsl_components(path: &Path) -> Vec<String> {
    path.to_string_lossy()
        .replace('/', "\\")
        .trim_start_matches(r"\\")
        .split('\\')
        .map(str::to_string)
        .collect()
}

fn canonical_path_key(path: &Path, is_wsl: bool) -> String {
    if !is_wsl {
        return crate::scanner::path_lookup_key(&path.to_string_lossy());
    }
    let mut parts = wsl_components(path);
    if let Some(host) = parts.first_mut() {
        if matches!(host.to_ascii_lowercase().as_str(), "wsl$" | "wsl.localhost") {
            *host = "wsl.localhost".to_string();
        } else {
            host.make_ascii_lowercase();
        }
    }
    if let Some(distro) = parts.get_mut(1) {
        distro.make_ascii_lowercase();
    }
    parts.join("\\")
}

pub(super) fn canonical_lookup_key(path: &str) -> String {
    let mut parts = wsl_components(Path::new(path));
    if parts.len() >= 2 {
        parts[0] = "wsl.localhost".to_string();
        parts[1].make_ascii_lowercase();
    }
    parts.join("\\")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_root(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("audify_wsl_scan_{label}_{}", std::process::id()))
    }

    #[cfg(unix)]
    fn symlink_dir(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::unix::fs::symlink(target, link)
    }

    #[cfg(windows)]
    fn symlink_dir(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::windows::fs::symlink_dir(target, link)
    }

    #[cfg(unix)]
    fn symlink_file(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::unix::fs::symlink(target, link)
    }

    #[cfg(windows)]
    fn symlink_file(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::windows::fs::symlink_file(target, link)
    }

    #[test]
    fn canonical_targets_are_confined_and_audio_aliases_are_deduplicated() {
        let root = temp_root("confined");
        let library = root.join("library");
        let external = root.join("outside");
        fs::create_dir_all(library.join("nested")).unwrap();
        fs::create_dir_all(&external).unwrap();
        fs::write(library.join("nested").join("inside.wav"), b"inside").unwrap();
        fs::write(external.join("outside.wav"), b"outside").unwrap();

        if symlink_file(
            &library.join("nested").join("inside.wav"),
            &library.join("alias.wav"),
        )
        .is_err()
            || symlink_file(&external.join("outside.wav"), &library.join("escape.wav")).is_err()
            || symlink_dir(&external, &library.join("escape_dir")).is_err()
        {
            let _ = fs::remove_dir_all(&root);
            return;
        }

        let files = collect_audio_files_inner(&library, &library, false).unwrap();
        assert_eq!(files.len(), 1);
        assert!(
            files[0].path_str.ends_with("inside.wav") || files[0].path_str.ends_with("alias.wav")
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn broken_links_are_skipped_without_aborting_the_inventory() {
        let root = temp_root("broken");
        fs::create_dir_all(&root).unwrap();
        if symlink_file(&root.join("missing.wav"), &root.join("broken.wav")).is_err() {
            let _ = fs::remove_dir_all(&root);
            return;
        }

        assert!(collect_audio_files_inner(&root, &root, false)
            .unwrap()
            .is_empty());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn directory_link_loops_are_not_traversed_repeatedly() {
        let root = temp_root("loop");
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::write(root.join("nested").join("tone.wav"), b"tone").unwrap();
        if symlink_dir(&root, &root.join("nested").join("back")).is_err() {
            let _ = fs::remove_dir_all(&root);
            return;
        }

        let files = collect_audio_files_inner(&root, &root, false).unwrap();
        assert_eq!(files.len(), 1);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn wsl_lookup_keys_preserve_case_below_the_distro() {
        assert_eq!(
            canonical_lookup_key(r"\\wsl$\ubuntu\home\me\TAKES\Hit.wav"),
            canonical_lookup_key(r"\\wsl.localhost\Ubuntu\home\me\TAKES\Hit.wav")
        );
        assert_ne!(
            canonical_lookup_key(r"\\wsl.localhost\Ubuntu\home\me\TAKES\Hit.wav"),
            canonical_lookup_key(r"\\wsl.localhost\Ubuntu\home\me\takes\Hit.wav")
        );
        assert_ne!(
            canonical_lookup_key(r"\\wsl.localhost\Ubuntu\home\me\TAKES\Hit.wav"),
            canonical_lookup_key(r"\\wsl.localhost\Ubuntu\home\me\TAKES\hit.wav")
        );
        assert_eq!(
            canonical_path_key(Path::new(r"\\wsl$\Ubuntu\home\me\TAKES\Hit.wav"), true),
            canonical_path_key(
                Path::new(r"\\wsl.localhost\Ubuntu\home\me\TAKES\Hit.wav"),
                true
            )
        );
        assert_ne!(
            canonical_path_key(
                Path::new(r"\\wsl.localhost\Ubuntu\home\me\TAKES\Hit.wav"),
                true
            ),
            canonical_path_key(
                Path::new(r"\\wsl.localhost\Ubuntu\home\me\takes\Hit.wav"),
                true
            )
        );
    }

    #[test]
    fn inaccessible_scan_roots_fail_before_returning_an_inventory() {
        let root = temp_root("missing");
        assert!(collect_audio_files_inner(&root, &root, false).is_err());
    }

    #[test]
    fn unrelated_unc_libraries_are_rejected_before_callbacks() {
        let unc_root = Path::new(r"\\server.example\share\library");
        let mut walk_completed = false;
        let result = crate::scanner::scan_directory_in_batches(
            &unc_root.to_string_lossy(),
            unc_root,
            &Default::default(),
            false,
            &[],
            &Default::default(),
            8,
            |_| {},
            |_| {
                walk_completed = true;
                Ok(())
            },
            |_| Ok(()),
        );
        assert!(result.is_err());
        assert!(!walk_completed);
    }
}
