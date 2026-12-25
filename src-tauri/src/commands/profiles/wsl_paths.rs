use crate::security::{
    is_safe_indexed_library_dir, is_wsl_unc_path, normalize_clean_path, validate_wsl_dir_in_library,
};
use std::path::PathBuf;

fn sanitize_wsl_folder_in_roots(raw: &str, roots: &[PathBuf]) -> Option<String> {
    if !is_wsl_unc_path(raw) {
        return None;
    }
    roots.iter().find_map(|base| {
        let canon = if is_safe_indexed_library_dir(raw).ok().as_ref() == Some(base) {
            base.clone()
        } else {
            validate_wsl_dir_in_library(raw, base).ok()?
        };
        Some(normalize_clean_path(&canon.to_string_lossy()))
    })
}

pub(crate) fn sanitize_wsl_folder_in_libraries(
    raw: &str,
    library_roots: &[String],
) -> Option<String> {
    let roots: Vec<_> = library_roots
        .iter()
        .filter(|root| is_wsl_unc_path(root))
        .filter_map(|root| is_safe_indexed_library_dir(root).ok())
        .collect();
    sanitize_wsl_folder_in_roots(raw, &roots)
}

/// The shared settings sanitizer rejects all UNC paths. Reinstate only WSL
/// read-only folder references within a validated indexed library root.
pub(crate) fn restore_wsl_settings_paths(
    original: &serde_json::Value,
    sanitized: &mut serde_json::Value,
    library_roots: &[String],
) {
    let Some(src) = original.as_object() else {
        return;
    };
    let Some(dst) = sanitized.as_object_mut() else {
        return;
    };
    let safe_roots: Vec<_> = library_roots
        .iter()
        .filter(|root| is_wsl_unc_path(root))
        .filter_map(|root| is_safe_indexed_library_dir(root).ok())
        .collect();
    let safe_folder = |raw: &str| sanitize_wsl_folder_in_roots(raw, &safe_roots);
    for (section, path_keys) in [
        ("licenseGroups", &["folders"][..]),
        ("autoTagCategories", &["include_paths", "exclude_paths"][..]),
        ("autoTagRules", &["include_paths", "exclude_paths"][..]),
    ] {
        let (Some(source_items), Some(target_items)) = (
            src.get(section).and_then(|v| v.as_array()),
            dst.get_mut(section).and_then(|v| v.as_array_mut()),
        ) else {
            continue;
        };
        for (source, target) in source_items.iter().zip(target_items.iter_mut()) {
            let (Some(source), Some(target)) = (source.as_object(), target.as_object_mut()) else {
                continue;
            };
            for key in path_keys {
                let Some(source_paths) = source.get(*key).and_then(|v| v.as_array()) else {
                    continue;
                };
                let Some(target_paths) = target.get_mut(*key).and_then(|v| v.as_array_mut()) else {
                    continue;
                };
                for path in source_paths
                    .iter()
                    .filter_map(|v| v.as_str())
                    .filter_map(&safe_folder)
                {
                    if !target_paths.iter().any(|p| p.as_str() == Some(&path)) {
                        target_paths.push(serde_json::Value::String(path));
                    }
                }
            }
        }
    }
    let (Some(source_items), Some(target_items)) = (
        src.get("collectionTemplates").and_then(|v| v.as_array()),
        dst.get_mut("collectionTemplates")
            .and_then(|v| v.as_array_mut()),
    ) else {
        return;
    };
    for (source, target) in source_items.iter().zip(target_items.iter_mut()) {
        let Some(raw) = source.get("folder_path").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(path) = safe_folder(raw) else {
            continue;
        };
        if let Some(target) = target.as_object_mut() {
            target.insert("folder_path".to_string(), serde_json::Value::String(path));
        }
    }
}
