use super::{
    detect_is_loop, match_auto_tags, metadata_modified_ms, ScanProgressPayload, ScannedSample,
};
use crate::db::{AutoTagCategoryConfig, AutoTagRule};
use rayon::prelude::*;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

#[allow(clippy::too_many_arguments)]
pub(super) fn decode_audio_chunk<FP>(
    library_path: &str,
    chunk: &[(PathBuf, String, i64, Option<i64>)],
    total: usize,
    processed_counter: &AtomicUsize,
    on_progress: &FP,
    rules: &[AutoTagRule],
    categories: &HashMap<String, AutoTagCategoryConfig>,
    strict_file_access: bool,
) -> Result<Vec<ScannedSample>, String>
where
    FP: Fn(ScanProgressPayload) + Sync,
{
    chunk
        .par_iter()
        .map(|(path, path_str, file_size, file_modified_at)| {
            if strict_file_access
                && !is_wsl_file_accessible_and_stable(path, *file_size, *file_modified_at)
            {
                return Err("A WSL audio file became unavailable during scanning".to_string());
            }

            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unknown")
                .to_string();
            let extension = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_lowercase();

            let (duration_ms, sample_rate, channels, bit_depth, peaks_json) =
                match super::decode_audio_and_peaks(path) {
                    Some(res) => res,
                    None => {
                        let (d, sr, ch, bd) = super::fallback_lofty_props(path);
                        (d, sr, ch, bd, "[]".to_string())
                    }
                };

            if strict_file_access
                && !is_wsl_file_accessible_and_stable(path, *file_size, *file_modified_at)
            {
                return Err("A WSL audio file became unavailable during scanning".to_string());
            }

            let is_loop = detect_is_loop(&file_name, path_str, duration_ms);
            let (meta, fast_bpm_key) =
                crate::audio::extract_embedded_meta_and_bpm_key(Some(path), &file_name, path_str);
            let auto_tags = match_auto_tags(
                path_str,
                &file_name,
                duration_ms,
                is_loop,
                rules,
                categories,
            );

            let done = processed_counter.fetch_add(1, Ordering::Relaxed) + 1;
            if done == 1 || done == total || done % 15 == 0 {
                let pct = ((done as f64 / total as f64) * 100.0).clamp(0.0, 100.0);
                on_progress(ScanProgressPayload {
                    library_path: library_path.to_string(),
                    processed: done,
                    total,
                    percentage: pct,
                    current_file: file_name.clone(),
                });
            }

            Ok(ScannedSample {
                file_path: path_str.clone(),
                file_name,
                extension,
                duration_ms,
                sample_rate,
                channels,
                bit_depth,
                file_size: *file_size,
                file_modified_at: *file_modified_at,
                is_loop,
                genre: meta.genre,
                artist: meta.artist,
                album: meta.album,
                year: meta.year,
                bpm: fast_bpm_key.bpm,
                musical_key: fast_bpm_key.musical_key,
                camelot_key: fast_bpm_key.camelot_key,
                peaks_json,
                auto_tags,
                genre_mood_tags: meta.genre_mood_tags,
            })
        })
        .collect()
}

fn is_wsl_file_accessible_and_stable(
    path: &Path,
    expected_size: i64,
    expected_modified_at: Option<i64>,
) -> bool {
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    drop(file);
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    metadata.len() == expected_size as u64
        && metadata_modified_ms(&metadata) == expected_modified_at
}
