import type { Library, SampleItem } from "../types";

export function isWslLibraryPath(path: string): boolean {
  const normalized = path.replace(/\//g, "\\");
  return /^\\\\wsl(?:\.localhost|\$)\\[^\\]+(?:\\|$)/i.test(normalized);
}

export function isWslSourceSample(
  sample: SampleItem,
  libraries: readonly Library[]
): boolean {
  const library = libraries.find((item) => item.id === sample.library_id);
  return (
    isWslLibraryPath(library?.path ?? "") ||
    isWslLibraryPath(sample.file_path) ||
    isWslLibraryPath(sample.original_file_path ?? "")
  );
}

export function hasWslSourceSamples(
  sampleIds: readonly number[],
  samplePools: readonly (readonly SampleItem[])[],
  libraries: readonly Library[]
): boolean {
  if (sampleIds.length === 0) return false;
  const targetIds = new Set(sampleIds);
  return samplePools.some((samples) =>
    samples.some(
      (sample) =>
        targetIds.has(sample.id) && isWslSourceSample(sample, libraries)
    )
  );
}
