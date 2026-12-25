import type { Library, SampleItem } from "../types";
import { preExportAudioSlice } from "./drag";
import { isWslLibraryPath } from "./wslPaths";

export async function prepareWslNativeDragPaths(
  paths: readonly string[],
  samplePools: readonly (readonly SampleItem[])[],
  libraries: readonly Library[]
): Promise<string[] | null> {
  if (!paths.some(isWslLibraryPath)) return [...paths];
  const librariesById = new Map(
    libraries.map((library) => [library.id, library])
  );
  const safePaths: string[] = [];

  for (const path of paths) {
    const sample = samplePools
      .map((pool) => pool.find((item) => item.file_path === path))
      .find((item) => item !== undefined);
    const library = sample ? librariesById.get(sample.library_id) : undefined;
    if (!isWslLibraryPath(path) && !isWslLibraryPath(library?.path ?? "")) {
      safePaths.push(path);
      continue;
    }
    if (!sample || sample.duration_ms <= 0) return null;

    const localExport = await preExportAudioSlice(
      path,
      0,
      Math.max(0.02, sample.duration_ms / 1000),
      {
        cacheOnly: true,
        exportPreset: "original",
        loudnessMode: "off",
      }
    );
    if (!localExport || isWslLibraryPath(localExport)) return null;
    safePaths.push(localExport);
  }

  return safePaths;
}
