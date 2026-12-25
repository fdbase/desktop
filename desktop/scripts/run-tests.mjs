import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

const mode = process.argv[2] ?? "all";
const testDir = path.resolve("dist", "__tests__");
const allFiles = fs
  .readdirSync(testDir)
  .filter((name) => name.endsWith(".test.js"))
  .sort();

const isEdgeE2E = (name) => name.startsWith("edge-supervisor");
const selected =
  mode === "unit"
    ? allFiles.filter((name) => !isEdgeE2E(name))
    : mode === "e2e"
      ? allFiles.filter(isEdgeE2E)
      : allFiles;

if (selected.length === 0) {
  console.error(`run-tests: no test files matched mode "${mode}" in ${testDir}`);
  process.exit(1);
}

const res = spawnSync(
  process.execPath,
  ["--test", ...selected.map((name) => path.join(testDir, name))],
  { stdio: "inherit" },
);
process.exit(res.status ?? 1);
