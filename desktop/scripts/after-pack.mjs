/**
 * electron-builder `afterPack` hook (ADR-05):
 * On macOS (Sequoia 15+), unsigned / ad-hoc Electron binaries share upstream Electron's Mach-O
 * `LC_UUID`, causing Local Network Privacy & TCC permissions to collide with other Electron apps.
 * This hook patches the Mach-O `LC_UUID` in-place to a deterministic UUID derived from
 * `appId + version + arch`, then applies an ad-hoc signature when not using a Developer ID.
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const MH_MAGIC_64 = 0xfeedfacf;
const MH_CIGAM_64 = 0xcffaedfe;
const FAT_MAGIC = 0xcafebabe;
const FAT_CIGAM = 0xbebafeca;
const LC_UUID = 0x1b;

function deriveDeterministicUuid(seed) {
  const hash = crypto.createHash("sha256").update(seed).digest().subarray(0, 16);
  // Set RFC 4122 version 5 & variant bits
  hash[6] = (hash[6] & 0x0f) | 0x50;
  hash[8] = (hash[8] & 0x3f) | 0x80;
  return hash;
}

function patchMachoSliceUuid(buf, sliceOffset, uuidBytes) {
  const magicLE = buf.readUInt32LE(sliceOffset);
  if (magicLE !== MH_MAGIC_64 && magicLE !== MH_CIGAM_64) {
    return false;
  }
  const isLE = magicLE === MH_MAGIC_64;
  const readU32 = (off) => (isLE ? buf.readUInt32LE(off) : buf.readUInt32BE(off));
  const ncmds = readU32(sliceOffset + 16);
  // 64-bit Mach-O header is 32 bytes
  let cursor = sliceOffset + 32;
  for (let i = 0; i < ncmds; i++) {
    const cmd = readU32(cursor);
    const cmdsize = readU32(cursor + 4);
    if (cmdsize < 8) {
      break;
    }
    if (cmd === LC_UUID && cmdsize === 24) {
      uuidBytes.copy(buf, cursor + 8, 0, 16);
      return true;
    }
    cursor += cmdsize;
  }
  return false;
}

function patchBinaryLcUuid(binaryPath, seed) {
  const buf = fs.readFileSync(binaryPath);
  if (buf.length < 32) {
    return false;
  }
  const magicBE = buf.readUInt32BE(0);
  let patched = false;

  if (magicBE === FAT_MAGIC || magicBE === FAT_CIGAM) {
    const nfatArch = buf.readUInt32BE(4);
    for (let i = 0; i < nfatArch; i++) {
      const archEntryOffset = 8 + i * 20;
      const sliceOffset = buf.readUInt32BE(archEntryOffset + 8);
      const uuidBytes = deriveDeterministicUuid(`${seed}:slice:${i}`);
      if (patchMachoSliceUuid(buf, sliceOffset, uuidBytes)) {
        patched = true;
      }
    }
  } else {
    const uuidBytes = deriveDeterministicUuid(seed);
    patched = patchMachoSliceUuid(buf, 0, uuidBytes);
  }

  if (patched) {
    fs.writeFileSync(binaryPath, buf);
  }
  return patched;
}

export default async function afterPack(context) {
  if (context.electronPlatformName !== "darwin") {
    return;
  }

  const appName = context.packager.appInfo.productFilename;
  const appId = context.packager.appInfo.id || "com.fdbase.desktop";
  const version = context.packager.appInfo.version || "0.2.0";
  const executablePath = path.join(
    context.appOutDir,
    `${appName}.app`,
    "Contents",
    "MacOS",
    appName,
  );

  if (!fs.existsSync(executablePath)) {
    console.warn(`afterPack: macOS executable not found at ${executablePath}; skipping LC_UUID patch`);
    return;
  }

  const seed = `${appId}:${version}:${context.arch}`;
  const patched = patchBinaryLcUuid(executablePath, seed);
  if (!patched) {
    console.warn(`afterPack: LC_UUID command not found in ${executablePath}`);
    return;
  }

  // Re-apply ad-hoc signature so Apple Silicon allows execution of unsigned builds.
  if (process.platform === "darwin" && !process.env.CSC_LINK) {
    try {
      execFileSync("codesign", ["--force", "--sign", "-", executablePath], { stdio: "pipe" });
    } catch (err) {
      console.warn(`afterPack: ad-hoc codesign warning: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  console.log(`afterPack: patched unique Mach-O LC_UUID for ${executablePath}`);
}
