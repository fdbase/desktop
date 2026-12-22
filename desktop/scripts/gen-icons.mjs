#!/usr/bin/env node
/**
 * Generates FDBase Desktop packaging icon assets from `fdbase/brand/fdbase-icon-dark-1024.png`:
 * - desktop/build/icon.png (512x512 RGBA PNG)
 * - desktop/build/icon.icns (macOS multi-resolution .icns via `sips` + `iconutil`)
 * - desktop/build/trayTemplate.png (18x18 monochrome template PNG for macOS menu bar)
 * - desktop/build/trayTemplate@2x.png (36x36 monochrome template PNG for Retina menu bar)
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(scriptsDir, "..");
const repoRoot = path.resolve(desktopRoot, "..");
const sourceIcon = path.join(repoRoot, "brand", "fdbase-icon-dark-1024.png");
const buildDir = path.join(desktopRoot, "build");

if (!fs.existsSync(sourceIcon)) {
  throw new Error(`Brand icon source not found: ${sourceIcon}`);
}
fs.mkdirSync(buildDir, { recursive: true });

// --- Minimal CRC32 + RGBA PNG encoder for crisp monochrome macOS tray template icons ---

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodeRgbaPng(width, height, rgba) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // color type: RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4 + 1;
  const raw = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    raw[y * stride] = 0; // filter: None
    rgba.copy(raw, y * stride + 1, y * width * 4, (y + 1) * width * 4);
  }

  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    sig,
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", idat),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

/**
 * Signed distance for a rounded rectangle centered at (cx, cy) with half-size (hx, hy) and radius r.
 * Negative values are inside.
 */
function sdRoundedBox(px, py, cx, cy, hx, hy, r) {
  const qx = Math.abs(px - cx) - (hx - r);
  const qy = Math.abs(py - cy) - (hy - r);
  const out = Math.hypot(Math.max(qx, 0), Math.max(qy, 0));
  const inside = Math.min(Math.max(qx, qy), 0);
  return out + inside - r;
}

/**
 * Evaluates whether normalized point (u, v) in [0, 320]^2 falls inside the FDBase mark
 * (`brand/fdbase-mark-dark.svg`: outer L-frame with circular cutout + bottom-right node block).
 */
function isInsideFDBaseMark(x, y) {
  // Coordinates in original 512 space translated by (-96, -96) -> [10, 310] inside 320x320.
  const px = x + 96;
  const py = y + 96;

  // Outer rounded square [106..406] with corner radius 54.
  const outer = sdRoundedBox(px, py, 256, 256, 150, 150, 54);
  if (outer > 0) {
    return false;
  }

  // Bottom-right cutout quadrant: x > 224 && y > 224, minus circle centered at (352, 352) with r=128
  const inBottomRight = px > 224 && py > 224;
  const distToArcCenter = Math.hypot(px - 352, py - 352);
  const inUpperLeftFrame = !(inBottomRight && distToArcCenter < 128);

  // Inner bottom-right node block: [268..406] with rounded top-left arc r=84 and outer bottom-right corner r=54
  let inAccentBlock = false;
  if (px >= 268 && px <= 406 && py >= 268 && py <= 406) {
    const insideTopLeftArc = px >= 352 || py >= 352 || Math.hypot(px - 352, py - 352) <= 84;
    if (insideTopLeftArc) {
      inAccentBlock = true;
    }
  }

  return inUpperLeftFrame || inAccentBlock;
}

/**
 * Renders a crisp 4x4 supersampled monochrome black-with-alpha template PNG for macOS tray.
 */
function renderTrayTemplatePng(size) {
  const rgba = Buffer.alloc(size * size * 4);
  const pad = size * 0.08;
  const drawSize = size - pad * 2;
  const samples = 4;

  for (let py = 0; py < size; py++) {
    for (let px = 0; px < size; px++) {
      let hits = 0;
      for (let sy = 0; sy < samples; sy++) {
        for (let sx = 0; sx < samples; sx++) {
          const fx = px + (sx + 0.5) / samples;
          const fy = py + (sy + 0.5) / samples;
          const u = ((fx - pad) / drawSize) * 320;
          const v = ((fy - pad) / drawSize) * 320;
          if (u >= 0 && u <= 320 && v >= 0 && v <= 320 && isInsideFDBaseMark(u, v)) {
            hits += 1;
          }
        }
      }
      const alpha = Math.round((hits / (samples * samples)) * 255);
      const offset = (py * size + px) * 4;
      rgba[offset] = 0;
      rgba[offset + 1] = 0;
      rgba[offset + 2] = 0;
      rgba[offset + 3] = alpha;
    }
  }
  return encodeRgbaPng(size, size, rgba);
}

// 1. Always generate trayTemplate.png (18x18) & trayTemplate@2x.png (36x36)
fs.writeFileSync(path.join(buildDir, "trayTemplate.png"), renderTrayTemplatePng(18));
fs.writeFileSync(path.join(buildDir, "trayTemplate@2x.png"), renderTrayTemplatePng(36));

// 2. Generate icon.png (512x512) and icon.icns using macOS `sips` + `iconutil`
if (process.platform === "darwin") {
  const iconPng = path.join(buildDir, "icon.png");
  execFileSync("sips", ["-z", "512", "512", sourceIcon, "--out", iconPng], { stdio: "pipe" });

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-iconset-"));
  const iconsetDir = path.join(tmpRoot, "FDBase.iconset");
  fs.mkdirSync(iconsetDir, { recursive: true });

  const sizes = [
    [16, "icon_16x16.png"],
    [32, "icon_16x16@2x.png"],
    [32, "icon_32x32.png"],
    [64, "icon_32x32@2x.png"],
    [128, "icon_128x128.png"],
    [256, "icon_128x128@2x.png"],
    [256, "icon_256x256.png"],
    [512, "icon_256x256@2x.png"],
    [512, "icon_512x512.png"],
    [1024, "icon_512x512@2x.png"],
  ];

  try {
    for (const [dim, filename] of sizes) {
      const outPath = path.join(iconsetDir, filename);
      execFileSync("sips", ["-z", String(dim), String(dim), sourceIcon, "--out", outPath], {
        stdio: "pipe",
      });
    }
    const icnsPath = path.join(buildDir, "icon.icns");
    execFileSync("iconutil", ["-c", "icns", iconsetDir, "-o", icnsPath], { stdio: "pipe" });
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
} else {
  // Non-macOS fallback: copy 1024px PNG as icon.png so Linux/CI builds still succeed.
  fs.copyFileSync(sourceIcon, path.join(buildDir, "icon.png"));
}

console.log("gen-icons: generated desktop/build/{icon.icns,icon.png,trayTemplate.png,trayTemplate@2x.png}");
