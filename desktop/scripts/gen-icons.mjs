#!/usr/bin/env node
/**
 * Generates FDBase Desktop packaging icon assets from `fdbase/brand/fdbase-icon-dark-1024.png`:
 * - desktop/build/icon.png (1024x1024 RGBA PNG with macOS Big Sur+ HIG ~10% outer padding)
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

// --- Minimal CRC32 + RGBA PNG encoder/decoder (zero external dependencies) ---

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

function paethPredictor(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

function decodeRgbaPng(pngBuf) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  if (!pngBuf.subarray(0, 8).equals(sig)) {
    throw new Error("Invalid PNG signature");
  }
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  const idatChunks = [];
  let offset = 8;
  while (offset + 8 <= pngBuf.length) {
    const len = pngBuf.readUInt32BE(offset);
    const type = pngBuf.toString("ascii", offset + 4, offset + 8);
    const data = pngBuf.subarray(offset + 8, offset + 8 + len);
    if (type === "IHDR") {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
    } else if (type === "IDAT") {
      idatChunks.push(data);
    } else if (type === "IEND") {
      break;
    }
    offset += 12 + len;
  }
  if (bitDepth !== 8 || (colorType !== 6 && colorType !== 2)) {
    throw new Error(`Unsupported PNG format (bitDepth=${bitDepth}, colorType=${colorType})`);
  }
  const bpp = colorType === 6 ? 4 : 3;
  const inflated = zlib.inflateSync(Buffer.concat(idatChunks));
  const rowBytes = width * bpp;
  const unfilt = Buffer.alloc(height * rowBytes);
  for (let y = 0; y < height; y++) {
    const filter = inflated[y * (rowBytes + 1)];
    const srcStart = y * (rowBytes + 1) + 1;
    const dstStart = y * rowBytes;
    for (let x = 0; x < rowBytes; x++) {
      const rawByte = inflated[srcStart + x];
      const left = x >= bpp ? unfilt[dstStart + x - bpp] : 0;
      const up = y > 0 ? unfilt[dstStart - rowBytes + x] : 0;
      const upLeft = y > 0 && x >= bpp ? unfilt[dstStart - rowBytes + x - bpp] : 0;
      let val = rawByte;
      if (filter === 1) val = (rawByte + left) & 0xff;
      else if (filter === 2) val = (rawByte + up) & 0xff;
      else if (filter === 3) val = (rawByte + ((left + up) >>> 1)) & 0xff;
      else if (filter === 4) val = (rawByte + paethPredictor(left, up, upLeft)) & 0xff;
      unfilt[dstStart + x] = val;
    }
  }
  if (colorType === 6) {
    return { width, height, rgba: unfilt };
  }
  const rgba = Buffer.alloc(width * height * 4);
  for (let i = 0, j = 0; i < unfilt.length; i += 3, j += 4) {
    rgba[j] = unfilt[i];
    rgba[j + 1] = unfilt[i + 1];
    rgba[j + 2] = unfilt[i + 2];
    rgba[j + 3] = 255;
  }
  return { width, height, rgba };
}

/**
 * Centers an RGBA PNG buffer inside a transparent `targetSize x targetSize` canvas
 * to meet macOS Big Sur+ HIG icon grid (~824x824 visual squircle inside 1024x1024).
 */
function padPngTransparent(inputPngPath, targetSize) {
  const { width, height, rgba } = decodeRgbaPng(fs.readFileSync(inputPngPath));
  const out = Buffer.alloc(targetSize * targetSize * 4); // zeroed = transparent
  const offsetX = Math.floor((targetSize - width) / 2);
  const offsetY = Math.floor((targetSize - height) / 2);
  for (let y = 0; y < height; y++) {
    const dstY = offsetY + y;
    if (dstY < 0 || dstY >= targetSize) continue;
    for (let x = 0; x < width; x++) {
      const dstX = offsetX + x;
      if (dstX < 0 || dstX >= targetSize) continue;
      const srcIdx = (y * width + x) * 4;
      const dstIdx = (dstY * targetSize + dstX) * 4;
      out[dstIdx] = rgba[srcIdx];
      out[dstIdx + 1] = rgba[srcIdx + 1];
      out[dstIdx + 2] = rgba[srcIdx + 2];
      out[dstIdx + 3] = rgba[srcIdx + 3];
    }
  }
  return encodeRgbaPng(targetSize, targetSize, out);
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
 * Evaluates whether normalized point (u, v) in [0, 320]^2 falls inside the exact FDBase mark
 * (`brand/fdbase-mark-dark.svg`: outer L-frame with clean circular + rectangular cutout + bottom-right node block).
 */
function isInsideFDBaseMark(x, y) {
  // Coordinates in original 512 space translated by (-96, -96) -> [10, 310] inside 320x320.
  const px = x + 96;
  const py = y + 96;

  // Outer rounded square [106..406] with corner radius 54 (clips all 4 corners cleanly).
  const outer = sdRoundedBox(px, py, 256, 256, 150, 150, 54);
  if (outer > 0) {
    return false;
  }

  // Exact upper-left frame cutout from SVG:
  // `L 406 224 L 352 224 A 128 128 0 0 0 224 352 L 224 406`
  // Everything below y=224 for x>=352, right of x=224 for y>=352, or inside the r=128 arc is excluded.
  const inRightCutout = px >= 352 && py > 224;
  const inBottomCutout = py >= 352 && px > 224;
  const inArcCutout = px > 224 && py > 224 && Math.hypot(px - 352, py - 352) < 128;
  const inUpperLeftFrame = !(inRightCutout || inBottomCutout || inArcCutout);

  // Inner bottom-right node block:
  // `M 268 352 A 84 84 0 0 1 352 268 L 406 268 L 406 352 C ... 352 406 L 268 406 Z`
  // Outer bottom-right corner radius r=54 is already enforced by `outer <= 0` above.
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
 * Renders a crisp 8x8 supersampled monochrome black-with-alpha template PNG for macOS tray.
 */
function renderTrayTemplatePng(size) {
  const rgba = Buffer.alloc(size * size * 4);
  const pad = size * 0.06;
  const drawSize = size - pad * 2;
  const samples = 8;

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

// 1. Always generate crisp trayTemplate.png (18x18) & trayTemplate@2x.png (36x36)
fs.writeFileSync(path.join(buildDir, "trayTemplate.png"), renderTrayTemplatePng(18));
fs.writeFileSync(path.join(buildDir, "trayTemplate@2x.png"), renderTrayTemplatePng(36));

// 2. Generate HIG-padded 1024x1024 icon.png and multi-resolution icon.icns on macOS
if (process.platform === "darwin") {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-iconset-"));
  const iconsetDir = path.join(tmpRoot, "FDBase.iconset");
  fs.mkdirSync(iconsetDir, { recursive: true });

  try {
    // Source SVG squircle occupies [16..496]/512 (~93.75% of canvas). Scaling to 880px inside 1024px
    // yields an ~825px visual squircle with ~99.5px transparent margin on every side (macOS Big Sur+ HIG).
    const scaledInner = path.join(tmpRoot, "inner-880.png");
    execFileSync("sips", ["-z", "880", "880", sourceIcon, "--out", scaledInner], { stdio: "pipe" });

    const iconPng = path.join(buildDir, "icon.png");
    fs.writeFileSync(iconPng, padPngTransparent(scaledInner, 1024));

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

    for (const [dim, filename] of sizes) {
      const outPath = path.join(iconsetDir, filename);
      execFileSync("sips", ["-z", String(dim), String(dim), iconPng, "--out", outPath], {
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

console.log("gen-icons: generated desktop/build/{icon.icns,icon.png(1024 HIG),trayTemplate.png,trayTemplate@2x.png}");
