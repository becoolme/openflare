// facade-images transform engine — vendored jSquash WASM codecs plus a
// pure-TS RGBA op pipeline. Speaks ImageData-shaped frames
// ({data: Uint8ClampedArray RGBA, width, height}); every op allocates a
// fresh frame so the transform chain stays linear and predictable.
//
// Codecs are `WebAssembly.Module`s imported by name — workerd's
// `wasm = embed` module form, which needs no `unsafe_eval` (compilation
// happened at config-assemble time). Emscripten factories are
// instantiated through the `instantiateWasm` override the jSquash
// packages were designed around; wasm-bindgen modules get their own
// `init(Module)` entry.
import initResizeWasm, {
  resize as wasmResize,
} from "../third_party/jsquash/resize/squoosh_resize.js";
import resizeWasmBytes from "../third_party/jsquash/resize/squoosh_resize_bg.wasm";
import initPngWasm, {
  decode as pngDecodeWasm,
  encode as pngEncodeWasm,
} from "../third_party/jsquash/png/squoosh_png.js";
import pngWasmBytes from "../third_party/jsquash/png/squoosh_png_bg.wasm";
import mozjpegDecFactory from "../third_party/jsquash/jpeg/mozjpeg_dec.js";
import mozjpegDecWasmBytes from "../third_party/jsquash/jpeg/mozjpeg_dec.wasm";
import mozjpegEncFactory from "../third_party/jsquash/jpeg/mozjpeg_enc.js";
import mozjpegEncWasmBytes from "../third_party/jsquash/jpeg/mozjpeg_enc.wasm";
import webpDecFactory from "../third_party/jsquash/webp/webp_dec.js";
import webpDecWasmBytes from "../third_party/jsquash/webp/webp_dec.wasm";
import webpEncFactory from "../third_party/jsquash/webp/webp_enc_simd.js";
import webpEncWasmBytes from "../third_party/jsquash/webp/webp_enc_simd.wasm";
import avifDecFactory from "../third_party/jsquash/avif/avif_dec.js";
import avifDecWasmBytes from "../third_party/jsquash/avif/avif_dec.wasm";
import avifEncFactory from "../third_party/jsquash/avif/avif_enc.js";
import avifEncWasmBytes from "../third_party/jsquash/avif/avif_enc.wasm";
import { decodeBmp, decodeGif } from "./images-decode.js";
import {
  EngineError,
  IMAGES_TRANSFORM_MAX_PIXELS,
  sniffImage,
  type ImageDataLike,
} from "./images-wire.js";

export { EngineError };
export type { ImageDataLike };

// jSquash codecs return `ImageData` instances; workerd has no DOM
// `ImageData` global, so provide the structural twin they expect.
declare global {
  // eslint-disable-next-line no-var
  var ImageData: { new (data: Uint8ClampedArray, width: number, height: number): ImageDataLike } | undefined;
}
if (typeof globalThis.ImageData === "undefined") {
  (globalThis as Record<string, unknown>).ImageData = class {
    data: Uint8ClampedArray;
    width: number;
    height: number;
    constructor(data: Uint8ClampedArray, width: number, height: number) {
      this.data = data;
      this.width = width;
      this.height = height;
    }
  };
}

/** jSquash initEmscriptenModule — the override hook the codecs ship for
 * Cloudflare Workers: a caller-supplied `WebAssembly.Module` replaces
 * the fetch/compile path entirely. */
function instantiateEmscripten(
  factory: (opts: Record<string, unknown>) => { ready: Promise<unknown>; [k: string]: unknown },
  wasmModule: WebAssembly.Module,
): Promise<{ ready: Promise<unknown>; [k: string]: unknown }> {
  const mod = factory({
    noInitialRun: true,
    instantiateWasm: (
      imports: WebAssembly.Imports,
      callback: (i: WebAssembly.Instance) => void,
    ) => {
      const instance = new WebAssembly.Instance(wasmModule, imports);
      callback(instance);
      return instance.exports;
    },
  });
  return Promise.resolve(mod.ready).then(() => mod);
}



// ---- lazy WASM singletons -------------------------------------------
// Instantiation is request-scoped by laziness: the first transform pays
// the init; later invocations on the same isolate hit the ready promise.
let engineInit: Promise<void> | null = null;
let jpegDec: Record<string, (...a: unknown[]) => unknown>;
let jpegEnc: Record<string, (...a: unknown[]) => unknown>;
let webpDec: Record<string, (...a: unknown[]) => unknown>;
let webpEnc: Record<string, (...a: unknown[]) => unknown>;
let avifDec: Record<string, (...a: unknown[]) => unknown>;
let avifEnc: Record<string, (...a: unknown[]) => unknown>;

const RESIZE_METHODS = ["triangle", "catrom", "mitchell", "lanczos3"];

async function ensureEngine(): Promise<void> {
  if (!engineInit) {
    engineInit = (async () => {
      await Promise.all([
        initResizeWasm(resizeWasmBytes as unknown as WebAssembly.Module),
        initPngWasm(pngWasmBytes as unknown as WebAssembly.Module),
      ]);
      [jpegDec, jpegEnc, webpDec, webpEnc, avifDec, avifEnc] = await Promise.all([
        instantiateEmscripten(mozjpegDecFactory, mozjpegDecWasmBytes as unknown as WebAssembly.Module),
        instantiateEmscripten(mozjpegEncFactory, mozjpegEncWasmBytes as unknown as WebAssembly.Module),
        instantiateEmscripten(webpDecFactory, webpDecWasmBytes as unknown as WebAssembly.Module),
        instantiateEmscripten(webpEncFactory, webpEncWasmBytes as unknown as WebAssembly.Module),
        instantiateEmscripten(avifDecFactory, avifDecWasmBytes as unknown as WebAssembly.Module),
        instantiateEmscripten(avifEncFactory, avifEncWasmBytes as unknown as WebAssembly.Module),
      ]);
    })();
  }
  return engineInit;
}

function frame(data: Uint8ClampedArray | Uint8Array, width: number, height: number): ImageDataLike {
  return { data: data instanceof Uint8ClampedArray ? data : new Uint8ClampedArray(data.buffer, data.byteOffset, data.length), width, height };
}

// ---- decode ----------------------------------------------------------
/** Decode a full container to RGBA. `format` is the sniffer result —
 * decode trusts it (the wire layer already rejected unknowns).
 *
 * Every codec allocates a `width*height*4` RGBA frame as its first
 * step, so the declared container dimensions are checked against
 * `maxPixels` before the decode call: a small compressed file claiming
 * huge dimensions must be refused before the allocation, not after. A
 * header that carries no usable dimensions fails closed instead of
 * running the codec unbounded, and the decoded frame is checked once
 * more as a backstop. */
export async function decodeImage(
  bytes: Uint8Array,
  format: string,
  maxPixels: number = IMAGES_TRANSFORM_MAX_PIXELS,
): Promise<ImageDataLike> {
  const declared = sniffImage(bytes);
  if (declared && declared.format === format) {
    if (declared.width <= 0 || declared.height <= 0) {
      throw new EngineError(9420, `images: ${format} header has no usable dimensions`);
    }
    if (declared.width * declared.height > maxPixels) {
      throw new EngineError(9401, `images: ${format} source exceeds the transform pixel cap`);
    }
  }
  await ensureEngine();
  let out: ImageDataLike | null | undefined;
  switch (format) {
    case "jpeg":
      out = jpegDec.decode(bytes, false) as ImageDataLike | undefined;
      break;
    case "png":
      out = pngDecodeWasm(bytes) as ImageDataLike | undefined;
      break;
    case "webp":
      out = webpDec.decode(bytes) as ImageDataLike | undefined;
      break;
    case "avif":
      out = avifDec.decode(bytes, 8) as ImageDataLike | undefined;
      break;
    case "gif":
      // First frame only — multi-frame `anim` is rejected upstream.
      out = decodeGif(bytes, maxPixels);
      break;
    case "bmp":
      out = decodeBmp(bytes, maxPixels);
      break;
    default:
      // svg has no vendored decoder — fail closed upstream of
      // a silent identity render.
      throw new EngineError(9401, `images: ${format} decode is not supported by the vendored engine`);
  }
  if (!out || !(out.data instanceof Uint8ClampedArray)) {
    throw new EngineError(9420, `images: ${format} decode failed (corrupt or unsupported variant)`);
  }
  if (!out.width || !out.height) {
    throw new EngineError(9420, `images: ${format} decode produced an empty frame`);
  }
  if (out.width * out.height > maxPixels) {
    throw new EngineError(9401, `images: ${format} decoded frame exceeds the transform pixel cap`);
  }
  return out;
}

// ---- encode ----------------------------------------------------------
export const ENCODE_FORMATS = ["jpeg", "png", "webp", "avif", "rgb", "rgba"] as const;
export type EncodeFormat = (typeof ENCODE_FORMATS)[number];

const JPEG_OPTIONS = {
  baseline: false,
  arithmetic: false,
  progressive: true,
  optimize_coding: true,
  smoothing: 0,
  color_space: 3,
  quant_table: 3,
  trellis_multipass: false,
  trellis_opt_zero: false,
  trellis_opt_table: false,
  trellis_loops: 1,
  auto_subsample: true,
  chroma_subsample: 2,
  separate_chroma_quality: false,
  chroma_quality: 75,
};

const WEBP_OPTIONS = {
  target_size: 0,
  target_PSNR: 0,
  method: 4,
  sns_strength: 50,
  filter_strength: 60,
  filter_sharpness: 0,
  filter_type: 1,
  partitions: 0,
  segments: 4,
  pass: 1,
  show_compressed: 0,
  preprocessing: 0,
  autofilter: 0,
  partition_limit: 0,
  alpha_compression: 1,
  alpha_filtering: 1,
  alpha_quality: 100,
  lossless: 0,
  exact: 0,
  image_hint: 0,
  emulate_jpeg_size: 0,
  thread_level: 0,
  low_memory: 0,
  near_lossless: 100,
  use_delta_palette: 0,
  use_sharp_yuv: 0,
};

/** Encode an RGBA frame. `quality` is CF's 1-100 scale. */
export async function encodeImage(
  img: ImageDataLike,
  format: string,
  quality = 85,
): Promise<{ bytes: Uint8Array; contentType: string }> {
  await ensureEngine();
  switch (format) {
    case "jpeg": {
      const out = jpegEnc.encode(
        img.data,
        img.width,
        img.height,
        { ...JPEG_OPTIONS, quality: Math.max(1, Math.min(100, quality)), chroma_quality: Math.max(1, Math.min(100, quality)) },
      ) as Uint8Array | undefined;
      if (!out) throw new EngineError(9523, "images: jpeg encode failed");
      return { bytes: out, contentType: "image/jpeg" };
    }
    case "png": {
      const out = pngEncodeWasm(new Uint8Array(img.data.buffer.slice(0)), img.width, img.height, 8) as ArrayBuffer | undefined;
      if (!out) throw new EngineError(9523, "images: png encode failed");
      return { bytes: new Uint8Array(out), contentType: "image/png" };
    }
    case "webp": {
      const out = webpEnc.encode(
        img.data,
        img.width,
        img.height,
        { ...WEBP_OPTIONS, quality: Math.max(1, Math.min(100, quality)) },
      ) as Uint8Array | undefined;
      if (!out) throw new EngineError(9523, "images: webp encode failed");
      return { bytes: out, contentType: "image/webp" };
    }
    case "rgb": {
      const out = new Uint8Array(img.width * img.height * 3);
      for (let i = 0, j = 0; i < out.length; i += 3, j += 4) {
        out[i] = img.data[j];
        out[i + 1] = img.data[j + 1];
        out[i + 2] = img.data[j + 2];
      }
      return { bytes: out, contentType: "application/octet-stream" };
    }
    case "rgba":
      return { bytes: new Uint8Array(img.data.buffer.slice(0)), contentType: "application/octet-stream" };
    case "avif": {
      // Single-threaded encoder (the mt variant needs Worker threads
      // workerd does not provide); speed 6 / subsample 4:2:0 matches
      // the package's CF-flavoured defaults.
      const out = avifEnc.encode(
        new Uint8Array(img.data.buffer, img.data.byteOffset, img.data.length),
        img.width,
        img.height,
        {
          quality: Math.max(0, Math.min(100, quality)),
          qualityAlpha: -1,
          denoiseLevel: 0,
          tileColsLog2: 0,
          tileRowsLog2: 0,
          speed: 6,
          subsample: 1,
          chromaDeltaQ: false,
          sharpness: 0,
          tune: 0,
          enableSharpYUV: false,
          bitDepth: 8,
          lossless: false,
        },
      ) as Uint8Array | undefined;
      if (!out) throw new EngineError(9523, "images: avif encode failed");
      return { bytes: out, contentType: "image/avif" };
    }
    default:
      // gif output has no vendored encoder — fail closed.
      throw new EngineError(9401, `images: ${format} output is not supported by the vendored engine`);
  }
}

// ---- geometry --------------------------------------------------------
export function cropImage(img: ImageDataLike, x: number, y: number, w: number, h: number): ImageDataLike {
  x = Math.max(0, Math.min(img.width, Math.floor(x)));
  y = Math.max(0, Math.min(img.height, Math.floor(y)));
  w = Math.max(1, Math.min(img.width - x, Math.floor(w)));
  h = Math.max(1, Math.min(img.height - y, Math.floor(h)));
  const out = new Uint8ClampedArray(w * h * 4);
  for (let row = 0; row < h; row++) {
    out.set(img.data.subarray(((y + row) * img.width + x) * 4, ((y + row) * img.width + x + w) * 4), row * w * 4);
  }
  return frame(out, w, h);
}

export function padImage(
  img: ImageDataLike,
  left: number,
  top: number,
  right: number,
  bottom: number,
  color: [number, number, number, number],
): ImageDataLike {
  const w = img.width + left + right;
  const h = img.height + top + bottom;
  const out = new Uint8ClampedArray(w * h * 4);
  for (let i = 0; i < out.length; i += 4) {
    out[i] = color[0];
    out[i + 1] = color[1];
    out[i + 2] = color[2];
    out[i + 3] = color[3];
  }
  for (let row = 0; row < img.height; row++) {
    out.set(img.data.subarray(row * img.width * 4, (row + 1) * img.width * 4), ((top + row) * w + left) * 4);
  }
  return frame(out, w, h);
}

/** Resize to exact dims via the jSquash lanczos3 kernel. */
export async function resizeExact(img: ImageDataLike, w: number, h: number): Promise<ImageDataLike> {
  await ensureEngine();
  if (w === img.width && h === img.height) return img;
  const outW = Math.max(1, Math.round(w));
  const outH = Math.max(1, Math.round(h));
  const out = wasmResize(
    new Uint8Array(img.data.buffer, img.data.byteOffset, img.data.length),
    img.width,
    img.height,
    outW,
    outH,
    RESIZE_METHODS.indexOf("lanczos3"),
    true,
    true,
  ) as Uint8ClampedArray | undefined;
  if (!out || !(out instanceof Uint8ClampedArray)) {
    throw new EngineError(9523, "images: resize failed");
  }
  return frame(out, outW, outH);
}

export function flipImage(img: ImageDataLike, mode: "h" | "v" | "hv"): ImageDataLike {
  const { width: w, height: h } = img;
  const out = new Uint8ClampedArray(img.data.length);
  const hFlip = mode === "h" || mode === "hv";
  const vFlip = mode === "v" || mode === "hv";
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const sx = hFlip ? w - 1 - x : x;
      const sy = vFlip ? h - 1 - y : y;
      out.set(img.data.subarray((sy * w + sx) * 4, (sy * w + sx) * 4 + 4), (y * w + x) * 4);
    }
  }
  return frame(out, w, h);
}

export function rotateImage(img: ImageDataLike, deg: 90 | 180 | 270): ImageDataLike {
  const { width: w, height: h } = img;
  const [ow, oh] = deg === 180 ? [w, h] : [h, w];
  const out = new Uint8ClampedArray(img.data.length);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      let dx: number, dy: number;
      if (deg === 90) { dx = h - 1 - y; dy = x; }
      else if (deg === 180) { dx = w - 1 - x; dy = h - 1 - y; }
      else { dx = y; dy = w - 1 - x; }
      out.set(img.data.subarray((y * w + x) * 4, (y * w + x) * 4 + 4), (dy * ow + dx) * 4);
    }
  }
  return frame(out, ow, oh);
}

// ---- effects ---------------------------------------------------------
// CF's blur/sharpen/color ops run on the decoded frame; these are plain
// per-pixel/separable convolutions — documented approximations of the
// production pipeline (see docs/bindings/images.md "Known differences").

export function blurImage(img: ImageDataLike, sigma: number): ImageDataLike {
  // 3 box-blur passes approximate a gaussian; radius clamps work.
  const radius = Math.max(1, Math.min(125, Math.round(sigma / 2)));
  const { width: w, height: h } = img;
  let src = img.data;
  for (let pass = 0; pass < 3; pass++) {
    const tmp = new Uint8ClampedArray(src.length);
    for (let y = 0; y < h; y++) {
      const sum = [0, 0, 0, 0];
      let count = 0;
      for (let x = -radius; x <= radius; x++) {
        if (x >= 0 && x < w) {
          const i = (y * w + x) * 4;
          sum[0] += src[i]; sum[1] += src[i + 1]; sum[2] += src[i + 2]; sum[3] += src[i + 3];
          count++;
        }
      }
      for (let x = 0; x < w; x++) {
        const o = (y * w + x) * 4;
        tmp[o] = sum[0] / count; tmp[o + 1] = sum[1] / count;
        tmp[o + 2] = sum[2] / count; tmp[o + 3] = sum[3] / count;
        const add = x + radius + 1;
        const sub = x - radius;
        if (add < w) {
          const i = (y * w + add) * 4;
          sum[0] += src[i]; sum[1] += src[i + 1]; sum[2] += src[i + 2]; sum[3] += src[i + 3];
          count++;
        }
        if (sub >= 0) {
          const i = (y * w + sub) * 4;
          sum[0] -= src[i]; sum[1] -= src[i + 1]; sum[2] -= src[i + 2]; sum[3] -= src[i + 3];
          count--;
        }
      }
    }
    const dst = new Uint8ClampedArray(src.length);
    for (let x = 0; x < w; x++) {
      const sum = [0, 0, 0, 0];
      let count = 0;
      for (let y = -radius; y <= radius; y++) {
        if (y >= 0 && y < h) {
          const i = (y * w + x) * 4;
          sum[0] += tmp[i]; sum[1] += tmp[i + 1]; sum[2] += tmp[i + 2]; sum[3] += tmp[i + 3];
          count++;
        }
      }
      for (let y = 0; y < h; y++) {
        const o = (y * w + x) * 4;
        dst[o] = sum[0] / count; dst[o + 1] = sum[1] / count;
        dst[o + 2] = sum[2] / count; dst[o + 3] = sum[3] / count;
        const add = y + radius + 1;
        const sub = y - radius;
        if (add < h) {
          const i = (add * w + x) * 4;
          sum[0] += tmp[i]; sum[1] += tmp[i + 1]; sum[2] += tmp[i + 2]; sum[3] += tmp[i + 3];
          count++;
        }
        if (sub >= 0) {
          const i = (sub * w + x) * 4;
          sum[0] -= tmp[i]; sum[1] -= tmp[i + 1]; sum[2] -= tmp[i + 2]; sum[3] -= tmp[i + 3];
          count--;
        }
      }
    }
    src = dst;
  }
  return frame(src, w, h);
}

/** Uniform 3x3 mean — the literal box blur upstream documents for
 * `sharpen` box mode ("averaging each pixel with its eight surrounding
 * pixels"). Edge taps are skipped and the divisor renormalized. */
function boxBlur3(img: ImageDataLike): ImageDataLike {
  const { width: w, height: h, data: src } = img;
  const out = new Uint8ClampedArray(src.length);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      let r = 0, g = 0, b = 0, n = 0;
      for (let dy = -1; dy <= 1; dy++) {
        const yy = y + dy;
        if (yy < 0 || yy >= h) continue;
        for (let dx = -1; dx <= 1; dx++) {
          const xx = x + dx;
          if (xx < 0 || xx >= w) continue;
          const i = (yy * w + xx) * 4;
          r += src[i]; g += src[i + 1]; b += src[i + 2];
          n++;
        }
      }
      const o = (y * w + x) * 4;
      out[o] = r / n; out[o + 1] = g / n; out[o + 2] = b / n;
      out[o + 3] = src[o + 3];
    }
  }
  return frame(out, w, h);
}

/** True Gaussian blur — separable kernel, radius = ceil(3*sigma).
 * Out-of-bounds taps are skipped and the surviving weight
 * renormalized, so edges neither darken nor bleed. The first pass
 * keeps only the lines the second pass can still reach in a ring
 * buffer and slides along the longer axis, so the Float64 scratch
 * spans 2*radius+1 lines of the shorter axis instead of a full frame
 * (32 bytes per pixel) beside the RGBA source. */
export function gaussianBlur(img: ImageDataLike, sigma: number): ImageDataLike {
  const { width: w, height: h, data: src } = img;
  const radius = Math.max(1, Math.ceil(3 * sigma));
  const kernel = new Float64Array(2 * radius + 1);
  let ksum = 0;
  for (let i = -radius; i <= radius; i++) {
    const v = Math.exp(-(i * i) / (2 * sigma * sigma));
    kernel[i + radius] = v;
    ksum += v;
  }
  for (let i = 0; i < kernel.length; i++) kernel[i] /= ksum;
  // Stream along rows when the frame is at least as tall as it is
  // wide, along columns otherwise. Either way a line holds `len`
  // pixels of the shorter axis, addressed as `line * lineStride +
  // pixel * pixelStride` (RGBA elements), so the ring is at most
  // (2*radius+1) * min(w,h) * 4 floats even for a 16Mx1 frame.
  const byRows = h >= w;
  const len = byRows ? w : h;
  const outer = byRows ? h : w;
  const lineStride = byRows ? w * 4 : 4;
  const pixelStride = byRows ? 4 : w * 4;
  const ringLines = Math.max(1, Math.min(2 * radius + 1, outer));
  const ring = new Float64Array(ringLines * len * 4);
  let blurredThrough = 0;
  const blurLine = (line: number): void => {
    const base = (line % ringLines) * len * 4;
    const lineBase = line * lineStride;
    for (let p = 0; p < len; p++) {
      let r = 0, g = 0, b = 0, wsum = 0;
      for (let k = -radius; k <= radius; k++) {
        const pp = p + k;
        if (pp < 0 || pp >= len) continue;
        const kv = kernel[k + radius];
        const i = lineBase + pp * pixelStride;
        r += src[i] * kv; g += src[i + 1] * kv; b += src[i + 2] * kv;
        wsum += kv;
      }
      const o = base + p * 4;
      ring[o] = r / wsum; ring[o + 1] = g / wsum; ring[o + 2] = b / wsum;
    }
  };
  const out = new Uint8ClampedArray(src.length);
  for (let line = 0; line < outer; line++) {
    const last = Math.min(outer - 1, line + radius);
    while (blurredThrough <= last) blurLine(blurredThrough++);
    const lineBase = line * lineStride;
    for (let p = 0; p < len; p++) {
      let r = 0, g = 0, b = 0, wsum = 0;
      for (let k = -radius; k <= radius; k++) {
        const ll = line + k;
        if (ll < 0 || ll >= outer) continue;
        const kv = kernel[k + radius];
        const i = (ll % ringLines) * len * 4 + p * 4;
        r += ring[i] * kv; g += ring[i + 1] * kv; b += ring[i + 2] * kv;
        wsum += kv;
      }
      const o = lineBase + p * pixelStride;
      out[o] = r / wsum; out[o + 1] = g / wsum; out[o + 2] = b / wsum;
      out[o + 3] = src[o + 3];
    }
  }
  return frame(out, w, h);
}

/** Unsharp-mask core: out = orig + amount·(orig - blur) per RGB
 * channel, gated on |orig - blur| >= threshold (upstream `threshold`
 * semantics — low-contrast detail is left alone). */
function unsharpMask(
  img: ImageDataLike,
  blurred: ImageDataLike,
  amount: number,
  threshold: number,
): ImageDataLike {
  const out = new Uint8ClampedArray(img.data.length);
  for (let i = 0; i < out.length; i += 4) {
    for (let c = 0; c < 3; c++) {
      const d = img.data[i + c] - blurred.data[i + c];
      out[i + c] = Math.abs(d) >= threshold ? img.data[i + c] + amount * d : img.data[i + c];
    }
    out[i + 3] = img.data[i + 3];
  }
  return frame(out, img.width, img.height);
}

export function sharpenImage(img: ImageDataLike, amount: number): ImageDataLike {
  return unsharpMask(img, boxBlur3(img), Math.max(0, Math.min(10, amount)), 0);
}

/** `sharpen={mode:"gaussian",...}` — unsharp mask over a true Gaussian
 * blur (sigma 0<..<=5) with the upstream per-channel threshold gate. */
export function gaussianSharpenImage(
  img: ImageDataLike,
  amount: number,
  sigma: number,
  threshold: number,
): ImageDataLike {
  return unsharpMask(
    img,
    gaussianBlur(img, sigma),
    Math.max(0, Math.min(10, amount)),
    Math.max(0, Math.min(255, Math.round(threshold))),
  );
}

export function adjustImage(
  img: ImageDataLike,
  { brightness, contrast, gamma, saturation }: { brightness?: number; contrast?: number; gamma?: number; saturation?: number },
): ImageDataLike {
  const lut = new Uint8ClampedArray(256);
  const g = gamma !== undefined && gamma > 0 ? 1 / gamma : 1;
  const c = contrast !== undefined ? Math.tan(((contrast - 1) * Math.PI) / 4 + Math.PI / 4) * 0.5 + 0.5 : 1;
  const b = brightness ?? 1;
  for (let i = 0; i < 256; i++) {
    let v = Math.pow(i / 255, g) * 255; // gamma
    v = (v - 128) * c + 128; // contrast around mid-grey
    v *= b; // brightness multiplier
    lut[i] = v;
  }
  const out = new Uint8ClampedArray(img.data.length);
  for (let i = 0; i < out.length; i += 4) {
    let r = lut[img.data[i]];
    let gch = lut[img.data[i + 1]];
    let bl = lut[img.data[i + 2]];
    if (saturation !== undefined) {
      const luma = 0.2126 * r + 0.7152 * gch + 0.0722 * bl;
      r = luma + (r - luma) * saturation;
      gch = luma + (gch - luma) * saturation;
      bl = luma + (bl - luma) * saturation;
    }
    out[i] = r; out[i + 1] = gch; out[i + 2] = bl;
    out[i + 3] = img.data[i + 3];
  }
  return frame(out, img.width, img.height);
}

// ---- compositing ------------------------------------------------------
const COMPOSITE_MODES = ["over", "in", "atop", "out", "xor", "lighter"] as const;
export type CompositeMode = (typeof COMPOSITE_MODES)[number];

/** Porter–Duff composite of `over` onto `base` at (dx,dy) with global
 * `opacity` (0..1). Standard non-premultiplied math, straight alpha. */
export function composite(
  base: ImageDataLike,
  over: ImageDataLike,
  dx: number,
  dy: number,
  opacity = 1,
  mode: CompositeMode = "over",
): void {
  const sx = Math.max(0, -dx);
  const sy = Math.max(0, -dy);
  const ex = Math.min(over.width, base.width - dx);
  const ey = Math.min(over.height, base.height - dy);
  for (let y = sy; y < ey; y++) {
    for (let x = sx; x < ex; x++) {
      const si = (y * over.width + x) * 4;
      const di = ((y + dy) * base.width + (x + dx)) * 4;
      const sa = (over.data[si + 3] / 255) * opacity;
      const da = base.data[di + 3] / 255;
      let fa: number, fb: number; // source/dest coverage factors
      switch (mode) {
        case "over": fa = 1; fb = 1 - sa; break;
        case "in": fa = da; fb = 0; break;
        case "atop": fa = da; fb = 1 - sa; break;
        case "out": fa = 1 - da; fb = 0; break;
        case "xor": fa = 1 - da; fb = 1 - sa; break;
        case "lighter": fa = 1; fb = 1; break;
      }
      const outA = fa * sa + fb * da;
      if (mode === "lighter") {
        // plus-lighter: pure additive, channels clamp — not normalized.
        for (let c = 0; c < 3; c++) {
          base.data[di + c] = Math.min(
            255,
            over.data[si + c] * sa + base.data[di + c] * da,
          );
        }
        base.data[di + 3] = Math.min(255, (sa + da) * 255);
        continue;
      }
      for (let c = 0; c < 3; c++) {
        base.data[di + c] =
          outA <= 1e-9
            ? 0
            : (over.data[si + c] * sa * fa + base.data[di + c] * da * fb) / outA;
      }
      base.data[di + 3] = Math.min(255, outA * 255);
    }
  }
}

/** Composite with tiling for `repeat` ('x' | 'y' | 'xy' | true).
 * No position keys centers the overlay on the base (upstream default). */
export function drawImage(
  base: ImageDataLike,
  over: ImageDataLike,
  { top, left, bottom, right, opacity = 1, repeat, composite: mode = "over" }:
    { top?: number; left?: number; bottom?: number; right?: number; opacity?: number; repeat?: boolean | string; composite?: CompositeMode },
): ImageDataLike {
  const dx = left !== undefined
    ? Math.round(left)
    : right !== undefined
      ? base.width - over.width - Math.round(right)
      : Math.round((base.width - over.width) / 2);
  const dy = top !== undefined
    ? Math.round(top)
    : bottom !== undefined
      ? base.height - over.height - Math.round(bottom)
      : Math.round((base.height - over.height) / 2);
  const repX = repeat === true || repeat === "x" || repeat === "xy";
  const repY = repeat === true || repeat === "y" || repeat === "xy";
  if (!repX && !repY) {
    composite(base, over, dx, dy, opacity, mode);
    return base;
  }
  const startX = repX ? dx % over.width - over.width : dx;
  const startY = repY ? dy % over.height - over.height : dy;
  for (let y = startY; y < base.height; y += repY ? over.height : base.height) {
    for (let x = startX; x < base.width; x += repX ? over.width : base.width) {
      composite(base, over, x, y, opacity, mode);
    }
  }
  return base;
}

// ---- color parsing ----------------------------------------------------
/** Parse `#rgb`, `#rrggbb`, `#rrggbbaa`, `rgb()/rgba()` or a small named
 * set into RGBA bytes; `null` on anything else (fail closed upstream). */
export function parseColor(value: string): [number, number, number, number] | null {
  const v = value.trim().toLowerCase();
  const named: Record<string, [number, number, number, number]> = {
    black: [0, 0, 0, 255],
    white: [255, 255, 255, 255],
    red: [255, 0, 0, 255],
    green: [0, 128, 0, 255],
    blue: [0, 0, 255, 255],
    transparent: [0, 0, 0, 0],
  };
  if (v in named) return named[v];
  const hex = /^#([0-9a-f]{3,8})$/.exec(v);
  if (hex) {
    const h = hex[1];
    if (h.length === 3 || h.length === 4) {
      return [
        parseInt(h[0] + h[0], 16),
        parseInt(h[1] + h[1], 16),
        parseInt(h[2] + h[2], 16),
        h.length === 4 ? parseInt(h[3] + h[3], 16) : 255,
      ];
    }
    if (h.length === 6 || h.length === 8) {
      return [
        parseInt(h.slice(0, 2), 16),
        parseInt(h.slice(2, 4), 16),
        parseInt(h.slice(4, 6), 16),
        h.length === 8 ? parseInt(h.slice(6, 8), 16) : 255,
      ];
    }
  }
  const rgb = /^rgba?\(([^)]+)\)$/.exec(v);
  if (rgb) {
    const parts = rgb[1].split(",").map((s) => parseFloat(s.trim()));
    if (parts.length >= 3 && parts.every((n) => Number.isFinite(n))) {
      return [parts[0], parts[1], parts[2], parts.length > 3 ? Math.round(parts[3] * 255) : 255];
    }
  }
  return null;
}
