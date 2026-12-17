// Structured transform parameters (2026-11-18 "consistent language"
// + 2026-11-19 gaussian sharpen upstream changelogs): object forms of
// sharpen/trim/fit, percentage lengths, new fit modes — asserted on
// real pixels through the vendored engine.
import "./shims/register.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { facadeModule } from "./helpers.mjs";

const { ImagesFacade } = await import(facadeModule("facade-images.js"));
const eng = await import(facadeModule("images-engine.js"));
const { applyTransforms } = await import(facadeModule("images-transform.js"));

const facade = new ImagesFacade({}, {});

function frame(width, height, px) {
  const data = new Uint8ClampedArray(width * height * 4);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const i = (y * width + x) * 4;
      const [r, g, b, a] = px(x, y);
      data[i] = r;
      data[i + 1] = g;
      data[i + 2] = b;
      data[i + 3] = a;
    }
  }
  return { data, width, height };
}

const solid = (w, h, c) => frame(w, h, () => c);

/** Mid-tone step edge — sharpening is measurable on both sides. */
function edgeFrame(w, h) {
  return frame(w, h, (x) => (x < w / 2 ? [100, 100, 100, 255] : [160, 160, 160, 255]));
}

async function transform(srcFrame, ops, fields = {}) {
  const src = await eng.encodeImage(srcFrame, "png", 100);
  const form = new FormData();
  form.append("image", new File([src.bytes], "img", { type: "application/octet-stream" }));
  form.append("transforms", JSON.stringify(ops));
  form.append("output_format", fields.output_format ?? "image/png");
  const resp = await facade.fetch(
    new Request("https://js.images.cloudflare.com/transform", { method: "POST", body: form }),
  );
  return resp;
}

function errCode(resp) {
  const m = /err=(\d+)/.exec(resp.headers.get("cf-images-binding") ?? "");
  return m ? Number(m[1]) : null;
}

async function decode(resp) {
  assert.equal(resp.status, 200);
  return eng.decodeImage(new Uint8Array(await resp.arrayBuffer()), "png");
}

const px = (img, x, y) => [...img.data.subarray((y * img.width + x) * 4, (y * img.width + x) * 4 + 4)];

test("sharpen scalar → unsharp on the step edge; object box equals it", async () => {
  const base = edgeFrame(16, 16);
  const plain = await transform(base, [{ imageIndex: 0, sharpen: 5 }]);
  const plainImg = await decode(plain);
  // Dark side just left of the edge gets darker, bright side brighter.
  assert.ok(px(plainImg, 7, 8)[0] < 100, `left edge px ${px(plainImg, 7, 8)}`);
  assert.ok(px(plainImg, 8, 8)[0] > 160, `right edge px ${px(plainImg, 8, 8)}`);
  // Far from the edge nothing changes.
  assert.equal(px(plainImg, 1, 8)[0], 100);
  assert.equal(px(plainImg, 14, 8)[0], 160);

  const boxed = await transform(base, [{ imageIndex: 0, sharpen: { mode: "box", amount: 5 } }]);
  const boxImg = await decode(boxed);
  assert.deepEqual(px(boxImg, 7, 8), px(plainImg, 7, 8));
  assert.deepEqual(px(boxImg, 8, 8), px(plainImg, 8, 8));
});

test("sharpen gaussian: different kernel, threshold gates weak edges", async () => {
  const base = edgeFrame(16, 16);
  const gauss = await transform(base, [
    { imageIndex: 0, sharpen: { mode: "gaussian", amount: 1, sigma: 1.5 } },
  ]);
  const g = await decode(gauss);
  assert.ok(px(g, 7, 8)[0] < 100, `gaussian sharpens dark side ${px(g, 7, 8)}`);
  assert.ok(px(g, 8, 8)[0] > 160, `gaussian sharpens bright side ${px(g, 8, 8)}`);

  const box = await transform(base, [
    { imageIndex: 0, sharpen: { mode: "box", amount: 1 } },
  ]);
  const b = await decode(box);
  assert.notDeepEqual(px(g, 6, 8), px(b, 6, 8), "gaussian kernel spreads wider than 3x3 box");

  // threshold above the edge difference → pixels pass through unsharpened.
  const gated = await transform(base, [
    { imageIndex: 0, sharpen: { mode: "gaussian", amount: 10, sigma: 1.5, threshold: 200 } },
  ]);
  const gi = await decode(gated);
  assert.equal(px(gi, 7, 8)[0], 100);
  assert.equal(px(gi, 8, 8)[0], 160);
});

/** The pre-streaming separable kernel, kept as the reference the
 * streaming implementation must reproduce pixel for pixel. */
function referenceGaussian(img, sigma) {
  const { width: w, height: h, data: src } = img;
  const radius = Math.max(1, Math.ceil(3 * sigma));
  const weights = [];
  let ksum = 0;
  for (let i = -radius; i <= radius; i++) {
    const v = Math.exp(-(i * i) / (2 * sigma * sigma));
    weights.push(v);
    ksum += v;
  }
  const kernel = weights.map((v) => v / ksum);
  const tmp = new Float64Array(src.length);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      let r = 0, g = 0, b = 0, wsum = 0;
      for (let k = -radius; k <= radius; k++) {
        const xx = x + k;
        if (xx < 0 || xx >= w) continue;
        const kv = kernel[k + radius];
        const i = (y * w + xx) * 4;
        r += src[i] * kv; g += src[i + 1] * kv; b += src[i + 2] * kv;
        wsum += kv;
      }
      const o = (y * w + x) * 4;
      tmp[o] = r / wsum; tmp[o + 1] = g / wsum; tmp[o + 2] = b / wsum;
    }
  }
  const out = new Uint8ClampedArray(src.length);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      let r = 0, g = 0, b = 0, wsum = 0;
      for (let k = -radius; k <= radius; k++) {
        const yy = y + k;
        if (yy < 0 || yy >= h) continue;
        const kv = kernel[k + radius];
        const i = (yy * w + x) * 4;
        r += tmp[i] * kv; g += tmp[i + 1] * kv; b += tmp[i + 2] * kv;
        wsum += kv;
      }
      const o = (y * w + x) * 4;
      out[o] = r / wsum; out[o + 1] = g / wsum; out[o + 2] = b / wsum;
      out[o + 3] = src[o + 3];
    }
  }
  return { data: out, width: w, height: h };
}

test("gaussianBlur streaming ring reproduces the full-frame reference", () => {
  // Deterministic noise so the fixture exercises every tap without a
  // seeded RNG dependency.
  const noise = (w, h) =>
    frame(w, h, (x, y) => [
      (x * 37 + y * 11) & 255,
      (x * 5 + y * 61) & 255,
      (x * x + y * 7) & 255,
      (x * 3 + y * 2) & 255,
    ]);
  const cases = [
    // Taller than wide: rows stream, the ring is overwritten as it slides.
    [37, 53, 1.7],
    // Shorter than the ring: every line stays resident.
    [9, 4, 5],
    // Wider than tall: columns stream instead of rows.
    [53, 7, 1.7],
    [600, 4, 5],
    // Single pixel and single row edges.
    [1, 1, 1],
    [16, 1, 2],
    [1, 16, 2],
  ];
  for (const [w, h, sigma] of cases) {
    const src = noise(w, h);
    const got = eng.gaussianBlur(src, sigma);
    const want = referenceGaussian(src, sigma);
    assert.equal(got.width, w, `${w}x${h}`);
    assert.equal(got.height, h, `${w}x${h}`);
    if (h >= w) {
      // Same pass order as the reference: bit-identical.
      assert.deepEqual(got.data, want.data, `${w}x${h} sigma ${sigma}`);
      continue;
    }
    // A wide frame runs the separable passes in the other order, which
    // can move a value by one rounding step; the ring itself must not.
    let worst = 0;
    for (let i = 0; i < want.data.length; i++) {
      worst = Math.max(worst, Math.abs(got.data[i] - want.data[i]));
    }
    assert.ok(worst <= 1, `${w}x${h} sigma ${sigma} drifted by ${worst}`);
  }
});

test("gaussianBlur keeps the convolution scratch to the shorter axis", () => {
  const sigma = 1.5;
  const radius = Math.ceil(3 * sigma);
  const ringEntries = (w, h) => (2 * radius + 1) * Math.min(w, h) * 4;

  for (const [w, h] of [[48, 512], [512, 48], [600, 4], [4, 600]]) {
    const src = frame(w, h, (x, y) => [x & 255, y & 255, (x + y) & 255, 255]);
    const largest = largestFloat64Allocation(() => eng.gaussianBlur(src, sigma));
    assert.ok(largest > 0, `${w}x${h}: no Float64Array scratch was observed`);
    assert.ok(
      largest <= ringEntries(w, h),
      `${w}x${h}: largest Float64Array is ${largest} entries; the ring holds ${ringEntries(w, h)}`,
    );
    // The old full-frame intermediate would have been w*h*4 entries.
    assert.ok(largest < w * h * 4, `${w}x${h}: scratch is still frame-sized`);
  }
});

test("gaussianBlur on a large in-cap frame stays off the frame-sized path", () => {
  // A frame in the shape an attacker would send: a big square. A narrow
  // kernel keeps the run quick; the scratch shape depends on radius and
  // the shorter axis only, so the same bound holds at the 16MP cap.
  const w = 2048, h = 2048, sigma = 0.3;
  const radius = Math.ceil(3 * sigma);
  const src = frame(w, h, (x, y) => [x & 255, y & 255, (x + y) & 255, 255]);
  const got = largestFloat64Allocation(() => {
    const blurred = eng.gaussianBlur(src, sigma);
    assert.equal(blurred.data.length, w * h * 4);
    return blurred;
  });
  const frameEntries = w * h * 4;
  assert.ok(got > 0, "no Float64Array scratch was observed");
  assert.ok(
    got <= (2 * radius + 1) * Math.min(w, h) * 4,
    `largest Float64Array is ${got} entries for a ${w}x${h} frame`,
  );
  // The old intermediate was 8 bytes per RGBA byte: 128MB here and
  // 512MB at the 16MP cap, where the shorter axis is still at most 4000.
  assert.ok(got * 8 < 1024 * 1024, `scratch is ${got * 8} bytes`);
  assert.ok(got < frameEntries / 100, `scratch ${got} is not far below the frame's ${frameEntries}`);
  assert.ok(
    (2 * 15 + 1) * 4000 * 4 * 8 < 8 * 1024 * 1024,
    "the widest 16MP frame must keep the ring under 8MB",
  );
});

/** Run `fn` with the global Float64Array constructor instrumented and
 * return the largest length it allocated. The engine allocates its
 * convolution scratch through that global. */
function largestFloat64Allocation(fn) {
  const RealFloat64Array = globalThis.Float64Array;
  const sizes = [];
  globalThis.Float64Array = class extends RealFloat64Array {
    constructor(...args) {
      super(...args);
      sizes.push(args[0]);
    }
  };
  try {
    fn();
  } finally {
    globalThis.Float64Array = RealFloat64Array;
  }
  return sizes.length === 0 ? 0 : Math.max(...sizes);
}

test("sharpen object validation fails closed", async () => {
  for (const sharpen of [
    { mode: "gaussian", amount: 1 }, // sigma required
    { mode: "gaussian", amount: 1, sigma: 0 }, // sigma must be > 0
    { mode: "gaussian", amount: 1, sigma: 1, threshold: 300 },
    { mode: "box", amount: 1, sigma: 1 }, // sigma is gaussian-only
    { amount: 1, bogus: 1 },
    { mode: "mild", amount: 1 },
    {}, // amount required in object form
    "sharp",
  ]) {
    const resp = await transform(edgeFrame(8, 8), [{ imageIndex: 0, sharpen }]);
    assert.equal(errCode(resp), 9423, JSON.stringify(sharpen));
  }
});

test("trim color: auto border, custom color, tolerance, keep", async () => {
  // 4px red border around an 8x8 blue center.
  const bordered = frame(16, 16, (x, y) =>
    x < 4 || x >= 12 || y < 4 || y >= 12 ? [255, 0, 0, 255] : [0, 0, 255, 255]);
  const auto = await transform(bordered, [{ imageIndex: 0, trim: { mode: "color" } }]);
  const a = await decode(auto);
  assert.equal(a.width, 8);
  assert.equal(a.height, 8);
  assert.deepEqual(px(a, 0, 0).slice(0, 3), [0, 0, 255]);

  // Same via the URL-era string forms.
  for (const t of ["border", "color"]) {
    const r = await transform(bordered, [{ imageIndex: 0, trim: t }]);
    const ri = await decode(r);
    assert.equal(ri.width, 8, `trim=${t}`);
  }

  // keep=2 leaves a red margin.
  const keep = await transform(bordered, [{ imageIndex: 0, trim: { mode: "color", keep: 2 } }]);
  const k = await decode(keep);
  assert.equal(k.width, 12);
  assert.deepEqual(px(k, 0, 0).slice(0, 3), [255, 0, 0]);

  // Explicit color + tolerance: border is off-red within slack.
  const offRed = frame(16, 16, (x, y) =>
    x < 4 || x >= 12 || y < 4 || y >= 12 ? [250, 10, 10, 255] : [0, 0, 255, 255]);
  const loose = await transform(offRed, [
    { imageIndex: 0, trim: { mode: "color", color: "#ff0000", tolerance: 20 } },
  ]);
  assert.equal((await decode(loose)).width, 8);
  const strict = await transform(offRed, [
    { imageIndex: 0, trim: { mode: "color", color: "#ff0000", tolerance: 0 } },
  ]);
  // tolerance 0 = exact match only → nothing trims.
  assert.equal((await decode(strict)).width, 16);
});

test("trim area: px sides, percents, fractions, rect, bare inference", async () => {
  const src = frame(100, 50, () => [10, 20, 30, 255]);
  const dec = async (trim) =>
    eng.decodeImage(
      new Uint8Array(await (await transform(src, [{ imageIndex: 0, trim }])).arrayBuffer()),
      "png",
    );

  const sides = await dec({ mode: "area", top: 5, right: 10, bottom: 5, left: 10 });
  assert.deepEqual([sides.width, sides.height], [80, 40]);

  const pct = await dec({ mode: "area", top: "10p", right: "20p", bottom: "10p", left: "20p" });
  assert.deepEqual([pct.width, pct.height], [60, 40]);

  const frac = await dec({ mode: "area", top: 0.1, right: 0.2, bottom: 0.1, left: 0.2 });
  assert.deepEqual([frac.width, frac.height], [60, 40]);

  const rect = await dec({ mode: "area", left: 10, top: 10, width: 50, height: 30 });
  assert.deepEqual([rect.width, rect.height], [50, 30]);

  // Bare side key infers area mode.
  const bare = await dec({ left: 8 });
  assert.deepEqual([bare.width, bare.height], [92, 50]);

  // Rect exceeding the source fails closed.
  const bad = await transform(src, [
    { imageIndex: 0, trim: { mode: "area", left: 80, top: 40, width: 50, height: 30 } },
  ]);
  assert.equal(errCode(bad), 9423);
});

test("fit aspect-crop crops to the target aspect without upscaling", async () => {
  const src = frame(16, 8, () => [10, 20, 30, 255]);
  // Square target on a 2:1 source → center 8x8.
  const sq = await transform(src, [{ imageIndex: 0, width: 8, height: 8, fit: "aspect-crop" }]);
  const s = await decode(sq);
  assert.deepEqual([s.width, s.height], [8, 8]);

  // Target larger than source → no upscale; output keeps cropped
  // source dims (not the requested box).
  const big = await transform(src, [{ imageIndex: 0, width: 32, height: 32, fit: "aspect-crop" }]);
  const b = await decode(big);
  assert.deepEqual([b.width, b.height], [8, 8]);

  // Gravity steers the crop window: left half is red.
  const half = frame(16, 8, (x) => (x < 8 ? [255, 0, 0, 255] : [0, 0, 255, 255]));
  const left = await transform(half, [
    { imageIndex: 0, width: 8, height: 8, fit: "aspect-crop", gravity: "left" },
  ]);
  const l = await decode(left);
  assert.deepEqual(px(l, 0, 0).slice(0, 3), [255, 0, 0]);
});

test("fit scale-up enlarges but never shrinks", async () => {
  const src = frame(8, 8, () => [10, 20, 30, 255]);
  const up = await transform(src, [{ imageIndex: 0, width: 16, height: 16, fit: "scale-up" }]);
  const u = await decode(up);
  assert.deepEqual([u.width, u.height], [16, 16]);
  const down = await transform(src, [{ imageIndex: 0, width: 4, height: 4, fit: "scale-up" }]);
  const d = await decode(down);
  assert.deepEqual([d.width, d.height], [8, 8]);
});

test("fit object form: upscale gate fails closed on generate only", async () => {
  const src = frame(8, 8, () => [10, 20, 30, 255]);
  const ok = await transform(src, [
    { imageIndex: 0, width: 4, height: 4, fit: { mode: "contain", upscale: "interpolate" } },
  ]);
  const o = await decode(ok);
  assert.deepEqual([o.width, o.height], [4, 4]);
  const gen = await transform(src, [
    { imageIndex: 0, width: 16, height: 16, fit: { mode: "contain", upscale: "generate" } },
  ]);
  assert.equal(errCode(gen), 9401);
  const bogus = await transform(src, [
    { imageIndex: 0, fit: { mode: "stretch" } },
  ]);
  assert.equal(errCode(bogus), 9423);
});

test("flip h/v/hv mirrors pixels", async () => {
  const src = frame(4, 2, (x, y) => (x === 0 && y === 0 ? [255, 0, 0, 255] : [0, 0, 255, 255]));
  const red = (img, x, y) => px(img, x, y)[0] === 255;
  for (const [flip, want] of [["h", [3, 0]], ["v", [0, 1]], ["hv", [3, 1]]]) {
    const resp = await transform(src, [{ imageIndex: 0, flip }]);
    const img = await decode(resp);
    assert.ok(red(img, want[0], want[1]), `flip=${flip} red at ${want}`);
    assert.equal([0, 1, 2, 3].reduce((n, x) => n + (red(img, x, 0) ? 1 : 0), 0) +
      (red(img, 0, 1) || red(img, 1, 1) || red(img, 2, 1) || red(img, 3, 1) ? 1 : 0), 1);
  }
});

test("border accepts percent widths resolved per axis", async () => {
  const src = frame(20, 10, () => [0, 0, 255, 255]);
  const resp = await transform(src, [
    { imageIndex: 0, border: { width: "10p", color: "#ff0000" } },
  ]);
  const img = await decode(resp);
  // 10% of each side's own axis: +2px sides (20), +1px top/bottom (10).
  assert.deepEqual([img.width, img.height], [24, 12]);
  assert.deepEqual(px(img, 0, 0).slice(0, 3), [255, 0, 0]);
  assert.deepEqual(px(img, 2, 1).slice(0, 3), [0, 0, 255]);
});

test("wire transform rejects an over-cap squeeze target", async () => {
  const resp = await transform(solid(1, 1, [10, 20, 30, 255]), [
    { imageIndex: 0, width: 4000, height: 4001, fit: "squeeze" },
  ]);
  assert.equal(resp.status, 415);
  assert.equal(errCode(resp), 9401);
});

test("aggregate frame budget rejects an oversized initial frame set", async () => {
  await assert.rejects(
    applyTransforms([
      solid(2, 2, [0, 0, 0, 255]),
      solid(3, 3, [0, 0, 0, 255]),
    ], [], 12),
    (error) => error?.code === 9401 && /cumulative transform pixel budget/.test(error.message),
  );
});

test("aggregate frame budget allows the exact boundary", async () => {
  const done = await applyTransforms([
    solid(2, 2, [0, 0, 0, 255]),
    solid(2, 2, [0, 0, 0, 255]),
  ], [
    { imageIndex: 1, width: 4, height: 4, fit: "squeeze" },
  ], 20);
  assert.equal(done.width, 2);
});

test("aggregate frame budget tracks frames enlarged by transform ops", async () => {
  await assert.rejects(
    applyTransforms([
      solid(2, 2, [0, 0, 0, 255]),
      solid(2, 2, [0, 0, 0, 255]),
    ], [
      { imageIndex: 1, width: 5, height: 4, fit: "squeeze" },
    ], 20),
    (error) => error?.code === 9401 && /cumulative transform pixel budget/.test(error.message),
  );
});

/** Large-dimension frame without its pixel payload. Geometry must not
 * read `data` at all when the cap rejects it before resize/pad; the one
 * allowed read is applyTransforms' initial Uint8ClampedArray check. */
function sparseFrame(width, height) {
  const backing = new Uint8ClampedArray(4);
  let reads = 0;
  return {
    reads: () => reads,
    frame: {
      width,
      height,
      get data() {
        reads++;
        return backing;
      },
    },
  };
}

async function assertRejectedBeforeGeometry(frame, ops, reads) {
  await assert.rejects(
    applyTransforms([frame], ops),
    (error) => error?.code === 9401 && /transform result exceeds the pixel cap/.test(error.message),
  );
  assert.equal(reads(), 1);
}

test("pixel cap preflights resize targets before reading frame pixels", async () => {
  for (const fit of ["squeeze", "cover", "contain"]) {
    const { frame: src, reads } = sparseFrame(1, 1);
    await assertRejectedBeforeGeometry(src, [
      { imageIndex: 0, width: 4001, height: 4001, fit },
    ], reads);
  }
});

test("pixel cap includes border growth before an otherwise in-cap resize", async () => {
  const { frame: src, reads } = sparseFrame(1, 1);
  await assertRejectedBeforeGeometry(src, [
    { imageIndex: 0, width: 4000, height: 4000, fit: "squeeze", border: { width: 1 } },
  ], reads);
});

test("pixel cap preflights fit=pad's letterbox target before padding", async () => {
  // 4000x1 scales into 4000x4001 as a 4000x1 resize (a no-op); only the
  // final letterbox allocation is over the cap.
  const { frame: src, reads } = sparseFrame(4000, 1);
  await assertRejectedBeforeGeometry(src, [
    { imageIndex: 0, width: 4000, height: 4001, fit: "pad" },
  ], reads);
});

test("pixel cap preflights border expansion before padding", async () => {
  // Exactly at the cap, so even a 1px border must be rejected before
  // padImage allocates the expanded frame.
  const { frame: src, reads } = sparseFrame(4000, 4000);
  await assertRejectedBeforeGeometry(src, [
    { imageIndex: 0, border: { width: 1 } },
  ], reads);
});
