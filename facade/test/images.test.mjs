import "./shims/register.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { facadeModule } from "./helpers.mjs";

const { ImagesFacade } = await import(facadeModule("facade-images.js"));
const { sniffImage, sniffSvg } = await import(facadeModule("images-wire.js"));

const facade = new ImagesFacade({}, {});

// OFL-licensed Kanit subset renamed "OF Test Sans" (license records
// retained in its name table) — real glyphs for rasterization tests.
const FONT_BYTES = new Uint8Array(
  (await import("node:fs")).readFileSync(
    new URL("./fixtures/test-sans.ttf", import.meta.url),
  ),
);

function png({ width = 3, height = 2 } = {}) {
  const buf = new Uint8Array(33);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, 0x89504e47);
  dv.setUint32(4, 0x0d0a1a0a);
  dv.setUint32(16, width);
  dv.setUint32(20, height);
  return buf;
}

/** Solid-color RGBA frame for engine-encoded fixtures. */
function solidFrame(width, height, [r, g, b, a] = [10, 20, 30, 255]) {
  const data = new Uint8ClampedArray(width * height * 4);
  for (let i = 0; i < data.length; i += 4) {
    data[i] = r;
    data[i + 1] = g;
    data[i + 2] = b;
    data[i + 3] = a;
  }
  return { data, width, height };
}

function gif({ width = 5, height = 4 } = {}) {
  const buf = new Uint8Array(10);
  buf.set([0x47, 0x49, 0x46, 0x38, 0x39, 0x61]);
  new DataView(buf.buffer).setUint16(6, width, true);
  new DataView(buf.buffer).setUint16(8, height, true);
  return buf;
}

function realGifWithLogicalScreen(width, height) {
  const buf = Uint8Array.from(
    atob("R0lGODlhAQABAIAAAP///wAAACH5BAEAAAAALAAAAAABAAEAAAICRAEAOw=="),
    (c) => c.charCodeAt(0),
  );
  new DataView(buf.buffer).setUint16(6, width, true);
  new DataView(buf.buffer).setUint16(8, height, true);
  return buf;
}

function jpeg({ width = 7, height = 6 } = {}) {
  // SOI, APP0 (len 16), SOF0 carrying the dims.
  const buf = new Uint8Array(32);
  const dv = new DataView(buf.buffer);
  dv.setUint16(0, 0xffd8);
  dv.setUint16(2, 0xffe0);
  dv.setUint16(4, 16);
  dv.setUint16(20, 0xffc0);
  dv.setUint16(22, 9);
  dv.setUint16(25, height);
  dv.setUint16(27, width);
  return buf;
}

function webpVp8x({ width = 300, height = 200 } = {}) {
  const buf = new Uint8Array(30);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, 0x52494646); // RIFF
  dv.setUint32(8, 0x57454250); // WEBP
  dv.setUint32(12, 0x56503858); // VP8X
  const w = width - 1;
  const h = height - 1;
  buf[24] = w & 0xff; buf[25] = (w >> 8) & 0xff; buf[26] = (w >> 16) & 0xff;
  buf[27] = h & 0xff; buf[28] = (h >> 8) & 0xff; buf[29] = (h >> 16) & 0xff;
  return buf;
}

function avif({ width = 8, height = 8 } = {}) {
  // ftyp "avif" then an `ispe` property box carrying the dims.
  const buf = new Uint8Array(32);
  const dv = new DataView(buf.buffer);
  dv.setUint32(4, 0x66747970); // ftyp
  dv.setUint32(8, 0x61766966); // avif
  dv.setUint32(16, 0x69737065); // "ispe" at off+4 for off=12
  dv.setUint32(24, width);
  dv.setUint32(28, height);
  return buf;
}

function avifDecoy({ width, height }) {
  // ftyp "avif", a 1x1 `ispe` (as if inside a `free` box), then the
  // real `ispe` with the canvas dims.
  const buf = new Uint8Array(52);
  const dv = new DataView(buf.buffer);
  dv.setUint32(4, 0x66747970); // ftyp
  dv.setUint32(8, 0x61766966); // avif
  dv.setUint32(16, 0x69737065); // decoy "ispe" (off=12)
  dv.setUint32(24, 1);
  dv.setUint32(28, 1);
  dv.setUint32(36, 0x69737065); // real "ispe" (off=32)
  dv.setUint32(44, width);
  dv.setUint32(48, height);
  return buf;
}

function post(pathname, fields) {
  const form = new FormData();
  for (const [k, v] of Object.entries(fields)) {
    form.append(k, v);
  }
  return facade.fetch(
    new Request(`https://js.images.cloudflare.com${pathname}`, {
      method: "POST",
      body: form,
    }),
  );
}

function imageField(bytes) {
  return new File([bytes], "img", { type: "application/octet-stream" });
}

function errCode(resp) {
  const m = /err=(\d+)/.exec(resp.headers.get("cf-images-binding") ?? "");
  return m ? Number(m[1]) : null;
}

test("sniffImage AVIF takes the largest ispe and tolerates a tail match", () => {
  assert.deepEqual(sniffImage(avifDecoy({ width: 5000, height: 4000 })), {
    format: "avif", width: 5000, height: 4000,
  });
  // `ispe` whose dims would run past the end: no RangeError, no dims.
  const cut = avif({ width: 9, height: 9 }).slice(0, 30);
  assert.deepEqual(sniffImage(cut), { format: "avif", width: 0, height: 0 });
});

test("sniffImage parses PNG/GIF/JPEG/WebP dimensions", () => {
  assert.deepEqual(sniffImage(png({ width: 640, height: 480 })), {
    format: "png", width: 640, height: 480,
  });
  assert.deepEqual(sniffImage(gif({ width: 11, height: 13 })), {
    format: "gif", width: 11, height: 13,
  });
  assert.deepEqual(sniffImage(jpeg({ width: 1024, height: 768 })), {
    format: "jpeg", width: 1024, height: 768,
  });
  assert.deepEqual(sniffImage(webpVp8x({ width: 300, height: 200 })), {
    format: "webp", width: 300, height: 200,
  });
});

test("sniffImage rejects truncated and unrecognized buffers", () => {
  assert.equal(sniffImage(new Uint8Array(0)), null);
  assert.equal(sniffImage(png().subarray(0, 12)), null);
  assert.equal(
    sniffImage(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26])),
    null,
  );
});

test("sniffSvg matches the upstream dim-less shape condition", () => {
  assert.ok(sniffSvg(new TextEncoder().encode('  <svg xmlns="x"/>')));
  assert.ok(sniffSvg(new TextEncoder().encode('<?xml version="1.0"?><svg/>')));
  assert.ok(!sniffSvg(png()));
});

test("POST /info returns the upstream snake_case shape for a PNG", async () => {
  const resp = await post("/info", { image: imageField(png({ width: 640, height: 480 })) });
  assert.equal(resp.status, 200);
  const info = await resp.json();
  // Wire shape is snake_case — the upstream shim maps file_size → fileSize.
  assert.equal(info.format, "image/png");
  assert.equal(info.width, 640);
  assert.equal(info.height, 480);
  assert.equal(info.file_size, 33);
});

test("POST /info on SVG markup returns the dim-less shape", async () => {
  const resp = await post("/info", {
    image: imageField(new TextEncoder().encode("<svg xmlns='x'><rect/></svg>")),
  });
  assert.equal(resp.status, 200);
  assert.deepEqual(await resp.json(), { format: "image/svg+xml" });
});

test("non-POST methods fail closed with the upstream error header", async () => {
  const resp = await facade.fetch(new Request("https://js.images.cloudflare.com/info"));
  assert.equal(resp.status, 405);
  assert.equal(errCode(resp), 9406);
});

test("corrupt body → 415 err=9420; unknown op → 404", async () => {
  const resp = await post("/info", { image: imageField(new Uint8Array([1, 2, 3])) });
  assert.equal(resp.status, 415);
  assert.equal(errCode(resp), 9420);
  const unknown = await post("/bogus", { image: imageField(png()) });
  assert.equal(unknown.status, 404);
  assert.equal(errCode(unknown), 9404);
});

test("missing image field → 400 err=9423", async () => {
  const resp = await post("/info", { transforms: "[]" });
  assert.equal(resp.status, 400);
  assert.equal(errCode(resp), 9423);
});

test("transform: PNG → scale-down → webp round-trips through the vendored engine", async () => {
  const eng = await import(facadeModule("images-engine.js"));
  const src = await eng.encodeImage(solidFrame(16, 16), "png", 90);
  const resp = await post("/transform", {
    image: imageField(src.bytes),
    transforms: JSON.stringify([{ imageIndex: 0, width: 8, height: 8 }]),
    output_format: "image/webp",
  });
  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get("content-type"), "image/webp");
  const dec = await eng.decodeImage(new Uint8Array(await resp.arrayBuffer()), "webp");
  assert.equal(dec.width, 8);
  assert.equal(dec.height, 8);
});

test("transform: crop-gravity + rotate → jpeg", async () => {
  const eng = await import(facadeModule("images-engine.js"));
  const src = await eng.encodeImage(solidFrame(16, 16), "png", 90);
  const resp = await post("/transform", {
    image: imageField(src.bytes),
    transforms: JSON.stringify([
      { imageIndex: 0, width: 8, height: 16, fit: "crop", gravity: "left" },
      { imageIndex: 0, rotate: 90 },
    ]),
    output_format: "image/jpeg",
    output_quality: "80",
  });
  assert.equal(resp.status, 200);
  const dec = await eng.decodeImage(new Uint8Array(await resp.arrayBuffer()), "jpeg");
  assert.equal(dec.width, 16);
  assert.equal(dec.height, 8);
});

test("transform: draw_image overlay composites at 50% opacity", async () => {
  const eng = await import(facadeModule("images-engine.js"));
  const src = await eng.encodeImage(solidFrame(16, 16, [200, 0, 0, 255]), "png", 90);
  const over = await eng.encodeImage(solidFrame(4, 4, [255, 255, 255, 255]), "png", 90);
  const resp = await post("/transform", {
    image: imageField(src.bytes),
    draw_image: imageField(over.bytes),
    transforms: JSON.stringify([
      { drawImageIndex: 1, targetImageIndex: 0, left: 0, top: 0, opacity: 0.5 },
    ]),
    output_format: "image/png",
  });
  assert.equal(resp.status, 200);
  const dec = await eng.decodeImage(new Uint8Array(await resp.arrayBuffer()), "png");
  // 0.5·255 over 1.0·200 → 227.5 → 227/228.
  assert.ok(dec.data[0] > 220 && dec.data[0] < 235, `alpha composited red channel ${dec.data[0]}`);
});

test("transform: unknown transform key fails closed err=9423", async () => {
  const eng = await import(facadeModule("images-engine.js"));
  const src = await eng.encodeImage(solidFrame(8, 8), "png", 90);
  const resp = await post("/transform", {
    image: imageField(src.bytes),
    transforms: JSON.stringify([{ imageIndex: 0, bogus: 1 }]),
    output_format: "image/png",
  });
  assert.equal(resp.status, 400);
  assert.equal(errCode(resp), 9423);
});

test("transform: real gif decodes (first frame); truncated gif → err=9420", async () => {
  // 1x1 transparent GIF fixture.
  const realGif = Uint8Array.from(
    atob("R0lGODlhAQABAIAAAP///wAAACH5BAEAAAAALAAAAAABAAEAAAICRAEAOw=="),
    (c) => c.charCodeAt(0),
  );
  const ok = await post("/transform", {
    image: imageField(realGif),
    transforms: "[]",
    output_format: "image/png",
  });
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get("content-type"), "image/png");

  // A 10-byte header-only GIF sniffs as gif but has no image data.
  const bad = await post("/transform", {
    image: imageField(gif()),
    transforms: "[]",
    output_format: "image/png",
  });
  assert.equal(bad.status, 415);
  assert.equal(errCode(bad), 9420);
});

test("transform: declared dimensions over the transform cap are rejected before decode", async () => {
  // Every fixture is header-only or trivially decodable, and the huge
  // dims live in the container header. err=9401 (not the 9420/9523
  // decode-failure class) proves the pixel guard ran before a codec
  // allocated the RGBA frame.
  const gifBomb = Uint8Array.from(
    atob("R0lGODlhAQABAIAAAP///wAAACH5BAEAAAAALAAAAAABAAEAAAICRAEAOw=="),
    (c) => c.charCodeAt(0),
  );
  new DataView(gifBomb.buffer).setUint16(6, 16384, true);
  new DataView(gifBomb.buffer).setUint16(8, 4273, true);
  const cases = {
    png: png({ width: 60000, height: 60000 }),
    jpeg: jpeg({ width: 60000, height: 40000 }),
    webp: webpVp8x({ width: 16384, height: 16384 }),
    avif: avif({ width: 60000, height: 60000 }),
    // A decoy 1x1 `ispe` ahead of the real one must not hide the
    // over-cap canvas from the pre-decode check.
    avifDecoy: avifDecoy({ width: 16384, height: 16384 }),
    gif: gifBomb,
  };
  for (const [format, bytes] of Object.entries(cases)) {
    const resp = await post("/transform", {
      image: imageField(bytes),
      transforms: "[]",
      output_format: "image/png",
    });
    assert.equal(resp.status, 415, format);
    assert.equal(errCode(resp), 9401, format);
    const body = await resp.text();
    assert.match(body, /exceeds the transform pixel cap before decode/, format);
    assert.doesNotMatch(body, /decode failed/, format);
  }
});

test("transform: draw_image overlay over the pixel cap is rejected before decode", async () => {
  const eng = await import(facadeModule("images-engine.js"));
  const src = await eng.encodeImage(solidFrame(8, 8), "png", 90);
  const resp = await post("/transform", {
    image: imageField(src.bytes),
    draw_image: imageField(png({ width: 60000, height: 60000 })),
    transforms: "[]",
    output_format: "image/png",
  });
  assert.equal(resp.status, 415);
  assert.equal(errCode(resp), 9401);
  assert.match(await resp.text(), /draw_image 1 exceeds the transform pixel cap before decode/);
});

test("transform: seventeenth draw_image is rejected before decode", async () => {
  const valid = realGifWithLogicalScreen(1, 1);
  const form = new FormData();
  form.append("image", imageField(valid));
  form.append("transforms", "[]");
  form.append("output_format", "image/png");
  for (let i = 0; i < 16; i++) {
    form.append("draw_image", imageField(valid));
  }
  form.append("draw_image", imageField(gif({ width: 1, height: 1 })));
  const resp = await facade.fetch(
    new Request("https://js.images.cloudflare.com/transform", {
      method: "POST",
      body: form,
    }),
  );
  assert.equal(resp.status, 400);
  assert.equal(errCode(resp), 9423);
  assert.match(await resp.text(), /too many draw images/);
});

test("transform: cumulative canvas and draw_image pixels are bounded before decode", async () => {
  const huge = realGifWithLogicalScreen(4000, 4000);
  const form = new FormData();
  form.append("image", imageField(huge));
  form.append("transforms", "[]");
  form.append("output_format", "image/png");
  form.append("draw_image", imageField(huge));
  form.append("draw_image", imageField(gif({ width: 1, height: 1 })));
  const resp = await facade.fetch(
    new Request("https://js.images.cloudflare.com/transform", {
      method: "POST",
      body: form,
    }),
  );
  assert.equal(resp.status, 415);
  assert.equal(errCode(resp), 9401);
  assert.match(
    await resp.text(),
    /draw_image 2 exceeds the cumulative transform pixel budget before decode/,
  );
});

test("transform: a header without usable dimensions fails closed", async () => {
  // SOI alone sniffs as JPEG with 0x0 dims: there is no declared bound
  // to check, so the wire refuses instead of letting a codec decode
  // unbounded.
  const resp = await post("/transform", {
    image: imageField(new Uint8Array([0xff, 0xd8, 0x00, 0x00])),
    transforms: "[]",
    output_format: "image/png",
  });
  assert.equal(resp.status, 415);
  assert.equal(errCode(resp), 9420);
  assert.match(await resp.text(), /no usable dimensions/);
});

test("decodeImage bounds the frame allocation with the caller-supplied pixel cap", async () => {
  const eng = await import(facadeModule("images-engine.js"));
  // Declared 60000x60000 over the default 16MP cap.
  await assert.rejects(
    eng.decodeImage(png({ width: 60000, height: 60000 }), "png"),
    (e) => e.code === 9401,
  );
  // Explicit cap: the same 4x4 header is refused under an 8-pixel budget.
  await assert.rejects(
    eng.decodeImage(png({ width: 4, height: 4 }), "png", 8),
    (e) => e.code === 9401,
  );
  // A real frame under the cap still decodes.
  const src = await eng.encodeImage(solidFrame(4, 4), "png", 90);
  const dec = await eng.decodeImage(src.bytes, "png", 16);
  assert.equal(dec.width, 4);
  assert.equal(dec.height, 4);
});

test("pure-TS gif/bmp decoders honour the explicit pixel cap", async () => {
  const dec = await import(facadeModule("images-decode.js"));
  const realGif = Uint8Array.from(
    atob("R0lGODlhAQABAIAAAP///wAAACH5BAEAAAAALAAAAAABAAEAAAICRAEAOw=="),
    (c) => c.charCodeAt(0),
  );
  assert.throws(() => dec.decodeGif(realGif, 0), (e) => e.code === 9420);
  const bmp = new Uint8Array(70);
  const dv = new DataView(bmp.buffer);
  bmp[0] = 0x42; bmp[1] = 0x4d;
  dv.setUint32(2, 70, true); dv.setUint32(10, 54, true); dv.setUint32(14, 40, true);
  dv.setInt32(18, 2, true); dv.setInt32(22, 2, true);
  dv.setUint16(26, 1, true); dv.setUint16(28, 24, true);
  assert.throws(() => dec.decodeBmp(bmp, 0), (e) => e.code === 9420);
});

test("transform: bmp input decodes", async () => {
  const b = new Uint8Array(70);
  const dv = new DataView(b.buffer);
  b[0] = 0x42; b[1] = 0x4d;
  dv.setUint32(2, 70, true); dv.setUint32(10, 54, true); dv.setUint32(14, 40, true);
  dv.setInt32(18, 2, true); dv.setInt32(22, 2, true);
  dv.setUint16(26, 1, true); dv.setUint16(28, 24, true);
  for (let x = 0; x < 2; x++) { b[54 + x * 4 + 2] = 255; b[62 + x * 4] = 255; }
  const resp = await post("/transform", {
    image: imageField(b),
    transforms: "[]",
    output_format: "image/png",
  });
  assert.equal(resp.status, 200);
});

test("transform: anim on a gif source fails closed err=9401", async () => {
  const realGif = Uint8Array.from(
    atob("R0lGODlhAQABAIAAAP///wAAACH5BAEAAAAALAAAAAABAAEAAAICRAEAOw=="),
    (c) => c.charCodeAt(0),
  );
  const resp = await post("/transform", {
    image: imageField(realGif),
    anim: "true",
    transforms: "[]",
    output_format: "image/gif",
  });
  assert.equal(resp.status, 415);
  assert.equal(errCode(resp), 9401);
});

test("transform: text fields pair strictly — orphans/mismatch err=9423", async () => {
  // text_input without its text_font file.
  const a = await post("/transform", {
    text_input: JSON.stringify({ text: "hi" }),
    transforms: "[]",
    output_format: "image/png",
  });
  assert.equal(errCode(a), 9423);
  // Orphan/mismatch cases need a decodable canvas — encode a real one.
  const eng = await import(facadeModule("images-engine.js"));
  const real = (await eng.encodeImage(solidFrame(4, 4), "png", 90)).bytes;
  // draw_text without a following draw_font.
  const b = await post("/transform", {
    image: imageField(real),
    draw_text: JSON.stringify({ text: "hi" }),
    transforms: "[]",
    output_format: "image/png",
  });
  assert.equal(errCode(b), 9423);
  // draw_font with no pending draw_text spec.
  const c = await post("/transform", {
    image: imageField(real),
    draw_font: new File([new Uint8Array(4)], "f"),
    transforms: "[]",
    output_format: "image/png",
  });
  assert.equal(errCode(c), 9423);
  // text_input and image canvas are mutually exclusive.
  const d = await post("/transform", {
    image: imageField(real),
    text_input: JSON.stringify({ text: "hi" }),
    text_font: new File([FONT_BYTES], "f"),
    transforms: "[]",
    output_format: "image/png",
  });
  assert.equal(errCode(d), 9423);
});

test("transform: text_input canvas + draw_text overlay rasterize", async () => {
  // Text canvas: transparent RGBA bounds sized to the glyphs.
  const a = await post("/transform", {
    text_input: JSON.stringify({ text: "HI", size: 20, color: "#ff0000" }),
    text_font: new File([FONT_BYTES], "f"),
    transforms: "[]",
    output_format: "image/png",
  });
  assert.equal(a.status, 200, await a.clone().text());
  const eng = await import(facadeModule("images-engine.js"));
  const out = await eng.decodeImage(
    new Uint8Array(await a.arrayBuffer()),
    "png",
  );
  assert.ok(out.width > 10 && out.height > 5, `text canvas ${out.width}x${out.height}`);

  // Text overlay composites onto an image canvas — glyphs land as
  // red pixels over the solid base.
  const src = await eng.encodeImage(solidFrame(40, 40, [200, 200, 200, 255]), "png", 90);
  const b = await post("/transform", {
    image: imageField(src.bytes),
    draw_text: JSON.stringify({ text: "HI", size: 30, color: "#ff0000" }),
    draw_font: new File([FONT_BYTES], "f"),
    transforms: JSON.stringify([
      {},
      { drawImageIndex: 1, targetImageIndex: 0, top: 0, left: 0 },
    ]),
    output_format: "image/png",
  });
  assert.equal(b.status, 200, await b.clone().text());
  const over = await eng.decodeImage(
    new Uint8Array(await b.arrayBuffer()),
    "png",
  );
  let red = 0;
  for (let i = 0; i < over.data.length; i += 4) {
    if (over.data[i] > 200 && over.data[i + 1] < 100) red++;
  }
  assert.ok(red > 0, "glyph pixels composited");
});

test("transform: unparseable font bytes → err=9420", async () => {
  const a = await post("/transform", {
    text_input: JSON.stringify({ text: "hi" }),
    text_font: new File([new Uint8Array(64).fill(65)], "f"),
    transforms: "[]",
    output_format: "image/png",
  });
  assert.equal(errCode(a), 9420);
});

test("transform: avif output encodes; gif output still fails closed err=9401", async () => {
  const eng = await import(facadeModule("images-engine.js"));
  const src = await eng.encodeImage(solidFrame(8, 8), "png", 90);
  const avif = await post("/transform", {
    image: imageField(src.bytes),
    transforms: "[]",
    output_format: "image/avif",
  });
  assert.equal(avif.status, 200);
  assert.equal(avif.headers.get("content-type"), "image/avif");
  const bytes = new Uint8Array(await avif.arrayBuffer());
  // ISO-BMFF ftyp box at offset 4.
  assert.deepEqual([...bytes.subarray(4, 8)], [0x66, 0x74, 0x79, 0x70]);

  const gifOut = await post("/transform", {
    image: imageField(src.bytes),
    transforms: "[]",
    output_format: "image/gif",
  });
  assert.equal(gifOut.status, 415);
  assert.equal(errCode(gifOut), 9401);
});

test("malformed/missing transforms JSON → 400 err=9423", async () => {
  for (const transforms of ["{not json", "{}", undefined]) {
    const fields = { image: imageField(png()) };
    if (transforms !== undefined) fields.transforms = transforms;
    const resp = await post("/transform", fields);
    assert.equal(resp.status, 400, `transforms=${transforms}`);
    assert.equal(errCode(resp), 9423);
  }
});
