import { WorkerEntrypoint } from "cloudflare:workers";
import { imagesError, sniffImage, sniffSvg, IMAGES_BODY_MAX_BYTES, IMAGES_MAX_PIXELS, IMAGES_TRANSFORM_AGGREGATE_MAX_PIXELS, IMAGES_TRANSFORM_MAX_PIXELS } from "./images-wire.js";
import { EngineError, decodeImage, encodeImage, parseColor, composite } from "./images-engine.js";
import { applyTransforms, MAX_DRAW_IMAGES } from "./images-transform.js";
import { attachMetadata, extractMetadata, METADATA_MODES } from "./images-metadata.js";
import { parseTextSpec } from "./text-spec.js";
import { rasterizeText } from "./text-rasterize.js";
const DECODE_FORMATS = new Set([
    "jpeg",
    "png",
    "webp",
    "avif",
    "gif",
    "bmp"
]);
const OUTPUT_FORMATS = {
    "image/jpeg": "jpeg",
    "image/png": "png",
    "image/webp": "webp",
    "image/avif": "avif",
    rgb: "rgb",
    rgba: "rgba"
};
function wireError(e) {
    if (e instanceof EngineError) {
        return imagesError(e.code, e.message, e.code === 9423 ? 400 : 415);
    }
    return imagesError(9523, "images: internal transform error", 500);
}
async function decodeField(file, what, availablePixels = IMAGES_TRANSFORM_MAX_PIXELS) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (bytes.length === 0 || bytes.length > IMAGES_BODY_MAX_BYTES) {
        throw new EngineError(9409, `images: ${what} empty or over the 64MiB cap`);
    }
    if (sniffSvg(bytes)) {
        throw new EngineError(9401, `images: ${what} is SVG — rasterization is not supported`);
    }
    const sniffed = sniffImage(bytes);
    if (!sniffed) {
        throw new EngineError(9420, `images: ${what} is not a recognized image`);
    }
    if (!DECODE_FORMATS.has(sniffed.format)) {
        throw new EngineError(9401, `images: ${what} format ${sniffed.format} has no vendored decoder`);
    }
    if (sniffed.width <= 0 || sniffed.height <= 0) {
        throw new EngineError(9420, `images: ${what} header has no usable dimensions`);
    }
    const declaredPixels = sniffed.width * sniffed.height;
    if (declaredPixels > IMAGES_TRANSFORM_MAX_PIXELS) {
        throw new EngineError(9401, `images: ${what} exceeds the transform pixel cap before decode`);
    }
    if (declaredPixels > availablePixels) {
        throw new EngineError(9401, `images: ${what} exceeds the cumulative transform pixel budget before decode`);
    }
    let frame;
    try {
        frame = await decodeImage(bytes, sniffed.format, Math.min(IMAGES_TRANSFORM_MAX_PIXELS, availablePixels));
    } catch (e) {
        if (e instanceof EngineError) throw e;
        throw new EngineError(9420, `images: ${what} decode failed`);
    }
    return {
        frame,
        format: sniffed.format,
        bytes
    };
}
function flatten(img, color) {
    const base = {
        data: new Uint8ClampedArray(img.width * img.height * 4),
        width: img.width,
        height: img.height
    };
    for(let i = 0; i < base.data.length; i += 4){
        base.data[i] = color[0];
        base.data[i + 1] = color[1];
        base.data[i + 2] = color[2];
        base.data[i + 3] = color[3];
    }
    composite(base, img, 0, 0, 1, "over");
    return base;
}
export class ImagesFacade extends WorkerEntrypoint {
    async fetch(req) {
        const url = new URL(req.url);
        if (req.method !== "POST") {
            return imagesError(9406, "images: method not allowed", 405);
        }
        let form;
        try {
            form = await req.formData();
        } catch  {
            return imagesError(9423, "images: malformed multipart body", 400);
        }
        switch(url.pathname){
            case "/info":
                {
                    const image = form.get("image");
                    if (!(image instanceof File)) {
                        return imagesError(9423, "images: missing `image` field", 400);
                    }
                    const body = new Uint8Array(await image.arrayBuffer());
                    if (body.length === 0 || body.length > IMAGES_BODY_MAX_BYTES) {
                        return imagesError(9409, "images: body empty or over the 64MiB cap", 413);
                    }
                    if (sniffSvg(body)) {
                        return Response.json({
                            format: "image/svg+xml"
                        });
                    }
                    const sniffed = sniffImage(body);
                    if (!sniffed) {
                        return imagesError(9420, "images: unsupported or corrupt image data", 415);
                    }
                    if (sniffed.width * sniffed.height > IMAGES_MAX_PIXELS) {
                        return imagesError(9401, "images: source exceeds the 70MP cap", 413);
                    }
                    return Response.json({
                        format: `image/${sniffed.format}`,
                        file_size: body.length,
                        width: sniffed.width,
                        height: sniffed.height
                    });
                }
            case "/transform":
                {
                    try {
                        const raw = form.get("transforms");
                        if (typeof raw !== "string") {
                            return imagesError(9423, "images: missing `transforms` field", 400);
                        }
                        let ops;
                        try {
                            const parsed = JSON.parse(raw);
                            if (!Array.isArray(parsed)) throw new Error("shape");
                            ops = parsed;
                        } catch  {
                            return imagesError(9423, "images: malformed `transforms` JSON", 400);
                        }
                        const image = form.get("image");
                        const textInput = form.get("text_input");
                        const textFont = form.get("text_font");
                        let canvas;
                        let canvasFormat;
                        let canvasBytes;
                        if (textInput !== null || textFont !== null) {
                            if (image !== null || typeof textInput !== "string" || !(textFont instanceof File)) {
                                return imagesError(9423, "images: malformed `text_input`/`text_font` fields", 400);
                            }
                            canvas = await rasterizeText(parseTextSpec(textInput), new Uint8Array(await textFont.arrayBuffer()));
                        } else {
                            if (!(image instanceof File)) {
                                return imagesError(9423, "images: missing `image` field", 400);
                            }
                            const decoded = await decodeField(image, "canvas image");
                            canvas = decoded.frame;
                            canvasFormat = decoded.format;
                            canvasBytes = decoded.bytes;
                        }
                        const frames = [
                            canvas
                        ];
                        let framePixels = canvas.width * canvas.height;
                        let pendingText;
                        for (const [name, field] of form.entries()){
                            if (name === "draw_image") {
                                if (pendingText !== undefined || !(field instanceof File)) {
                                    return imagesError(9423, "images: malformed overlay fields", 400);
                                }
                                if (frames.length - 1 >= MAX_DRAW_IMAGES) {
                                    return imagesError(9423, "images: too many draw images", 400);
                                }
                                const decoded = await decodeField(field, `draw_image ${frames.length}`, IMAGES_TRANSFORM_AGGREGATE_MAX_PIXELS - framePixels);
                                frames.push(decoded.frame);
                                framePixels += decoded.frame.width * decoded.frame.height;
                            } else if (name === "draw_text") {
                                if (pendingText !== undefined || typeof field !== "string") {
                                    return imagesError(9423, "images: malformed `draw_text` field", 400);
                                }
                                pendingText = parseTextSpec(field);
                            } else if (name === "draw_font") {
                                if (pendingText === undefined || !(field instanceof File)) {
                                    return imagesError(9423, "images: `draw_font` without `draw_text`", 400);
                                }
                                if (frames.length - 1 >= MAX_DRAW_IMAGES) {
                                    return imagesError(9423, "images: too many draw images", 400);
                                }
                                const overlay = await rasterizeText(pendingText, new Uint8Array(await field.arrayBuffer()), Math.min(IMAGES_TRANSFORM_MAX_PIXELS, IMAGES_TRANSFORM_AGGREGATE_MAX_PIXELS - framePixels));
                                frames.push(overlay);
                                framePixels += overlay.width * overlay.height;
                                pendingText = undefined;
                            }
                        }
                        if (pendingText !== undefined) {
                            return imagesError(9423, "images: `draw_text` missing its `draw_font`", 400);
                        }
                        if (canvas.width * canvas.height > IMAGES_TRANSFORM_MAX_PIXELS) {
                            return imagesError(9401, "images: source exceeds the transform pixel cap", 413);
                        }
                        const output = form.get("output_format");
                        if (typeof output !== "string" || !output) {
                            return imagesError(9423, "images: missing `output_format`", 400);
                        }
                        const format = OUTPUT_FORMATS[output];
                        if (!format) {
                            return imagesError(9401, `images: ${output} output is not supported`, 415);
                        }
                        const rawQuality = form.get("output_quality");
                        const quality = rawQuality === null ? 85 : Number(rawQuality);
                        if (!Number.isFinite(quality) || quality < 1 || quality > 100) {
                            return imagesError(9423, "images: invalid `output_quality`", 400);
                        }
                        if (form.get("anim") !== null && canvasFormat === "gif") {
                            return imagesError(9401, "images: animated output is not supported", 415);
                        }
                        const rawBg = form.get("background");
                        const bg = rawBg === null ? null : typeof rawBg === "string" ? parseColor(rawBg) : null;
                        if (rawBg !== null && !bg) {
                            return imagesError(9423, "images: invalid `background` color", 400);
                        }
                        const rawMetadata = form.get("metadata");
                        const metadata = rawMetadata === null ? "copyright" : String(rawMetadata);
                        if (!METADATA_MODES.has(metadata)) {
                            return imagesError(9423, "images: invalid `metadata`", 400);
                        }
                        const done = await applyTransforms(frames, ops);
                        const needsFlatten = bg !== null || format === "jpeg";
                        const finalImage = needsFlatten ? flatten(done, bg ?? [
                            255,
                            255,
                            255,
                            255
                        ]) : done;
                        const { bytes, contentType } = await encodeImage(finalImage, format, quality);
                        const srcMeta = canvasBytes !== undefined && canvasFormat !== undefined ? extractMetadata(canvasBytes, canvasFormat) : {};
                        const outBytes = attachMetadata(bytes, format, srcMeta, metadata, finalImage.width, finalImage.height);
                        return new Response(outBytes, {
                            status: 200,
                            headers: {
                                "content-type": contentType
                            }
                        });
                    } catch (e) {
                        return wireError(e);
                    }
                }
            default:
                return imagesError(9404, "images: unknown op", 404);
        }
    }
}
