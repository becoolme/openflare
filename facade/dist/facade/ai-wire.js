export const AI_PROVIDER_PREFIX = "/internal/bindings/v1/ai/";
export const AI_POST_ROUTES = {
    "/run": "run",
    "/ai-gateway/run": "run"
};
export const AI_GET_ROUTES = {
    "/ai-api/models/search": "models"
};
export const AI_BODY_MAX_BYTES = 8 * 1024 * 1024;
export const AI_DRAIN_MAX_BYTES = AI_BODY_MAX_BYTES * 2;
export const AI_BACKEND_TIMEOUT_MS = 75_000;
export const AI_STRIP_HEADER_PREFIX = "x-of-";
export const OPEN_COMPUTE_PREFIX = "x-open-compute-";
