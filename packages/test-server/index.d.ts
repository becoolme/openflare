// Type definitions for @openflare/test-server. Hand-written to
// match index.js; keep the two in sync.

export interface TestWorkerSpec {
  /** Worker project directory (of.toml / wrangler config + sources). Defaults to the current directory. */
  projectDir?: string;
  /** Path to the worker config file; its directory is used as projectDir. */
  configPath?: string;
  /** Wrangler named environment (`--env`). */
  env?: string;
  /** Vars applied after the config and `.dev.vars` (`--var K=V`). */
  vars?: Record<string, string | number | boolean>;
  /**
   * Binding replacement is not supported yet; passing a non-empty
   * value throws. Declare bindings in the worker config.
   */
  bindings?: Record<string, unknown> | unknown[];
}

export interface TestServerOptions {
  /** Exactly one worker spec. Multi-worker setups throw for now. */
  workers?: TestWorkerSpec[];
  /** Shorthand single-worker fields (alternative to `workers`). */
  projectDir?: string;
  configPath?: string;
  env?: string;
  vars?: Record<string, string | number | boolean>;
  bindings?: Record<string, unknown> | unknown[];
  /** `of` binary to run. Default: `$OF_BIN` or `of` on PATH. */
  ofBin?: string;
  /** Extra flags appended to `of dev --test` (e.g. `--stub`, `--workerd <p>`). */
  devArgs?: string[];
  /**
   * Dedicated state-root directory. Default: a fresh mkdtemp root
   * per server, removed by close(). An explicit root is wiped by
   * reset() but kept by close().
   */
  stateRoot?: string;
  /** How long listen() waits for the ready line. Default 120000. */
  readyTimeoutMs?: number;
  /** SIGTERM grace period in close()/reset() before SIGKILL. Default 10000. */
  closeTimeoutMs?: number;
  /** Extra environment for the `of` process. */
  processEnv?: Record<string, string>;
}

/** One captured worker log record (a JSON line from `of dev --test`). */
export interface LogRecord {
  seq: number;
  workerId: string;
  tsMs: number;
  level: string;
  kind: string;
  message: string;
  outcome?: string;
  status?: number;
  code?: string;
  truncated?: boolean;
  [key: string]: unknown;
}

export interface TestServer {
  /** Spawn `of dev --test` and wait for the ready line. Idempotent while listening. */
  listen(): Promise<TestServer>;
  /** Stop the stack (SIGTERM, then SIGKILL) and remove an owned state root. Idempotent. */
  close(): Promise<void>;
  /**
   * Restart with empty storage: stops the stack, wipes the state
   * root, and starts again with the original options and logs cleared.
   */
  reset(): Promise<TestServer>;
  /** Fetch from the worker; paths and Request inputs are retargeted to this server's origin. */
  fetch(input: string | URL | Request, init?: RequestInit): Promise<Response>;
  /** Current worker URL (`http://127.0.0.1:<port>`), or null before listen(). */
  readonly url: string | null;
  /** Alias for `url`. */
  readonly baseUrl: string | null;
  /** Host control listener base from the ready line, or null before listen(). */
  readonly mgmt: string | null;
  /** State root in use (owned temp dir or explicit `stateRoot`). */
  readonly root: string | null;
  /** Live array of captured log records. */
  readonly logs: LogRecord[];
  getLogs(): LogRecord[];
  clearLogs(): void;
  /** Resolve once a log record matches (substring of message, or predicate). */
  waitForLog(
    match: string | ((record: LogRecord) => boolean),
    options?: { timeoutMs?: number; pollMs?: number },
  ): Promise<LogRecord>;
}

export declare function createTestServer(options?: TestServerOptions): TestServer;
export default createTestServer;
