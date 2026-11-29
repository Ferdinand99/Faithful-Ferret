// The live-update channel: a reader for the server's event stream and the
// client that keeps one stream open. An event is only a hint (Spec: Fase 1
// section 8.2, 8.7): it carries a `seq` and nothing else, and the engine reads
// and checks the feed itself. The event `shared` (delivery 2, § 8.9) carries
// nothing at all: it tells the feed of shared items to read its inbox
// (`onShared`); a client without that feed, as 0.13 was, ignores it.
// Nothing here decodes anything but a small JSON number, and nothing here is
// ever evaluated.
//
// Reading the stream follows the WHATWG event-stream rules (lines end in LF,
// CR or CRLF; a blank line ends an event; a line that starts with a colon is a
// comment) with two limits the standard does not have, because the sender is a
// server we may not trust: a line is at most 64 KiB, and so is the data of one
// event. A stream that breaks a limit is dropped.
import { ApiError } from "../api.mjs";

/** The path of the stream. */
export const EVENTS_PATH = "/api/sync/events";

/** The longest line, and the most data in one event, in bytes. */
const MAX_LINE_BYTES = 64 * 1024;

/** @typedef {{ event: string, data: string } | { comment: true }} StreamItem */

/**
 * A reader that is given the chunks of a stream as they come and gives back the
 * events and comments they complete. A line or an event that is not complete
 * waits for the next chunk.
 * @returns {{ push(chunk: Uint8Array): StreamItem[] }}
 */
export function parseEventStream() {
  const decoder = new TextDecoder("utf-8");
  /** The pieces of the line that has not ended yet (a long line that arrives in small chunks is joined once, not at every chunk). @type {string[]} */
  let pending = [];
  /** A CR ended the last line: an LF at the start of the next chunk belongs to it. */
  let skipLf = false;
  /** Bytes of the line that has not ended yet. */
  let lineBytes = 0;
  /** @type {string[]} */
  let data = [];
  let dataBytes = 0;
  let name = "";

  /** @param {string} text @param {StreamItem[]} out */
  function onLine(text, out) {
    if (text === "") {
      if (data.length > 0) out.push({ event: name === "" ? "message" : name, data: data.join("\n") });
      data = [];
      dataBytes = 0;
      name = "";
      return;
    }
    if (text.startsWith(":")) {
      out.push({ comment: true });
      return;
    }
    const colon = text.indexOf(":");
    const field = colon === -1 ? text : text.slice(0, colon);
    let value = colon === -1 ? "" : text.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field === "event") {
      name = value;
    } else if (field === "data") {
      dataBytes += value.length + 1; // characters: never more than the bytes
      if (dataBytes > MAX_LINE_BYTES) throw new RangeError("event stream: the data of one event is too long");
      data.push(value);
    }
    // `id` and `retry` are read by nobody here; any other field is ignored, as the standard says.
  }

  return {
    push(chunk) {
      // The limit is on bytes, counted before decoding, so a line cannot hide in a chunk.
      for (const byte of chunk) {
        if (byte === 0x0a || byte === 0x0d) lineBytes = 0;
        else if ((lineBytes += 1) > MAX_LINE_BYTES) throw new RangeError("event stream: a line is too long");
      }
      // The decoder drops a byte order mark at the start of the stream, as the standard asks.
      let text = decoder.decode(chunk, { stream: true });
      if (skipLf && text !== "") {
        skipLf = false;
        if (text.startsWith("\n")) text = text.slice(1);
      }
      /** @type {StreamItem[]} */
      const out = [];
      // Each character is looked at once: only the new text is scanned.
      let from = 0;
      for (let i = 0; i < text.length; i += 1) {
        const ch = text.charCodeAt(i);
        if (ch !== 0x0a && ch !== 0x0d) continue;
        pending.push(text.slice(from, i));
        const one = pending.length === 1 ? pending[0] : pending.join("");
        pending = [];
        from = i + 1;
        if (ch === 0x0d) {
          if (from < text.length) {
            if (text.charCodeAt(from) === 0x0a) {
              from += 1;
              i += 1;
            }
          } else {
            skipLf = true;
          }
        }
        onLine(one, out);
      }
      if (from < text.length) pending.push(text.slice(from));
      return out;
    },
  };
}

// ------------------------------------------------------------------ channel

/**
 * @typedef {object} Attempt a try to open the stream; `over` is set when it has ended (or been ended), and what it does after that is ignored
 * @property {AbortController} ctrl
 * @property {boolean} over
 * @property {boolean} hello
 * @property {ReadableStreamDefaultReader<Uint8Array> | null} reader
 * @property {unknown} helloTimer
 * @property {unknown} silenceTimer
 *
 * @typedef {"connecting" | "live" | "fallback" | "offline" | "unauthorized"} LiveState
 *
 * @typedef {object} Timers
 * @property {(fn: () => void, ms: number) => unknown} set
 * @property {(handle: unknown) => void} clear
 */

const realTimers = /** @type {Timers} */ ({
  set: (fn, ms) => setTimeout(fn, ms),
  clear: (handle) => clearTimeout(/** @type {any} */ (handle)),
});

/** The wait before a new try after the first failure, doubled for each one after it, up to the longest. */
const BACKOFF_FIRST_MS = 1_000;
const BACKOFF_LONGEST_MS = 60_000;
/** The wait after a 429 when the server named none, and the longest wait we take on its word (seconds). */
const THROTTLED_DEFAULT_S = 30;
const THROTTLED_LONGEST_S = 300;
/** In the fallback, a return to the page asks for a new try at most this often. */
const WAKE_GAP_MS = 5_000;
/** A stream that ends after its hello keeps the state "live" this long, so a quick reconnect is not announced. */
const LIVE_GRACE_MS = 5_000;
/** The backoff and a 429 wait vary by this share either way, so clients that were cut together do not return together. */
const JITTER = 0.2;

/** @param {number} step */
const backoff = (step) => Math.min(BACKOFF_LONGEST_MS, BACKOFF_FIRST_MS * 2 ** Math.min(step, 16));

/**
 * The `seq` of a `hello` or `sync` event, or null when the data is not a JSON
 * object with a whole number in `seq`. Nothing else in the data is read.
 * @param {string} data
 * @returns {number | null}
 */
function seqOf(data) {
  try {
    const seq = JSON.parse(data)?.seq;
    return Number.isSafeInteger(seq) && seq >= 0 ? seq : null;
  } catch {
    return null;
  }
}

/**
 * Keeps one event stream open for as long as it is started, and says each time
 * the server has something new (`onHint`). The rules:
 *
 * - No `hello` within `helloTimeoutMs` of the answer, or no bytes for
 *   `silenceMs`, ends the stream and counts as a failure of the connection.
 *   A new try follows after 1, 2, 4 ... 60 s.
 * - `maxFailures` failures in a row without a `hello` put the channel in the
 *   fallback: the engine is asked for a read every `fallbackRetryMs` (and when
 *   the page is shown again or the network returns), and the stream is tried
 *   again at the same times. A `hello` ends the fallback.
 * - 401 stops the channel for good (the session is over); 429 waits for the
 *   `Retry-After` of the server; a stream that ends after a `hello` (the
 *   server closes after an hour, or at a restart) is opened again, and the
 *   state stays "live" for a few seconds meanwhile.
 * - The wait after a failure or a 429 binds: the page being shown again or the
 *   network returning does not start a try before it has passed. (The wait in
 *   the fallback, and the wait with no network, do not bind.)
 * - With `confirm`, the first `hello` of each connection (the first one and
 *   every reconnect) is acted on only after `confirm()` has resolved: the web
 *   vault checks there that the session is still the unlocked account's. A
 *   `confirm` that rejects with a 401 stops the channel as a 401 of the stream
 *   does; any other rejection is a failed connection.
 *
 * @param {{
 *   api: { stream(path: string, options?: { signal?: AbortSignal }): Promise<ReadableStreamDefaultReader<Uint8Array>> },
 *   timers?: Timers,
 *   now?: () => number,
 *   onHint: (seq: number | null) => unknown,
 *   onState?: (state: LiveState) => void,
 *   onShared?: () => unknown,
 *   confirm?: () => Promise<unknown>,
 *   helloTimeoutMs?: number,
 *   silenceMs?: number,
 *   maxFailures?: number,
 *   fallbackRetryMs?: number,
 *   win?: any,
 *   random?: () => number,
 * }} options
 *   `timers`, `now`, `win` and `random` are for tests (a fake clock; a target for `focus` and
 *   `online`; the source of the jitter, a number from 0 up to 1).
 * @returns {{ start(): void, stop(): void, state(): LiveState }}
 */
export function createLiveChannel({
  api,
  timers = realTimers,
  now = Date.now,
  onHint,
  onState = () => {},
  onShared,
  confirm,
  helloTimeoutMs = 10_000,
  silenceMs = 60_000,
  maxFailures = 3,
  fallbackRetryMs = 300_000,
  win = globalThis,
  random = Math.random,
}) {
  /** @type {LiveState} */
  let state = "offline";
  let running = false;
  /** The try that is going on, or null. @type {Attempt | null} */
  let attempt = null;
  /** @type {unknown} */
  let retryTimer = null;
  let failures = 0;
  let step = 0;
  let liveSince = 0;
  let lastTryAt = 0;
  /** No try is started by `focus` or `online` before this time. */
  let notBefore = 0;
  /** @type {unknown} */
  let graceTimer = null;

  /** @param {number} ms */
  const jitter = (ms) => Math.round(ms * (1 - JITTER + 2 * JITTER * random()));

  function clearGrace() {
    if (graceTimer !== null) timers.clear(graceTimer);
    graceTimer = null;
  }

  /** @param {LiveState} next */
  function setState(next) {
    if (next !== "live") clearGrace();
    if (state === next) return;
    state = next;
    try {
      onState(next);
    } catch {
      // A listener must not break the channel.
    }
  }

  /** @param {number | null} seq */
  function hint(seq) {
    try {
      const result = onHint(seq);
      if (result && typeof (/** @type {any} */ (result)).catch === "function") /** @type {any} */ (result).catch(() => {});
    } catch {
      // A failed read is the engine's to report.
    }
  }

  function clearRetry() {
    if (retryTimer !== null) timers.clear(retryTimer);
    retryTimer = null;
  }

  /** @param {Attempt} one */
  function finish(one) {
    one.over = true;
    if (one.helloTimer !== null) timers.clear(one.helloTimer);
    if (one.silenceTimer !== null) timers.clear(one.silenceTimer);
    one.helloTimer = null;
    one.silenceTimer = null;
    try {
      one.ctrl.abort();
    } catch {
      // Already aborted.
    }
    try {
      void one.reader?.cancel().catch(() => {});
    } catch {
      // Nothing to cancel.
    }
    if (attempt === one) attempt = null;
  }

  /**
   * Starts a new try after `ms`. `binding`: the wait cannot be cut short by `focus` or `online`.
   * @param {number} ms
   * @param {boolean} binding
   */
  function later(ms, binding) {
    clearRetry();
    notBefore = binding ? now() + ms : 0;
    retryTimer = timers.set(() => {
      retryTimer = null;
      if (state === "fallback") hint(null);
      void connect();
    }, ms);
  }

  const offline = () => win?.navigator?.onLine === false;

  /**
   * A try is over. `error` is what ended it: an `ApiError` from the open, or
   * anything else for a broken stream; null for a stream the server closed.
   * @param {Attempt} one
   * @param {unknown} error
   */
  function ended(one, error) {
    if (one.over) return;
    const hadHello = one.hello;
    finish(one);
    if (!running) return;
    const status = error instanceof ApiError ? error.status : 0;
    if (status === 401) {
      setState("unauthorized");
      return; // the session is over: no retry until the next start
    }
    if (status === 429) {
      failures += 1;
      const seconds = Math.min(THROTTLED_LONGEST_S, Math.max(1, (error instanceof ApiError ? error.retryAfter : null) ?? THROTTLED_DEFAULT_S));
      const wait = jitter(seconds * 1000);
      if (failures >= maxFailures) fallback(wait);
      else {
        setState("connecting");
        later(wait, true);
      }
      return;
    }
    if (hadHello) {
      failures = 0;
      if (now() - liveSince >= silenceMs) step = 0;
      if (offline()) setState("offline");
      else if (state === "live" && graceTimer === null) {
        // Quick reconnects are not announced: the state goes on saying "live" for a few seconds.
        graceTimer = timers.set(() => {
          graceTimer = null;
          if (state === "live") setState("connecting");
        }, LIVE_GRACE_MS);
      } else if (state !== "live") setState("connecting");
      const wait = jitter(backoff(step));
      later(wait, true);
      step += 1;
      return;
    }
    if (offline()) {
      // No network is not the server's fault: wait for the network (the `online` event) or the next try.
      setState("offline");
      later(jitter(backoff(step)), false);
      step += 1;
      return;
    }
    failures += 1;
    if (failures >= maxFailures) {
      fallback(0);
      return;
    }
    setState("connecting");
    const wait = jitter(backoff(step));
    later(wait, true);
    step += 1;
  }

  /** @param {number} hold how long a `focus` or `online` must still wait (the `Retry-After` of a 429) */
  function fallback(hold) {
    const entering = state !== "fallback";
    step = 0; // after minutes of waiting, the quick failures before are forgotten
    setState("fallback");
    if (entering) hint(null);
    later(fallbackRetryMs, false);
    notBefore = hold > 0 ? now() + hold : 0;
  }

  /** @param {Attempt} one */
  function armSilence(one) {
    if (one.silenceTimer !== null) timers.clear(one.silenceTimer);
    one.silenceTimer = timers.set(() => ended(one, new Error("silence")), silenceMs);
  }

  async function connect() {
    if (!running || attempt) return;
    clearRetry();
    lastTryAt = now();
    /** @type {Attempt} */
    const one = { ctrl: new AbortController(), over: false, hello: false, reader: null, helloTimer: null, silenceTimer: null };
    attempt = one;
    // Deviation from the design: the design counts the ten seconds from the answer's headers. This timer
    // starts with the request, so a request that never gets an answer fails too (stricter than the design).
    // It is started again when the headers arrive, so the hello still has the full time.
    one.helloTimer = timers.set(() => ended(one, new Error("no_hello")), helloTimeoutMs);
    /** @type {ReadableStreamDefaultReader<Uint8Array>} */
    let reader;
    try {
      reader = await api.stream(EVENTS_PATH, { signal: one.ctrl.signal });
    } catch (error) {
      if (!one.over) ended(one, error);
      return;
    }
    if (one.over) {
      void reader.cancel().catch(() => {});
      return;
    }
    one.reader = reader;
    if (one.helloTimer !== null) timers.clear(one.helloTimer);
    one.helloTimer = timers.set(() => ended(one, new Error("no_hello")), helloTimeoutMs);
    const parser = parseEventStream();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (one.over) return;
        if (done) break;
        armSilence(one);
        for (const item of parser.push(value)) {
          if (one.over) return;
          if (!("event" in item)) continue;
          if (item.event === "hello") {
            const seq = seqOf(item.data);
            if (seq === null) throw new Error("bad hello");
            if (!one.hello) {
              if (one.helloTimer !== null) timers.clear(one.helloTimer);
              one.helloTimer = null;
              if (confirm !== undefined) {
                // Nothing of this connection is acted on before the check has passed (see above). A rejection ends the try.
                await confirm();
                if (one.over) return;
              }
              one.hello = true;
              clearGrace();
              failures = 0;
              liveSince = now();
              setState("live");
            }
            hint(seq);
          } else if (item.event === "sync" && one.hello) {
            hint(seqOf(item.data));
          } else if (item.event === "shared" && one.hello && onShared !== undefined) {
            // Its data is not read: the feed reads and checks the inbox itself.
            try {
              const result = onShared();
              if (result && typeof (/** @type {any} */ (result)).catch === "function") /** @type {any} */ (result).catch(() => {});
            } catch {
              // A failed read is the feed's to report.
            }
          }
        }
      }
    } catch (error) {
      if (!one.over) ended(one, error);
      return;
    }
    if (!one.over) ended(one, null);
  }

  /** The page is shown again, or the network is back: try now instead of waiting. */
  function wake() {
    if (!running || attempt || retryTimer === null) return;
    if (now() < notBefore) return; // a 429 or a backoff has not run out
    if (state === "fallback" && now() - lastTryAt < WAKE_GAP_MS) return;
    clearRetry();
    void connect();
  }

  const WAKE_EVENTS = ["focus", "online"];

  return {
    start() {
      if (running) return;
      running = true;
      failures = 0;
      step = 0;
      setState("connecting");
      for (const name of WAKE_EVENTS) win?.addEventListener?.(name, wake);
      void connect();
    },
    stop() {
      if (!running) return;
      running = false;
      for (const name of WAKE_EVENTS) win?.removeEventListener?.(name, wake);
      clearRetry();
      clearGrace();
      notBefore = 0;
      if (attempt) finish(attempt);
      // A stopped channel is not connected; nobody is told (the screen it served is gone).
      state = "offline";
    },
    state: () => state,
  };
}
