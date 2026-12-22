// What federation saw while the app ran, for the checks in
// `@absolutejs/secure-messaging-federation/health`: calls to the signature
// provider, the replay store, the abuse-evidence provider and the transport,
// and how sessions and incoming envelopes went.
//
// The log is per process and lives on `globalThis` under a registered symbol,
// so every bundled entry point shares one log. Only call names and outcome
// kinds are kept: never a domain, session, route, envelope id or payload.

export type FederationHealthSeries =
  | "directory"
  | "evidence"
  | "inbound"
  | "replay"
  | "session"
  | "signer"
  | "transport";

export type FederationFailureKind =
  | "authentication"
  | "busy"
  | "conflict"
  | "credentials"
  | "down"
  | "downgrade"
  | "error"
  | "expired"
  | "full"
  | "invalid"
  | "permission"
  | "policy"
  | "readonly"
  | "rejected"
  | "replay"
  | "schema"
  | "timeout"
  | "unsupported";

export type FederationHealthEvent = {
  at: number;
  key: string;
  kind: FederationFailureKind | "success";
  ok: boolean;
};

const FEDERATION_CODES = {
  "authentication-failed": "authentication",
  "downgrade-detected": "downgrade",
  expired: "expired",
  "invalid-input": "invalid",
  "policy-rejected": "policy",
  replay: "replay",
  unsupported: "unsupported",
} as const satisfies Record<string, FederationFailureKind>;

export type FederationHealthCounts = { failed: number; ok: number };

type FederationHealthLog = {
  counts: Map<string, Map<number, FederationHealthCounts>>;
  lastSuccess: Map<string, number>;
  series: Map<FederationHealthSeries, FederationHealthEvent[]>;
};

const MINUTE = 60_000;
const RETENTION_MS = 60 * MINUTE;
const MAX_EVENTS = 500;
const MAX_KEYS = 1_000;
const SUCCESS_SPACING_MS = 1_000;
const STATE = Symbol.for("@absolutejs/secure-messaging-federation/health-log");

const isLog = (value: unknown): value is FederationHealthLog =>
  value instanceof Object &&
  Reflect.get(value, "series") instanceof Map &&
  Reflect.get(value, "lastSuccess") instanceof Map;

const sharedLog = () => {
  const existing: unknown = Reflect.get(globalThis, STATE);
  if (isLog(existing)) return existing;
  const fresh: FederationHealthLog = {
    counts: new Map(),
    lastSuccess: new Map(),
    series: new Map(),
  };
  Reflect.set(globalThis, STATE, fresh);
  return fresh;
};

const log = sharedLog();

const capped = <Key>(entries: {
  size: number;
  delete: (key: Key) => boolean;
  keys: () => Iterable<Key>;
}) => {
  for (const key of entries.keys()) {
    if (entries.size <= MAX_KEYS) return;
    entries.delete(key);
  }
};

const count = (
  name: string,
  added: Partial<FederationHealthCounts>,
  when: number,
) => {
  let minutes = log.counts.get(name);
  if (!minutes) {
    minutes = new Map();
    log.counts.set(name, minutes);
    capped(log.counts);
  }
  const minute = Math.floor(when / MINUTE) * MINUTE;
  let counts = minutes.get(minute);
  if (!counts) {
    counts = { failed: 0, ok: 0 };
    minutes.set(minute, counts);
    for (const at of minutes.keys())
      if (at < when - RETENTION_MS) minutes.delete(at);
  }
  counts.failed += added.failed ?? 0;
  counts.ok += added.ok ?? 0;
};

const append = (
  series: FederationHealthSeries,
  event: FederationHealthEvent,
) => {
  const events = log.series.get(series) ?? [];
  events.push(event);
  if (events.length >= MAX_EVENTS * 2) events.splice(0, MAX_EVENTS);
  log.series.set(series, events);
};

/** Success events are spaced a second apart, but the first one after a failure
 *  is always kept: "in a row" must mean nothing worked in between. */
export const recordFederationSuccess = (
  series: FederationHealthSeries,
  key: string,
  when = Date.now(),
) => {
  const name = `${series}:${key}`;
  count(name, { ok: 1 }, when);
  const last = log.lastSuccess.get(name);
  if (last !== undefined && when - last < SUCCESS_SPACING_MS) return;
  log.lastSuccess.set(name, when);
  capped(log.lastSuccess);
  append(series, { at: when, key, kind: "success", ok: true });
};

export const recordFederationProblem = (
  series: FederationHealthSeries,
  key: string,
  kind: FederationFailureKind,
  when = Date.now(),
) => {
  const name = `${series}:${key}`;
  count(name, { failed: 1 }, when);
  log.lastSuccess.delete(name);
  append(series, { at: when, key, kind, ok: false });
};

const read = (value: unknown, name: string): unknown =>
  value instanceof Object ? Reflect.get(value, name) : undefined;

const MAX_CAUSES = 5;
const causesOf = (error: unknown) => {
  const chain: unknown[] = [];
  for (
    let link = error;
    link instanceof Object &&
    chain.length < MAX_CAUSES &&
    !chain.includes(link);
    link = read(link, "cause")
  ) {
    chain.push(link);
    // fetch reports a host with several addresses as an AggregateError whose
    // reasons are in `errors`, not `cause`.
    const errors = read(link, "errors");
    if (Array.isArray(errors))
      for (const each of errors.slice(0, MAX_CAUSES))
        if (each instanceof Object && !chain.includes(each)) chain.push(each);
  }
  return chain;
};

const statusOf = (error: unknown) => {
  for (const name of ["status", "statusCode", "httpStatus"]) {
    const value = Number(read(error, name));
    if (Number.isInteger(value) && value >= 100 && value < 600) return value;
  }
  const nested = Number(read(read(error, "response"), "status"));
  return Number.isInteger(nested) ? nested : Number.NaN;
};

/* Postgres reports a five-character SQLSTATE: in `code` (node-postgres,
 * postgres.js) or `errno` (Bun's SQL). */
const sqlStateOf = (error: unknown) =>
  [read(error, "code"), read(error, "errno")].find(
    (value): value is string =>
      typeof value === "string" && /^[0-9A-Z]{5}$/u.test(value),
  );

const SQL_STATES: ReadonlyArray<[RegExp, FederationFailureKind]> = [
  [/^28P01$|^28000$/u, "credentials"],
  [/^42P01$|^42703$|^42883$/u, "schema"],
  [/^42501$/u, "permission"],
  [/^25006$/u, "readonly"],
  [/^57014$/u, "timeout"],
  [/^53100$/u, "full"],
  [/^53/u, "busy"],
  [/^08|^57P0[123]$/u, "down"],
  [/^40001$|^40P01$/u, "conflict"],
];

const FAILURE_KINDS: ReadonlySet<string> = new Set<FederationFailureKind>([
  "authentication",
  "busy",
  "conflict",
  "credentials",
  "down",
  "downgrade",
  "error",
  "expired",
  "full",
  "invalid",
  "permission",
  "policy",
  "readonly",
  "rejected",
  "replay",
  "schema",
  "timeout",
  "unsupported",
]);

/** The property an adapter sets on an error (or its cause) to say what kind of
 *  failure it is, when only the adapter knows. */
export const FEDERATION_FAILURE = "federationFailure";

/**
 * An error that says its kind, for an adapter to throw (or pass as `cause`).
 * Only the name and the kind are read; the message never reaches the log.
 */
export const federationFailure = (
  kind: FederationFailureKind,
  message = "Federation failed",
  options: { cause?: unknown; name?: string } = {},
): Error & { federationFailure: FederationFailureKind } => {
  const error = new Error(
    message,
    options.cause === undefined ? undefined : { cause: options.cause },
  );
  if (options.name) error.name = options.name;
  return Object.assign(error, { federationFailure: kind });
};

/* Redis answers with an error word first: NOAUTH, READONLY, OOM... */
const REDIS: ReadonlyArray<[RegExp, FederationFailureKind]> = [
  [/^(?:NOAUTH|WRONGPASS)\b/u, "credentials"],
  [/^NOPERM\b/u, "permission"],
  [/^READONLY\b/u, "readonly"],
  [/^OOM\b/u, "full"],
  [/^(?:LOADING|BUSY|TRYAGAIN|MASTERDOWN|CLUSTERDOWN)\b/u, "busy"],
];

const kindOf = (error: unknown): FederationFailureKind => {
  const hinted = read(error, FEDERATION_FAILURE);
  if (typeof hinted === "string" && FAILURE_KINDS.has(hinted))
    return hinted as FederationFailureKind;
  const message = read(error, "message");
  const redis =
    typeof message === "string" &&
    REDIS.find(([pattern]) => pattern.test(message));
  if (redis) return redis[1];
  const state = sqlStateOf(error);
  const known = state && SQL_STATES.find(([pattern]) => pattern.test(state));
  if (known) return known[1];
  // The package's own errors carry a code.
  if (read(error, "name") === "FederationError") {
    const code = read(error, "code");
    if (typeof code === "string" && code in FEDERATION_CODES)
      return FEDERATION_CODES[code as keyof typeof FEDERATION_CODES];
  }
  const text = [
    read(error, "name"),
    read(error, "code"),
    read(error, "errno"),
    read(error, "message"),
  ]
    .filter((part) => typeof part === "string")
    .join(" ");
  const status = statusOf(error);
  if (
    /TimeoutError|ETIMEDOUT|timed? ?out/iu.test(text) ||
    status === 408 ||
    status === 504
  )
    return "timeout";
  if (
    (status >= 500 && status < 600) ||
    /ECONNREFUSED|ECONNRESET|ENOTFOUND|EAI_AGAIN|EPIPE|fetch failed|unable to connect|Connection terminated|connection closed/iu.test(
      text,
    )
  )
    return "down";
  if (
    status === 401 ||
    status === 403 ||
    /unauthori[sz]ed|forbidden|invalid api key|password authentication failed/iu.test(
      text,
    )
  )
    return "credentials";
  if (status === 429) return "busy";
  if (status >= 400 && status < 500) return "rejected";
  return "error";
};

/** The first cause that says more than "it failed". */
export const federationFailureKind = (error: unknown): FederationFailureKind =>
  causesOf(error)
    .map(kindOf)
    .find((kind) => kind !== "error") ?? "error";

export const recordFederationFailure = (
  series: FederationHealthSeries,
  key: string,
  error: unknown,
) => recordFederationProblem(series, key, federationFailureKind(error));

export const federationCounts = (
  series: FederationHealthSeries,
  key: string,
  since: number,
) => {
  const total: FederationHealthCounts = { failed: 0, ok: 0 };
  for (const [minute, counts] of log.counts.get(`${series}:${key}`) ?? []) {
    if (minute + MINUTE <= since) continue;
    total.failed += counts.failed;
    total.ok += counts.ok;
  }
  return total;
};

export const federationHealthEvents = (series: FederationHealthSeries) => {
  const oldest = Date.now() - RETENTION_MS;
  return (log.series.get(series) ?? []).filter((event) => event.at >= oldest);
};

/** Forget everything recorded, for tests. */
export const clearFederationHealthLog = () => {
  log.counts.clear();
  log.lastSuccess.clear();
  log.series.clear();
};

const isThenable = (value: unknown): value is PromiseLike<unknown> =>
  value instanceof Object && typeof Reflect.get(value, "then") === "function";

const WATCHED = Symbol.for("@absolutejs/secure-messaging-federation/watched");

/**
 * Record every method call on a dependency in a series, keyed by the method.
 * Methods run on the object itself; wrapping twice records once.
 */
export const watchFederationCalls = <Target extends object>(
  series: FederationHealthSeries,
  target: Target,
): Target => {
  if (Reflect.get(target, WATCHED) === true) return target;
  /* The proxy stands on an empty object that inherits from the dependency,
   * not on the dependency itself: a frozen store's methods are
   * non-configurable, and a proxy must return those exactly as they are. */
  const stand: Target = Object.create(target);
  return new Proxy(stand, {
    get: (_stand, property) => {
      const object = target;
      if (property === WATCHED) return true;
      const value: unknown = Reflect.get(object, property, object);
      if (typeof value !== "function" || typeof property !== "string")
        return value;
      return (...args: unknown[]) => {
        let result: unknown;
        try {
          result = Reflect.apply(value, object, args);
        } catch (error) {
          recordFederationFailure(series, property, error);
          throw error;
        }
        if (!isThenable(result)) return result;
        return Promise.resolve(result).then(
          (resolved) => {
            recordFederationSuccess(series, property);
            return resolved;
          },
          (error: unknown) => {
            recordFederationFailure(series, property, error);
            throw error;
          },
        );
      };
    },
  });
};

/**
 * Record how a step that judges a peer's input went: success, or the
 * federation error it refused with. Errors from a dependency (a signer or
 * store throwing) are left to that dependency's own series, and a duplicate
 * envelope is the replay check working, so neither counts here.
 */
export const recordFederationOutcome = async <Result>(
  series: FederationHealthSeries,
  key: string,
  run: () => Promise<Result>,
): Promise<Result> => {
  try {
    const result = await run();
    recordFederationSuccess(series, key);
    return result;
  } catch (error) {
    if (
      read(error, "name") === "FederationError" &&
      read(error, "code") !== "replay"
    )
      recordFederationFailure(series, key, error);
    throw error;
  }
};
