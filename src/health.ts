/**
 * `@absolutejs/secure-messaging-federation/health` — the health checks of
 * federation, for `@absolutejs/health`. Each check is described, so a status
 * page can import it. All of them are for the team.
 *
 *   const checker = createHealthChecker({
 *     checks: createFederationHealthChecks(),
 *   });
 *
 * Nothing to wire: the functions record each call to the signature provider,
 * the replay store and the abuse-evidence provider, and how negotiations and
 * incoming envelopes went; delivery bridges record the transport through
 * `watchFederationTransport`. Our own dependencies failing fails a check.
 * Peers refusing to negotiate, or sending envelopes that don't verify, only
 * warns: other servers control those, and one shouldn't be able to fail our
 * health. Messages name calls and outcome kinds only: never a domain,
 * session, route, envelope or payload.
 */
import type {
  CheckResult,
  HealthCheckDefinition,
  HealthDescription,
  HealthStatus,
} from "@absolutejs/health";
import {
  federationCounts,
  federationHealthEvents,
  type FederationFailureKind,
  type FederationHealthEvent,
  type FederationHealthSeries,
} from "./healthLog";

export {
  clearFederationHealthLog,
  FEDERATION_FAILURE,
  federationFailure,
  federationFailureKind,
  recordFederationFailure,
  recordFederationOutcome,
  recordFederationProblem,
  recordFederationSuccess,
  watchFederationCalls,
  type FederationFailureKind,
  type FederationHealthEvent,
  type FederationHealthSeries,
} from "./healthLog";

export type FederationHealthCheckName =
  | "federation_signer"
  | "federation_replay"
  | "federation_transport"
  | "federation_directory"
  | "federation_evidence"
  | "federation_sessions"
  | "federation_inbound";

export type FederationHealthOptions = {
  /** Suggested status page heading, for checks you make public. */
  group?: string;
  /** The window failures are counted over. Default 15 min. */
  windowMs?: number;
  /** Failures in a row, with no success between, that fail a check. Default 3. */
  failAfter?: number;
  /** After the checks are created, how long a failing check passes (with
   *  `observed.wouldBe`). Default 2 min. */
  graceMs?: number;
  /** Leave out checks for parts the app doesn't use. */
  exclude?: readonly FederationHealthCheckName[];
  /** Per check: change its title, impact, audience, group or summary. */
  describe?: Partial<
    Record<FederationHealthCheckName, Partial<HealthDescription>>
  >;
  /** Clock, for tests. */
  now?: () => number;
};

const SOURCE = "@absolutejs/secure-messaging-federation";
const MINUTE = 60_000;
const DEFAULT_WINDOW_MS = 15 * MINUTE;
const DEFAULT_GRACE_MS = 2 * MINUTE;
const DEFAULT_FAIL_AFTER = 3;
/* Half of them failing is broken, even when others get through. */
const BROKEN_SHARE = 0.5;
const ATTEMPTS_TO_JUDGE = 5;

/* Refused credentials or missing tables stop everything until fixed. */
const LASTING: readonly FederationHealthEvent["kind"][] = [
  "credentials",
  "schema",
];
const REASONS: Partial<Record<FederationFailureKind, string>> = {
  authentication: ": signatures don't verify (has a peer rotated its keys?)",
  busy: ": it is rate limiting or out of capacity",
  conflict: ": writes keep colliding",
  credentials: ": it refuses the app's credentials",
  down: ": it can't be reached",
  downgrade:
    ": offers or confirmations don't match what was negotiated (a misconfigured or tampering peer)",
  expired: ": they arrive expired (are the clocks in step?)",
  full: ": it is out of space",
  invalid: ": they are malformed or addressed elsewhere",
  permission: ": it refuses the app's role",
  policy: ": they break local limits",
  readonly: ": it only accepts reads",
  rejected: ": it refuses the request",
  schema: ": its tables are missing or out of date",
  timeout: ": it doesn't answer in time",
  unsupported: ": no profile both sides accept (do the peers' profiles match?)",
};

const verdict = (
  status: HealthStatus,
  message: string,
  observed?: Record<string, unknown>,
): CheckResult => ({ message, status, ...(observed && { observed }) });

const failuresInRow = (events: readonly FederationHealthEvent[]) =>
  events.slice(events.findLastIndex((event) => event.ok) + 1);

const plural = (count: number, one: string, many: string) =>
  `${count} ${count === 1 ? one : many}`;
const times = (count: number) => plural(count, "time", "times");

const reason = (events: readonly FederationHealthEvent[]) => {
  const [first] = events;
  return first &&
    first.kind !== "success" &&
    events.every((event) => event.kind === first.kind)
    ? (REASONS[first.kind] ?? "")
    : "";
};

export const createFederationHealthChecks = (
  options: FederationHealthOptions = {},
) => {
  const now = options.now ?? Date.now;
  const createdAt = now();
  const windowMs = options.windowMs ?? DEFAULT_WINDOW_MS;
  const failAfter = options.failAfter ?? DEFAULT_FAIL_AFTER;
  const graceMs = options.graceMs ?? DEFAULT_GRACE_MS;
  const excluded = new Set(options.exclude ?? []);
  const inWindow = `in the last ${Math.round(windowMs / MINUTE)} min`;

  const graced = (result: CheckResult): CheckResult =>
    result.status !== "pass" && now() - createdAt < graceMs
      ? verdict("pass", `Starting: ${result.message}`, {
          ...result.observed,
          wouldBe: result.status,
        })
      : result;

  const checks: HealthCheckDefinition[] = [];
  const add = (
    name: FederationHealthCheckName,
    description: Omit<HealthDescription, "impact"> &
      Partial<Pick<HealthDescription, "impact">>,
    check: () => CheckResult | Promise<CheckResult>,
  ) => {
    if (excluded.has(name)) return;
    const audience =
      options.describe?.[name]?.audience ?? description.audience ?? "team";
    checks.push({
      check: async () => graced(await check()),
      describe: {
        impact: "degraded",
        ...(options.group && audience === "public" && { group: options.group }),
        ...description,
        ...options.describe?.[name],
        audience,
        source: SOURCE,
      },
      kind: "readiness",
      name,
    });
  };

  /* Each part is judged by itself, so one that always fails can't hide behind
   * the others. */
  const judge = (
    series: FederationHealthSeries,
    words: { failed: string; working: string },
    settings: { quiet?: FederationFailureKind; share?: number } = {},
  ) => {
    const since = now() - windowMs;
    const tolerated = settings.share ?? 0;
    const events = federationHealthEvents(series).filter(
      (event) => event.at >= since,
    );
    const byPart = Map.groupBy(events, (event) => event.key);
    const parts = [...byPart].map(([key, own]) => {
      const counts = federationCounts(series, key, since);
      return {
        counts,
        failures: own.filter((event) => !event.ok),
        key,
        row: failuresInRow(own),
        share: counts.failed / Math.max(1, counts.failed + counts.ok),
      };
    });
    const worst = parts.toSorted((a, b) => b.row.length - a.row.length);
    const observed = {
      failing: parts
        .filter((part) => part.failures.length > 0)
        .map((part) => part.key),
      failures: parts.reduce((sum, part) => sum + part.counts.failed, 0),
      failuresInRow: worst[0]?.row.length ?? 0,
      successes: parts.reduce((sum, part) => sum + part.counts.ok, 0),
      windowMs,
    };
    const stays = worst.find(({ row }) => {
      const last = row.at(-1);
      return last !== undefined && LASTING.includes(last.kind);
    });
    if (stays)
      return verdict(
        "fail",
        `${words.failed}${reason(stays.row.slice(-1))}`,
        observed,
      );
    const [longest] = worst;
    if (longest && longest.row.length >= failAfter)
      return verdict(
        "fail",
        `${words.failed} ${times(longest.row.length)} in a row${reason(longest.row)}`,
        observed,
      );
    const message = (part: (typeof parts)[number]) =>
      `${words.failed} ${times(part.counts.failed)} ${inWindow}${reason(part.failures)}`;
    const broken = parts.find(
      ({ counts, share }) =>
        counts.failed + counts.ok >= ATTEMPTS_TO_JUDGE && share >= BROKEN_SHARE,
    );
    if (broken) return verdict("fail", message(broken), observed);
    // A quiet kind only counts in a row or as a broken share: anyone can
    // send one forged request.
    const some = parts.find(
      ({ failures, share }) =>
        failures.some((event) => event.kind !== settings.quiet) &&
        share >= tolerated,
    );
    if (some) return verdict("warn", message(some), observed);
    return verdict("pass", words.working, observed);
  };

  /* What peers send is theirs to get right: at most a warning. */
  const peers = (
    series: FederationHealthSeries,
    words: { failed: string; working: string },
  ): CheckResult => {
    const result = judge(series, words);
    return result.status === "fail" ? { ...result, status: "warn" } : result;
  };

  add(
    "federation_signer",
    {
      impact: "partial_outage",
      summary:
        "The signature provider fails, so envelopes and session confirmations can't be signed or verified and federation stops. Refused credentials fail at once.",
      title: "Federation signing",
    },
    () =>
      judge("signer", {
        failed: "Calling the signature provider failed",
        working: "The signature provider answers",
      }),
  );

  add(
    "federation_replay",
    {
      impact: "partial_outage",
      summary:
        "The replay store fails, so incoming envelopes can't be accepted. Missing tables fail at once.",
      title: "Federation replay store",
    },
    () =>
      judge("replay", {
        failed: "The replay store failed",
        working: "The replay store answers",
      }),
  );

  add(
    "federation_transport",
    {
      impact: "partial_outage",
      summary:
        "The transport to other servers fails, so envelopes can't be sent, received or acknowledged. Recorded by delivery bridges through watchFederationTransport.",
      title: "Federation transport",
    },
    () =>
      judge("transport", {
        failed: "Calling the federation transport failed",
        working: "The federation transport answers",
      }),
  );

  add(
    "federation_directory",
    {
      impact: "partial_outage",
      summary:
        "The app's route and session directory fails (usually its database), so messages can't be routed to or from other servers. Recorded by delivery bridges.",
      title: "Federation routing directory",
    },
    () =>
      judge("directory", {
        failed: "Looking up federation routes failed",
        working: "Federation routes resolve",
      }),
  );

  add(
    "federation_evidence",
    {
      summary:
        "The abuse-evidence provider fails, so people can't report abuse to other servers.",
      title: "Abuse reporting",
    },
    () =>
      judge("evidence", {
        failed: "Sealing abuse evidence failed",
        working: "Abuse evidence can be sealed",
      }),
  );

  add(
    "federation_sessions",
    {
      summary:
        "Negotiating or activating sessions with other servers keeps being refused: no profile in common, offers that don't match, signatures that don't verify or offers that expired. Warns only, since peers control it.",
      title: "Federation sessions",
    },
    () =>
      peers("session", {
        failed: "Federation sessions were refused",
        working: "Federation sessions are agreed",
      }),
  );

  add(
    "federation_inbound",
    {
      summary:
        "Envelopes from other servers keep being refused: signatures that don't verify, expired, malformed or over the limits. Duplicates don't count. Warns only, since peers control it.",
      title: "Incoming federation",
    },
    () =>
      peers("inbound", {
        failed: "Incoming envelopes were refused",
        working: "Incoming envelopes are accepted",
      }),
  );

  return checks;
};
