import { digestCanonical } from "./canonical";
import { authenticateFederationEnvelope } from "./envelope";
import {
  encodeSignedFederationEnvelope,
  decodeSignedFederationEnvelope,
} from "./wire";
import { requireDomain, requireToken } from "./validation";
import type {
  SignedFederationEnvelope as Signed,
  FederationSession,
  FederationLimits,
  FederationSignatureProvider,
} from "./types";

export type FederationScope = {
  tenantId: string;
  deviceId: string;
  localDomain: string;
};
export type FederationHold = "expired" | "conflict" | "revoked" | "invalid";
export type FederationReview = {
  reviewId: string;
  decision: "discard" | "release";
  reason: string;
  evidence: string;
};
type Incoming = {
  authenticatedPeerDomain: string;
  messages: readonly Signed[];
};
export type FederationInbox = FederationScope & {
  durable: true;
  enqueue(input: Incoming): Promise<"accepted" | "duplicate">;
  lease(
    maximum: number,
  ): Promise<
    | { cursor: string; conversationId: string; messages: readonly Signed[] }
    | undefined
  >;
  acknowledge(cursor: string): Promise<void>;
  quarantine(
    cursor: string,
    reason: FederationHold,
    index: number,
  ): Promise<void>;
  assertCurrent(cursor: string): Promise<void>;
};
export type FederationJournal = FederationScope & {
  durable: true;
  loadOrCreate(
    key: string,
    binding: string,
    create: () => Promise<Signed>,
  ): Promise<Signed>;
};
type Query = {
  query: (
    sql: string,
    values: unknown[],
  ) => Promise<{ rows: Record<string, unknown>[] }>;
};
export type FederationTransactionRunner = {
  transaction<T>(run: (db: Query) => Promise<T>): Promise<T>;
};
export type FederationAuthority = {
  resolve: (
    scope: FederationScope,
    signed: Signed,
  ) => Promise<
    { conversationId: string; session: FederationSession } | undefined
  >;
  authorize: (
    scope: FederationScope,
    conversationId: string,
    signed: Signed,
  ) => Promise<boolean>;
  review: (
    input: FederationScope &
      FederationReview & {
        conversationId: string;
        reasonCode: FederationHold;
        digest: string;
      },
  ) => Promise<{ actorId: string; allowed: true } | undefined>;
};
export const FEDERATION_POSTGRES_SCHEMA = `
CREATE TABLE IF NOT EXISTS absolute_fed_devices(scope text primary key);
CREATE TABLE IF NOT EXISTS absolute_fed_frames(
 seq bigint generated always as identity primary key,
 scope text not null, identity_key text not null, digest text not null, conversation text not null,
 wire text, deadline bigint not null, batch text, hold text, review_id text, unique(scope,identity_key));
CREATE INDEX IF NOT EXISTS absolute_fed_ready ON absolute_fed_frames(scope,seq) WHERE wire IS NOT NULL;
CREATE TABLE IF NOT EXISTS absolute_fed_leases(scope text not null,cursor_id text not null,batch text not null,deadline bigint not null,phase text not null,primary key(scope,cursor_id));
CREATE UNIQUE INDEX IF NOT EXISTS absolute_fed_active ON absolute_fed_leases(scope) WHERE phase='active';
CREATE TABLE IF NOT EXISTS absolute_fed_reviews(scope text not null,review_id text not null,record text not null,primary key(scope,review_id));
CREATE TABLE IF NOT EXISTS absolute_fed_outgoing(scope text not null,id text not null,binding text not null,wire text not null,primary key(scope,id));
`;
const guard = (ok: unknown): void => {
  if (!ok) throw Error("Federation operation rejected");
};
const decode = (wire: unknown) =>
  decodeSignedFederationEnvelope(new TextEncoder().encode(String(wire)), {
    maximumEnvelopeBytes: 16777216,
    maximumPayloadBytes: 12582912,
    maximumSignatureBytes: 65536,
  });
const encode = (s: Signed) => {
  const bytes = encodeSignedFederationEnvelope(s);
  guard(bytes.length <= 16777216);
  return new TextDecoder().decode(bytes);
};
export function createPostgresFederationStore(
  options: FederationScope & {
    runner: FederationTransactionRunner;
    authority: FederationAuthority;
    limits: FederationLimits;
    signatureProvider: FederationSignatureProvider;
    leaseMs: number;
    capacity: number;
    now?: () => number;
  },
) {
  const {
    tenantId,
    deviceId,
    localDomain,
    authority,
    runner,
    capacity,
    leaseMs,
    signatureProvider,
  } = options;
  const scope = Object.freeze({ tenantId, deviceId, localDomain }),
    key = JSON.stringify(scope),
    limits = structuredClone(options.limits);
  requireDomain(localDomain, "Local domain");
  for (const v of [tenantId, deviceId]) requireToken(v, "Scope");
  guard(
    Number.isSafeInteger(leaseMs) &&
      leaseMs > 0 &&
      leaseMs <= 300000 &&
      Number.isSafeInteger(capacity) &&
      capacity > 0 &&
      capacity <= 100000 &&
      Number.isSafeInteger(limits.maximumMessagesPerBatch) &&
      limits.maximumMessagesPerBatch > 0 &&
      limits.maximumMessagesPerBatch <= 1000,
  );
  for (const f of [
    runner?.transaction,
    authority?.resolve,
    authority?.authorize,
    authority?.review,
    signatureProvider?.verify,
  ])
    guard(typeof f === "function");
  const now = () => {
    const at = options.now?.() ?? Date.now();
    guard(Number.isSafeInteger(at));
    return at;
  };
  type Exec = (
    sql: string,
    ...args: unknown[]
  ) => Promise<Record<string, unknown>[]>;
  const locked = <T>(fn: (q: Exec) => Promise<T>) =>
    runner.transaction(async (db) => {
      const q: Exec = async (sql, ...args) =>
        (await db.query(sql, [key, ...args])).rows;
      await q(
        "insert into absolute_fed_devices values($1) on conflict do nothing",
      );
      await q(
        "select scope from absolute_fed_devices where scope=$1 for update",
      );
      return fn(q);
    });
  async function validate(signed: Signed) {
    const route = await authority.resolve(scope, structuredClone(signed));
    if (!route) throw Error("Federation route unavailable");
    requireToken(route.conversationId, "Conversation");
    await authenticateFederationEnvelope({
      signed,
      session: route.session,
      signatureProvider,
      limits,
      localDomain,
      now: now(),
    });
    return route.conversationId;
  }
  const permitted = async (s: Signed, c: string) =>
    (await authority.authorize(scope, c, structuredClone(s))) === true &&
    s.envelope.expiresAt > now();
  async function invalidate(q: Exec, batch: unknown) {
    if (!batch) return;
    await q(
      "update absolute_fed_leases set phase='stale' where scope=$1 and batch=$2 and phase='active'",
      batch,
    );
    await q(
      "update absolute_fed_frames set batch=null where scope=$1 and batch=$2",
      batch,
    );
  }
  async function hold(
    q: Exec,
    row: Record<string, unknown>,
    reason: FederationHold,
  ) {
    const active = await q(
      "select distinct batch from absolute_fed_frames where scope=$1 and conversation=$2 and batch is not null",
      row.conversation,
    );
    for (const a of active) await invalidate(q, a.batch);
    await q(
      "update absolute_fed_frames set hold=$3,review_id=$4 where scope=$1 and seq=$2",
      row.seq,
      reason,
      crypto.randomUUID(),
    );
  }
  async function live(q: Exec, cursor: string) {
    const [r] = await q(
      "select * from absolute_fed_leases where scope=$1 and cursor_id=$2",
      cursor,
    );
    guard(r?.phase === "active" && Number(r.deadline) > now());
    return r!.batch;
  }
  const inbox: FederationInbox = {
    ...scope,
    durable: true,
    async enqueue({ messages, authenticatedPeerDomain }) {
      guard(
        messages.length > 0 &&
          messages.length <= limits.maximumMessagesPerBatch,
      );
      const items: {
        id: string;
        conversation: string;
        wire: string;
        digest: string;
        s: Signed;
      }[] = [];
      let bytes = 0;
      for (const s of structuredClone(messages)) {
        const e = s.envelope;
        guard(e.originDomain === authenticatedPeerDomain);
        const wire = encode(s);
        bytes += wire.length;
        guard(bytes <= 33554432);
        const conversation = await validate(decode(wire));
        const id = JSON.stringify([e.originDomain, e.sessionId, e.id]);
        items.push({
          id,
          conversation,
          wire,
          digest: await digestCanonical(s),
          s,
        });
      }
      const result = await locked(async (q) => {
        const additions = new Map<string, (typeof items)[number]>();
        let conflict = false;
        for (const x of items) {
          const [prior] = await q(
            "select * from absolute_fed_frames where scope=$1 and identity_key=$2",
            x.id,
          );
          const existing = prior ?? additions.get(x.id);
          if (existing) {
            if (
              existing.digest !== x.digest ||
              existing.conversation !== x.conversation
            ) {
              conflict = true;
              if (prior) await hold(q, prior, "conflict");
              else
                await q(
                  "insert into absolute_fed_frames(scope,identity_key,digest,conversation,deadline,hold,review_id) values($1,$2,$3,$4,$5,'conflict',$6)",
                  x.id,
                  x.digest,
                  x.conversation,
                  x.s.envelope.expiresAt,
                  crypto.randomUUID(),
                );
            }
          } else additions.set(x.id, x);
        }
        if (conflict) return "conflict" as const;
        const [count] = await q(
          "select count(*) as n from absolute_fed_frames where scope=$1 and wire is not null",
        );
        guard(Number(count!.n) + additions.size <= capacity);
        for (const x of additions.values()) {
          const allowed = await permitted(x.s, x.conversation);
          await q(
            "insert into absolute_fed_frames(scope,identity_key,digest,conversation,wire,deadline,hold,review_id) values($1,$2,$3,$4,$5,$6,$7,$8)",
            x.id,
            x.digest,
            x.conversation,
            x.wire,
            x.s.envelope.expiresAt,
            allowed ? null : "revoked",
            allowed ? null : crypto.randomUUID(),
          );
        }
        return additions.size ? ("accepted" as const) : ("duplicate" as const);
      });
      if (result === "conflict") throw Error("Federation conflict quarantined");
      return result;
    },
    lease: async (maximum) =>
      locked(async (q) => {
        guard(
          Number.isSafeInteger(maximum) &&
            maximum > 0 &&
            maximum <= limits.maximumMessagesPerBatch,
        );
        const [active] = await q(
          "select * from absolute_fed_leases where scope=$1 and phase='active'",
        );
        if (active && Number(active.deadline) > now()) return;
        if (active)
          await q(
            "update absolute_fed_leases set phase='stale' where scope=$1 and phase='active'",
          );
        for (let i = 0; i < capacity; i++) {
          const [head] = await q(
            "select seq,batch,conversation from absolute_fed_frames f where scope=$1 and wire is not null and not exists(select 1 from absolute_fed_frames b where b.scope=$1 and b.conversation=f.conversation and b.hold is not null) order by (batch is not null) desc,seq limit 1",
          );
          if (!head) return;
          const rows = head.batch
            ? await q(
                "select * from absolute_fed_frames where scope=$1 and batch=$2 order by seq",
                head.batch,
              )
            : await q(
                "select * from absolute_fed_frames where scope=$1 and conversation=$2 and wire is not null order by seq limit $3",
                head.conversation,
                maximum,
              );
          guard(rows.length > 0 && rows.length <= maximum);
          const messages = [];
          let size = 0,
            blocked = false;
          for (const row of rows) {
            size += String(row.wire).length;
            if (size > 33554432) break;
            const s = decode(row.wire);
            let reason: FederationHold | undefined;
            try {
              reason =
                Number(row.deadline) <= now()
                  ? "expired"
                  : (await validate(s)) !== row.conversation ||
                      (await digestCanonical(s)) !== row.digest
                    ? "invalid"
                    : (await permitted(s, String(row.conversation)))
                      ? undefined
                      : "revoked";
            } catch {
              reason = "revoked";
            }
            if (reason) {
              await hold(q, row, reason);
              blocked = true;
              break;
            }
            messages.push(s);
          }
          if (blocked) continue;
          const batch = head.batch ?? crypto.randomUUID(),
            cursor = crypto.randomUUID();
          for (const row of rows.slice(0, messages.length))
            await q(
              "update absolute_fed_frames set batch=$3 where scope=$1 and seq=$2",
              row.seq,
              batch,
            );
          await q(
            "insert into absolute_fed_leases values($1,$2,$3,$4,'active')",
            cursor,
            batch,
            now() + leaseMs,
          );
          return {
            cursor,
            conversationId: String(head.conversation),
            messages,
          };
        }
      }),
    assertCurrent: async (cursor) =>
      locked(async (q) => {
        await live(q, cursor);
      }),
    acknowledge: async (cursor) =>
      locked(async (q) => {
        const [done] = await q(
          "select phase from absolute_fed_leases where scope=$1 and cursor_id=$2",
          cursor,
        );
        if (done?.phase === "done") return;
        const batch = await live(q, cursor);
        await q(
          "update absolute_fed_frames set wire=null,batch=null where scope=$1 and batch=$2",
          batch,
        );
        await q(
          "update absolute_fed_leases set phase='done' where scope=$1 and cursor_id=$2",
          cursor,
        );
      }),
    quarantine: async (cursor, reason, index) =>
      locked(async (q) => {
        guard(
          ["expired", "revoked", "invalid", "conflict"].includes(reason) &&
            Number.isSafeInteger(index) &&
            index >= 0,
        );
        const batch = await live(q, cursor);
        const [row] = await q(
          "select * from absolute_fed_frames where scope=$1 and batch=$2 order by seq offset $3 limit 1",
          batch,
          index,
        );
        if (!row) throw Error("Unknown frame");
        await hold(q, row, reason);
      }),
  };
  const journal: FederationJournal = {
    ...scope,
    durable: true,
    async loadOrCreate(id, binding, create) {
      guard(
        id.length > 0 &&
          id.length <= 8192 &&
          binding.length > 0 &&
          binding.length <= 8192,
      );
      const token = await digestCanonical(id);
      return locked(async (q) => {
        const [row] = await q(
          "select * from absolute_fed_outgoing where scope=$1 and id=$2",
          token,
        );
        if (row) {
          guard(row.binding === binding);
          return decode(row.wire);
        }
        const wire = encode(await create());
        await q(
          "insert into absolute_fed_outgoing values($1,$2,$3,$4)",
          token,
          binding,
          wire,
        );
        return decode(wire);
      });
    },
  };
  return {
    inbox,
    journal,
    pending: () =>
      locked((q) =>
        q(
          "select review_id,hold,conversation,digest,deadline from absolute_fed_frames where scope=$1 and hold is not null order by seq limit 100",
        ),
      ),
    async review(request: FederationReview) {
      const review = structuredClone(request);
      guard(["discard", "release"].includes(review.decision));
      for (const v of [review.reason, review.evidence, review.reviewId])
        guard(typeof v === "string" && v.trim() && v.length <= 2048);
      await locked(async (q) => {
        const [row] = await q(
          "select * from absolute_fed_frames where scope=$1 and review_id=$2",
          review.reviewId,
        );
        if (!row) throw Error("Stale review");
        const item = {
          ...review,
          ...scope,
          conversationId: String(row.conversation),
          digest: String(row.digest),
          reasonCode: row.hold as FederationHold,
        };
        const auth = await authority.review({ ...item });
        if (auth?.allowed !== true) throw Error("Review denied");
        requireToken(auth.actorId, "Actor");
        if (review.decision === "release") {
          guard(row.hold === "revoked" && Number(row.deadline) > now());
          const signed = decode(row.wire);
          guard(
            (await digestCanonical(signed)) === row.digest &&
              (await validate(signed)) === row.conversation &&
              (await permitted(signed, item.conversationId)),
          );
        }
        await q(
          "insert into absolute_fed_reviews values($1,$2,$3)",
          review.reviewId,
          JSON.stringify({ ...item, actorId: auth.actorId, at: now() }),
        );
        await q(
          "update absolute_fed_frames set hold=null,review_id=null,wire=case when $3='discard' then null else wire end where scope=$1 and seq=$2",
          row.seq,
          review.decision,
        );
      });
    },
  };
}
