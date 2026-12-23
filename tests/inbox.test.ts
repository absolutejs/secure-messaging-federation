import { SQL } from "bun";
import { test, expect } from "bun:test";
import { activate, limits, signatureProvider } from "./fixtures";
import {
  FEDERATION_CONTRACT,
  FEDERATION_POSTGRES_SCHEMA,
  createPostgresFederationStore,
  signFederationEnvelope,
  type FederationTransactionRunner,
  type SignedFederationEnvelope,
} from "../src";
const url = process.env.FEDERATION_TEST_DATABASE_URL;
test.skipIf(!url)(
  "PostgreSQL leases fence concurrent workers, survive restarts and isolate quarantines",
  async () => {
    const db = new SQL(url!, { max: 5 });
    try {
      await db.unsafe(FEDERATION_POSTGRES_SCHEMA);
      await db.unsafe(FEDERATION_POSTGRES_SCHEMA);
      const runner: FederationTransactionRunner = {
        transaction: async (fn) =>
          db.begin(async (tx) =>
            fn({
              query: async (sql, values) => ({
                rows: [...(await tx.unsafe(sql, values))],
              }),
            }),
          ),
      };
      let clock = 1100,
        allowed = true;
      const { session } = await activate();
      const make = (deviceId = "bob") =>
        createPostgresFederationStore({
          runner,
          tenantId: "t",
          deviceId,
          localDomain: "bob.example",
          signatureProvider: signatureProvider(),
          limits,
          now: () => clock,
          leaseMs: 50,
          capacity: 20,
          authority: {
            resolve: async (_, s) => ({
              conversationId: s.envelope.routeId,
              session,
            }),
            authorize: async () => allowed,
            review: async () => ({ actorId: "operator", allowed: true }),
          },
        });
      const sign = (id: string, routeId = "r", value = 1) =>
        signFederationEnvelope({
          session,
          limits,
          localDomain: "alice.example",
          now: clock,
          signatureProvider: signatureProvider("alice.example"),
          envelope: {
            contract: FEDERATION_CONTRACT,
            createdAt: 1100,
            expiresAt: 1500,
            destinationDomain: "bob.example",
            originDomain: "alice.example",
            sessionId: session.sessionId,
            transcriptHash: session.transcriptHash,
            routeId,
            id,
            kind: "application",
            payload: Uint8Array.of(value),
          },
        });
      const add = (...messages: SignedFederationEnvelope[]) =>
        make().inbox.enqueue({
          messages,
          authenticatedPeerDomain: "alice.example",
        });
      const a = await sign("a"),
        b = await sign("b");
      expect((await Promise.all([add(a, b), add(a, b)])).sort()).toEqual([
        "accepted",
        "duplicate",
      ]);
      const leases = await Promise.all([
        make().inbox.lease(2),
        make().inbox.lease(2),
      ]);
      expect(leases.filter(Boolean)).toHaveLength(1);
      const first = leases.find(Boolean)!;
      await add(await sign("c"));
      clock += 51;
      const second = (await make().inbox.lease(4))!;
      expect(second.messages).toEqual([a, b]);
      await expect(make().inbox.acknowledge(first.cursor)).rejects.toThrow();
      await expect(
        make("other").inbox.acknowledge(second.cursor),
      ).rejects.toThrow();
      await make().inbox.acknowledge(second.cursor);
      await make().inbox.acknowledge(second.cursor);
      expect(await add(a)).toBe("duplicate");
      allowed = false;
      expect(await make().inbox.lease(3)).toBeUndefined();
      allowed = true;
      await add(await sign("d"), await sign("e", "other"));
      const independent = (await make().inbox.lease(3))!;
      expect(independent.conversationId).toBe("other");
      await make().inbox.acknowledge(independent.cursor);
      const review = async (decision: "release" | "discard") =>
        make().review({
          decision,
          reviewId: String((await make().pending())[0]!.review_id),
          reason: "review",
          evidence: "evidence",
        });
      allowed = false;
      await expect(review("release")).rejects.toThrow();
      allowed = true;
      await review("release");
      const third = (await make().inbox.lease(4))!;
      expect(third.messages).toHaveLength(2);
      await expect(add(await sign("c", "r", 2))).rejects.toThrow();
      await expect(make().inbox.acknowledge(third.cursor)).rejects.toThrow();
      await expect(review("release")).rejects.toThrow();
      await review("discard");
      let calls = 0;
      const create = async () => {
        calls++;
        return a;
      };
      await Promise.all([
        make().journal.loadOrCreate("m", "one", create),
        make().journal.loadOrCreate("m", "one", create),
      ]);
      expect(calls).toBe(1);
      await expect(
        make().journal.loadOrCreate("m", "other", create),
      ).rejects.toThrow();
      clock = 1500;
      expect(await make().inbox.lease(4)).toBeUndefined();
      await expect(review("release")).rejects.toThrow();
      await review("discard");
      expect(await make().pending()).toHaveLength(0);
    } finally {
      await db.close();
    }
  },
);
