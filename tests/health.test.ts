import { beforeEach, describe, expect, test } from "bun:test";
import {
  FEDERATION_CONTRACT,
  createFederationAbuseReport,
  negotiateFederation,
  signFederationEnvelope,
  verifyFederationEnvelope,
  watchFederationTransport,
  type FederationReplayStore,
  type FederationSession,
  type FederationTransportAdapter,
} from "../src";
import {
  clearFederationHealthLog,
  watchFederationCalls,
  createFederationHealthChecks,
  type FederationHealthCheckName,
} from "../src/health";
import {
  activate,
  limits,
  offer,
  profile,
  signatureProvider,
  text,
} from "./fixtures";

beforeEach(() => clearFederationHealthLog());

const run = async (name: FederationHealthCheckName) => {
  const check = createFederationHealthChecks({ graceMs: 0 }).find(
    (entry) => entry.name === name,
  );
  if (!check) throw new Error(`no check ${name}`);
  return check.check();
};

const sign = (session: FederationSession, id: string) =>
  signFederationEnvelope({
    envelope: {
      contract: FEDERATION_CONTRACT,
      createdAt: 1_100,
      destinationDomain: "bob.example",
      expiresAt: 1_500,
      id,
      kind: "application",
      originDomain: "alice.example",
      payload: Uint8Array.of(1, 2, 3),
      routeId: "opaque-route-1",
      sessionId: session.sessionId,
      transcriptHash: session.transcriptHash,
    },
    limits,
    localDomain: "alice.example",
    now: 1_100,
    session,
    signatureProvider: signatureProvider("alice.example"),
  });

const claimOnce = (): FederationReplayStore => {
  const seen = new Set<string>();
  return {
    claim: async ({ id }) => {
      if (seen.has(id)) return "duplicate";
      seen.add(id);
      return "claimed";
    },
  };
};

describe("federation health", () => {
  test("quiet is never broken", async () => {
    const checks = createFederationHealthChecks({ graceMs: 0 });
    expect(checks.map((check) => check.name)).toEqual([
      "federation_signer",
      "federation_replay",
      "federation_transport",
      "federation_directory",
      "federation_evidence",
      "federation_sessions",
      "federation_inbound",
    ]);
    for (const check of checks) {
      expect((await check.check()).status).toBe("pass");
      expect(check.describe?.source).toBe(
        "@absolutejs/secure-messaging-federation",
      );
    }
  });

  test("a working session and envelopes pass, and a duplicate doesn't count", async () => {
    const { session } = await activate();
    const signed = await sign(session, "message-1");
    const replayStore = claimOnce();
    const verify = () =>
      verifyFederationEnvelope({
        limits,
        localDomain: "bob.example",
        now: 1_200,
        replayStore,
        session,
        signatureProvider: signatureProvider(),
        signed,
      });
    await verify();
    await expect(verify()).rejects.toMatchObject({ code: "replay" });
    for (const name of [
      "federation_signer",
      "federation_replay",
      "federation_sessions",
      "federation_inbound",
    ] as const) {
      const result = await run(name);
      expect(result.status).toBe("pass");
      expect(result.observed?.failures).toBe(0);
    }
  });

  test("a signature provider that goes down fails signing", async () => {
    const { session } = await activate();
    const signed = await sign(session, "message-1");
    for (let attempt = 0; attempt < 3; attempt += 1)
      await expect(
        verifyFederationEnvelope({
          limits,
          localDomain: "bob.example",
          now: 1_200,
          replayStore: claimOnce(),
          session,
          signatureProvider: {
            ...signatureProvider(),
            verify: async () => {
              throw new Error("connect ECONNREFUSED");
            },
          },
          signed,
        }),
      ).rejects.toThrow();
    const signer = await run("federation_signer");
    expect(signer.status).toBe("fail");
    expect(signer.message).toContain("it can't be reached");
    expect(signer.observed?.failing).toEqual(["verify"]);
    // Our own dependency failing isn't the peer's fault.
    expect((await run("federation_inbound")).observed?.failures).toBe(0);
  });

  test("a replay store with missing tables fails at once", async () => {
    const { session } = await activate();
    await expect(
      verifyFederationEnvelope({
        limits,
        localDomain: "bob.example",
        now: 1_200,
        replayStore: {
          claim: async () => {
            throw Object.assign(new Error("relation does not exist"), {
              code: "42P01",
            });
          },
        },
        session,
        signatureProvider: signatureProvider(),
        signed: await sign(session, "message-1"),
      }),
    ).rejects.toThrow();
    const replay = await run("federation_replay");
    expect(replay.status).toBe("fail");
    expect(replay.message).toContain("tables are missing");
  });

  test("forged envelopes from a peer warn, never fail", async () => {
    const { session } = await activate();
    const signed = await sign(session, "message-1");
    for (let attempt = 0; attempt < 5; attempt += 1)
      await expect(
        verifyFederationEnvelope({
          limits,
          localDomain: "bob.example",
          now: 1_200,
          replayStore: claimOnce(),
          session,
          signatureProvider: signatureProvider(),
          signed: {
            ...signed,
            signature: { ...signed.signature, signature: Uint8Array.of(0) },
          },
        }),
      ).rejects.toMatchObject({ code: "authentication-failed" });
    const inbound = await run("federation_inbound");
    expect(inbound.status).toBe("warn");
    expect(inbound.message).toBe(
      "Incoming envelopes were refused 5 times in a row: signatures don't verify (has a peer rotated its keys?)",
    );
    expect(JSON.stringify(inbound)).not.toContain("example");
  });

  test("peers with no profile in common warn the sessions check", async () => {
    const other = { ...profile, id: "abs.mls.other.v1" };
    for (let attempt = 0; attempt < 3; attempt += 1)
      await expect(
        negotiateFederation({
          initiatorOffer: offer("initiator", "alice.example", "bob.example"),
          limits,
          now: 1_001,
          preferredProfileIds: [profile.id],
          responderOffer: offer(
            "responder",
            "bob.example",
            "alice.example",
            other,
          ),
          sessionId: "session-1",
        }),
      ).rejects.toMatchObject({ code: "unsupported" });
    const sessions = await run("federation_sessions");
    expect(sessions.status).toBe("warn");
    expect(sessions.message).toContain("no profile both sides accept");
  });

  test("a transport wrapped by a bridge is recorded, once", async () => {
    let sends = 0;
    const transport: FederationTransportAdapter = {
      acknowledge: async () => {},
      id: "test-transport",
      receive: async () => ({ messages: [] }),
      send: async () => {
        sends += 1;
        throw Object.assign(new Error("Service Unavailable"), { status: 503 });
      },
    };
    const watched = watchFederationTransport(
      watchFederationTransport(transport),
    );
    expect(watched.id).toBe("test-transport");
    for (let attempt = 0; attempt < 3; attempt += 1)
      await expect(watched.send([])).rejects.toThrow();
    expect(sends).toBe(3);
    const result = await run("federation_transport");
    expect(result.status).toBe("fail");
    expect(result.message).toBe(
      "Calling the federation transport failed 3 times in a row: it can't be reached",
    );
  });

  test("an evidence provider that fails stops abuse reports", async () => {
    for (let attempt = 0; attempt < 3; attempt += 1)
      await expect(
        createFederationAbuseReport({
          allegedSender: "sender-device-1",
          authorization: { approvalId: "approval-1", method: "user-approved" },
          createdAt: 1_000,
          evidence: text.encode("private evidence"),
          evidenceProvider: {
            id: "test-evidence",
            seal: async () => {
              throw Object.assign(new Error("Unauthorized"), { status: 401 });
            },
          },
          expiresAt: 1_500,
          maximumEvidenceBytes: 1_024,
          maximumSealedEvidenceBytes: 2_048,
          maximumTtlMs: 1_000,
          messageIds: ["message-1"],
          reason: "fraud",
          recipientKeyId: "moderation-key-1",
          reportId: "report-1",
          roomId: "room-1",
        }),
      ).rejects.toThrow();
    const evidence = await run("federation_evidence");
    expect(evidence.status).toBe("fail");
    expect(evidence.message).toContain("refuses the app's credentials");
    expect(JSON.stringify(evidence)).not.toContain("private evidence");
  });
});

describe("federation routing directory", () => {
  test("a directory that keeps failing fails, and names the lookup", async () => {
    clearFederationHealthLog();
    const directory = watchFederationCalls("directory", {
      resolveOutboundRoute: async () => {
        throw Object.assign(new Error("Connection terminated"), {
          code: "57P01",
        });
      },
    });
    for (let attempt = 0; attempt < 3; attempt += 1)
      await expect(directory.resolveOutboundRoute()).rejects.toThrow();
    const result = await run("federation_directory");
    expect(result.status).toBe("fail");
    expect(result.observed?.failing).toEqual(["resolveOutboundRoute"]);
    clearFederationHealthLog();
  });
});
