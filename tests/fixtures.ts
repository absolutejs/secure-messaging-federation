import {
  FEDERATION_CONTRACT,
  activateFederationSession,
  confirmFederationTranscript,
  negotiateFederation,
  type FederationLimits,
  type FederationOffer,
  type FederationProfile,
  type FederationSignatureProvider,
} from "../src";

export const text = new TextEncoder();
export const limits: FederationLimits = {
  maximumClockSkewMs: 100,
  maximumFrameBytes: 4_096,
  maximumMessagesPerBatch: 25,
  maximumOfferTtlMs: 1_000,
  maximumTtlMs: 500,
};
export const profile: FederationProfile = {
  contentTypes: ["application/absolute-secure-message"],
  e2eeProtocol: "MLS-1.0",
  features: ["opaque-route-v1"],
  federationProtocol: "ABS-FED-1",
  id: "abs.mls.strict.v1",
  maximumFrameBytes: 2_048,
  revision: "1",
  security: { mode: "strict-e2ee" },
};
export const offer = (
  role: "initiator" | "responder",
  originDomain: string,
  destinationDomain: string,
  offered: FederationProfile = profile,
): FederationOffer => ({
  contract: FEDERATION_CONTRACT,
  createdAt: 1_000,
  destinationDomain,
  expiresAt: 1_900,
  offerId: `${role}-offer`,
  originDomain,
  profiles: [offered],
  role,
});

export const signatureProvider = (
  localDomain?: string,
): FederationSignatureProvider => ({
  id: "test-signatures",
  sign: async ({ destinationDomain, payload, purpose }) => {
    if (localDomain === undefined) throw new Error("Verifier cannot sign.");
    return {
      algorithm: "TEST-SHA-256",
      keyId: localDomain,
      signature: new Uint8Array(
        await crypto.subtle.digest(
          "SHA-256",
          text.encode(
            `${localDomain}:${destinationDomain}:${purpose}:${payload.length}`,
          ),
        ),
      ),
    };
  },
  verify: async ({
    destinationDomain,
    expectedDomain,
    payload,
    purpose,
    signature,
  }) => {
    if (signature.keyId !== expectedDomain) return false;
    const expected = await signatureProvider(expectedDomain).sign({
      destinationDomain,
      payload,
      purpose,
    });
    return Buffer.from(signature.signature).equals(
      Buffer.from(expected.signature),
    );
  },
});

export const activate = async () => {
  const initiatorOffer = offer("initiator", "alice.example", "bob.example");
  const responderOffer = offer("responder", "bob.example", "alice.example");
  const transcript = await negotiateFederation({
    initiatorOffer,
    limits,
    now: 1_001,
    preferredProfileIds: [profile.id],
    responderOffer,
    sessionId: "session-1",
  });
  const initiatorConfirmation = await confirmFederationTranscript({
    destinationDomain: "bob.example",
    domain: "alice.example",
    signatureProvider: signatureProvider("alice.example"),
    transcript,
  });
  const responderConfirmation = await confirmFederationTranscript({
    destinationDomain: "alice.example",
    domain: "bob.example",
    signatureProvider: signatureProvider("bob.example"),
    transcript,
  });
  const session = await activateFederationSession({
    initiatorConfirmation,
    initiatorOffer,
    now: 1_002,
    responderConfirmation,
    responderOffer,
    signatureProvider: signatureProvider(),
    transcript,
  });
  return {
    initiatorConfirmation,
    initiatorOffer,
    responderConfirmation,
    responderOffer,
    session,
    transcript,
  };
};
