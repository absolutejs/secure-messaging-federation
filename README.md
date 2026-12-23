# `@absolutejs/secure-messaging-federation`

Provider-neutral secure messaging federation for AbsoluteJS. The stable core
keeps domain authentication, transports, and abuse-evidence cryptography behind
interchangeable contracts while enforcing one downgrade-resistant API.

The first release provides:

- exact bilateral profile matching; profiles bind the federation protocol and
  revision, E2EE protocol, content types, feature set, frame limit, and explicit
  `strict-e2ee` or `managed-recovery` security mode;
- transcript hashes over both offers and mutual domain signatures before a
  session becomes active;
- signed opaque envelopes bound to that transcript, with expiry, clock-skew,
  size, local-domain, route, and durable replay checks;
- strict bounded wire codecs and explicit transport acknowledgement, allowing a
  delivery bridge to acknowledge only after durable MLS processing;
- confidential abuse-evidence contracts that require a concrete user approval
  or standing-policy mandate and disclose only ciphertext to federation code.

There is deliberately no plaintext, legacy, or weaker-mode fallback. If peers do
not advertise an exactly matching locally preferred profile, negotiation fails.
Managed recovery also has to name the same recovery authority on both sides.

```ts
const transcript = await negotiateFederation({
  initiatorOffer,
  responderOffer,
  preferredProfileIds: ["abs.mls.strict.v1"],
  sessionId: "random-session-id",
  limits,
  now: Date.now(),
});

// Each domain signs the exact transcript through a signature provider.
const session = await activateFederationSession({
  initiatorOffer,
  responderOffer,
  transcript,
  initiatorConfirmation,
  responderConfirmation,
  signatureProvider,
  now: Date.now(),
});
```

## Standards position

The IETF MIMI architecture and protocol are active Internet-Drafts, not finished
standards. This core therefore does not claim MIMI interoperability. A MIMI
adapter must identify and pin the exact draft revision, expose it in the
negotiated profile, require explicit experimental opt-in, and fail when the peer
does not match. The separation lets AbsoluteJS track MIMI without destabilizing
the application API.

The model follows MLS's authenticated epoch and group-state boundaries from
[RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html), the federation roles and
minimal-provider-access direction in the
[MIMI architecture draft](https://datatracker.ietf.org/doc/html/draft-ietf-mimi-arch-03),
and bilateral capability/message-franking work in the
[MIMI protocol draft](https://datatracker.ietf.org/doc/html/draft-ietf-mimi-protocol-06).

## Abuse and AI safety

Evidence sealing happens at the endpoint. The report object carries sealed bytes
and bounded metadata, never a plaintext field. `receiver-asserted` means a
recipient supplied the evidence and could have fabricated it; only a provider
that actually validates a sender-bound cryptographic frank may return `franked`.
Message franking in MIMI remains draft work.

An agent must not infer permission from the content it sees. It must supply either
a phishing-resistant `user-approved` approval ID or an exact `standing-policy`
mandate ID before evidence can be sealed. Applications should show the recipient,
reason, messages, destination moderation key, and disclosure scope outside
model-controlled content.

## Health checks

`@absolutejs/secure-messaging-federation/health` gives `@absolutejs/health` described checks, all for the team.

```ts
import { createHealthChecker } from "@absolutejs/health";
import { createFederationHealthChecks } from "@absolutejs/secure-messaging-federation/health";

const checker = createHealthChecker({
  checks: createFederationHealthChecks(),
});
```

Nothing to wire: the functions record each call to the signature provider, the replay store and the abuse-evidence provider, and how negotiations and incoming envelopes went. Delivery bridges record the transport by wrapping it with `watchFederationTransport`, and their route and session directory under the `directory` series. Messages name calls and outcome kinds only, never a domain, session, route, envelope or payload.

Our own dependencies failing fails a check. Peers refusing to negotiate, or sending envelopes that don't verify, only warns: other servers control those, and one shouldn't be able to fail our health.

| Check                  | Fails or warns when                                                                                                      |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `federation_signer`    | The signature provider throws. 3 in a row, or half of 5 or more, fails; refused credentials fail at once.                |
| `federation_replay`    | The replay store fails. Missing tables fail at once.                                                                     |
| `federation_transport` | The transport fails to send, receive or acknowledge.                                                                     |
| `federation_directory` | The app's route and session directory (usually its database) fails, so messages can't be routed.                         |
| `federation_evidence`  | The abuse-evidence provider fails, so abuse can't be reported.                                                           |
| `federation_sessions`  | Negotiations keep being refused: no common profile, mismatched offers, bad signatures, expired offers. Warns only.       |
| `federation_inbound`   | Envelopes keep being refused: bad signatures, expired, malformed or over the limits. Duplicates don't count. Warns only. |

Options: `windowMs` (15 min), `failAfter` (3), `graceMs` (2 min), `exclude`, `describe` and `group`. `@absolutejs/health` is an optional peer.

Failures are classified through their causes, including the reasons inside an
`AggregateError`, which is how fetch reports a host with several addresses.
Postgres SQLSTATEs (including refused credentials, 28P01 and 28000) and Redis
error words (`NOAUTH`, `WRONGPASS`, `READONLY`, `OOM`, `LOADING`, `BUSY`) are
read. Adapters can say a kind themselves with
`federationFailure(kind, message, { cause })`. That, along with
`watchFederationCalls`, `recordFederationOutcome` and the `recordFederation*`
recorders, is exported from `@absolutejs/secure-messaging-federation/health`.

## License

Apache-2.0

## Migration to 0.2

Stop old writers on both peers. Compare queued frames, committed application records and acknowledgements offline. Preserve prior replay keys and signed envelopes. Quarantine missing history externally and reconcile it before enabling new routes. Use fresh session IDs for new traffic. Existing replay claims alone cannot establish completed application delivery.

Apply FEDERATION_POSTGRES_SCHEMA and use createPostgresFederationStore per verified tenant, device and local domain. Pass a durable PostgreSQL runner with transaction-scoped query, a trusted clock, limits, signatureProvider, capacity and leaseMs up to 300000. Keep synchronous commits enabled. See tests/inbox.test.ts for the Bun SQL runner. Run bash tests/verifyInbox.sh with Docker. Other stores must implement FederationInbox and FederationJournal with equivalent transactional semantics.

The host resolves each opaque route to a current session and conversation. It must verify device ownership, domain and current session authorization in authority.authorize. Use authoritative local reads with deadlines and avoid reentering the store under its device lock. Authenticate before enqueue. Only accept one destination scope per HTTPS batch. Unknown routes and unauthenticated input fail admission. A retained envelope with lost permission blocks its conversation until review. Apply transport rate and storage limits and monitor pending() per device.

Lease one ordered conversation batch per device. Acknowledge only after durable application commit. Expired leases receive a fresh cursor for the original work. Stale cursors fail and duplicate committed acknowledgements succeed. Keep application writes behind the protected Secure Messaging ledger. For pending reviews verify the operator in authority.review and supply the current reviewId, evidence, reason and decision to review(). Only revoked entries can be released after fresh checks. Discard expired or conflicting entries after review and check membership convergence. Preserve tombstones, review history and the original outgoing journal across restore. Plan retention and storage quotas for these durable records.

authenticateFederationEnvelope checks the envelope without consuming a replay claim. Never use it alone for delivery. verifyFederationEnvelope retains the original one-shot replay semantics for standalone use.
