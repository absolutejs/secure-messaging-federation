import { watchFederationCalls } from "./healthLog";
import type { FederationTransportAdapter } from "./types";

/**
 * The transport with its sends, receives and acknowledgements recorded for
 * `@absolutejs/secure-messaging-federation/health`. Delivery bridges wrap the
 * transport they're given; wrapping twice records once.
 */
export const watchFederationTransport = <
  Transport extends FederationTransportAdapter,
>(
  transport: Transport,
): Transport => watchFederationCalls("transport", transport);
