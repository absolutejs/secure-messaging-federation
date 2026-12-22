import { describe, expect, test } from "bun:test";
import { federationFailure, federationFailureKind } from "../src/health";

describe("federation failure kinds", () => {
  test("an AggregateError from fetch says why each address failed", () => {
    const error = new TypeError("fetch failed", {
      cause: new AggregateError([
        Object.assign(new Error("connect ETIMEDOUT 10.0.0.1:443"), {
          code: "ETIMEDOUT",
        }),
      ]),
    });
    expect(federationFailureKind(error)).toBe("down");
    expect(
      federationFailureKind(
        new AggregateError([
          Object.assign(new Error("x"), { code: "ECONNREFUSED" }),
        ]),
      ),
    ).toBe("down");
  });

  test("refused credentials, Redis words and hints say their kind", () => {
    expect(federationFailureKind({ code: "28P01" })).toBe("credentials");
    expect(
      federationFailureKind(new Error("NOAUTH Authentication required.")),
    ).toBe("credentials");
    expect(federationFailureKind(new Error("READONLY replica"))).toBe(
      "readonly",
    );
    expect(federationFailureKind(federationFailure("replay"))).toBe("replay");
  });
});
