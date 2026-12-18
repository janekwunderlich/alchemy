import { appIdentity } from "@alchemy.run/fly/App";
import { describe, expect, test } from "@alchemy.run/test";
import * as Output from "alchemy/Output";
import { inMemoryState } from "alchemy/State/InMemoryState";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";

const identity = (appId?: number, orgId?: number) =>
  Output.evaluate(
    appIdentity(
      Output.literal({
        appName: "example-jobs",
        orgSlug: "example",
        internalNumericId: appId,
        organizationNumericId: orgId,
      }),
    ),
    {},
  ).pipe(Effect.provide(inMemoryState()));

describe("Fly workload identity", { tags: ["unit", "provider:fly"] }, () => {
  test.effect("matches the Machines of this app with the numeric IDs from Fly", () =>
    Effect.gen(function* () {
      expect(yield* identity(123, 456)).toEqual({
        issuer: "https://oidc.fly.io/example",
        subject: "example:example-jobs:*",
        claims: { org_id: "456", app_id: "123", app_name: "example-jobs" },
      });
      expect((yield* identity(124, 456)).claims.app_id).toBe("124");
    }),
  );
  test.effect("refuses to match by name alone when Fly omits or truncates an ID", () =>
    Effect.gen(function* () {
      for (const result of [
        identity(123),
        identity(undefined, 456),
        identity(Number.MAX_SAFE_INTEGER + 1, 456),
      ]) {
        expect(Exit.isFailure(yield* Effect.exit(result))).toBe(true);
      }
    }),
  );
});
