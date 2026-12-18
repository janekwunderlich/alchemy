import * as Fly from "@alchemy.run/fly";
import {
  adminRequest,
  invalid,
  listRules,
  object,
  objects,
} from "@alchemy.run/fly/internal/identity/api";
import { expect } from "@alchemy.run/test";
import * as Test from "@alchemy.run/test/Alchemy";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";
import * as Schedule from "effect/Schedule";
import * as Schema from "effect/Schema";

const { test } = Test.make({ providers: Fly.providers() });

// Read the mutable field directly from the provider, independent of stack state.
const policy = Effect.fn(function* (grant: Fly.WorkloadIdentityGrantProps, id: string) {
  const request = yield* adminRequest(grant);
  const { target } = grant;
  switch (target.provider) {
    case "openai": {
      const url =
        "https://api.openai.com/v1/organization/workload_identity_providers/" +
        target.identityProviderId +
        "/federation_rules";
      const rules = yield* listRules(request, url, "openai");
      const rule = rules.find((r) => r.id === id);
      if (!rule) return;
      if (!object(rule.permissions)) return yield* invalid();
      return rule.permissions.scopes;
    }
    case "anthropic": {
      const url =
        "https://api.anthropic.com/v1/organizations/federation_rules?issuer_id=" + target.issuerId;
      const rules = yield* listRules(request, url, "anthropic");
      const rule = rules.find((r) => r.id === id && r.archived_at == null);
      if (!rule) return;
      if (!object(rule.match)) return yield* invalid();
      return [rule.match.audience];
    }
    case "tailscale": {
      const url = "https://api.tailscale.com/api/v2/tailnet/" + target.tailnet + "/keys";
      const { keys } = yield* request(url + "?all=true");
      if (!objects(keys)) return yield* invalid();
      if (!keys.some((key) => key.id === id && !key.revoked && !key.invalid)) return;
      return (yield* request(url + "/" + id)).tags;
    }
  }
});

// Opt in with a disposable app and account, never a production grant.
// Run once per provider, using a second permitted scope, audience or tag.
test.provider.skipIf(!process.env.FLY_TEST_GRANT)(
  "deploy, update and revoke a Fly workload identity grant",
  (stack) =>
    Effect.gen(function* () {
      const input = yield* Config.schema(
        Schema.fromJsonString(Fly.WorkloadIdentityGrantProps),
        "FLY_TEST_GRANT",
      );
      const change = yield* Config.String("FLY_TEST_GRANT_UPDATE");
      const { target } = input;
      const original =
        target.provider === "openai"
          ? target.scope
          : target.provider === "anthropic"
            ? target.audience
            : target.tag;
      const updated = {
        ...input,
        target:
          target.provider === "openai"
            ? { ...target, scope: change }
            : target.provider === "anthropic"
              ? { ...target, audience: change }
              : { ...target, tag: change },
      };
      expect(change).not.toBe(original);
      expect(Schema.is(Fly.WorkloadIdentityGrantProps)(updated)).toBe(true);
      yield* stack.destroy();
      const deploy = (config: Fly.WorkloadIdentityGrantProps) =>
        stack.deploy(
          Effect.gen(function* () {
            return yield* Fly.WorkloadIdentityGrant("Access", config);
          }),
        );

      const created = yield* deploy(input);
      expect(created.ownership).toBe("stack");
      expect(yield* policy(input, created.id)).toEqual([original]);
      expect((yield* deploy(input)).id).toBe(created.id);
      expect((yield* deploy(updated)).id).toBe(created.id);
      expect(yield* policy(input, created.id)).toEqual([change]);

      yield* stack.destroy();
      const active = yield* policy(input, created.id).pipe(
        Effect.repeat({
          schedule: Schedule.spaced("1 second"),
          times: 10,
          until: (value) => value === undefined,
        }),
      );
      expect(active).toBeUndefined();
    }),
  { tags: ["live", "provider:fly", "provider:fly:workloadidentitygrant"], timeout: 120_000 },
);
