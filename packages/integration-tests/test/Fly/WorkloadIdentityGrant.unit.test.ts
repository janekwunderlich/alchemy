import { WorkloadIdentityGrantProps } from "@alchemy.run/fly";
import { owner } from "@alchemy.run/fly/internal/identity/api";
import { targetOf } from "@alchemy.run/fly/internal/identity/config";
import { flyIdentity } from "@alchemy.run/fly/internal/identity/grant";
import { describe, expect, test } from "@alchemy.run/test";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";

const app = { org: "example", orgId: "456", name: "example-jobs", appId: "123" };
const instanceId = "f1c4ba57e292447e877645e6bf30b2a3";
const tailscale = { provider: "tailscale", tailnet: "example.com", tag: "tag:reader" } as const;
const openai = {
  provider: "openai",
  identityProviderId: "wip_test",
  projectId: "proj_test",
  serviceAccountId: "svc_acct_test",
  audience: "example-openai",
  scope: "test.inference",
} as const;
const anthropic = {
  provider: "anthropic",
  issuerId: "fdis_test",
  organizationId: "00000000-0000-0000-0000-000000000000",
  serviceAccountId: "svac_test",
  workspaceId: "wrkspc_test",
  audience: "example-anthropic",
} as const;

describe("Fly workload identity policy", { tags: ["unit", "provider:fly"] }, () => {
  test.effect("binds a grant to exactly one app across Machine replacements", () =>
    Effect.sync(() => {
      expect(flyIdentity(app, instanceId)).toEqual({
        name: "fly-example-jobs-" + instanceId,
        issuer: "https://oidc.fly.io/example",
        subject: "example:example-jobs:*",
        claims: { org_id: "456", app_id: "123", app_name: "example-jobs" },
      });
    }),
  );

  test.effect("another generation with the same app prefix cannot claim ownership", () =>
    Effect.sync(() => {
      const longName = { ...app, name: "example-jobs-accounting" };
      const { name } = flyIdentity(longName, instanceId);
      expect(name.length).toBeLessThanOrEqual(50);
      expect(owner(name, flyIdentity(longName, instanceId).name)).toBe("stack");
      expect(owner(name, flyIdentity(app, "0".repeat(32)).name)).toBe("other");
      expect(owner("Grant from the admin console", name)).toBe("external");
      expect(owner(undefined, name)).toBe("external");
    }),
  );

  test.effect("public settings reject wildcard workloads, path segments and multiple tags", () =>
    Effect.sync(() => {
      const accepts = Schema.is(WorkloadIdentityGrantProps);
      for (const target of [openai, anthropic, tailscale]) {
        expect(accepts({ app, target })).toBe(true);
        for (const bad of [{ org: "*" }, { appId: "*" }, { name: "api:*" }, { orgId: "" }]) {
          expect(accepts({ app: { ...app, ...bad }, target })).toBe(false);
        }
      }
      for (const target of [
        { ...tailscale, tag: "tag:reader,tag:admin" },
        { ...tailscale, tailnet: "-" },
        { ...openai, identityProviderId: "x/../y" },
        { ...openai, scope: "*" },
        { ...anthropic, issuerId: "x?y" },
        { ...anthropic, audience: "a b" },
      ])
        expect(accepts({ app, target })).toBe(false);
    }),
  );

  test.effect("only mutable policies keep the same grant target", () =>
    Effect.sync(() => {
      const key = (target: WorkloadIdentityGrantProps["target"]) => targetOf({ app, target });
      expect(key(tailscale)).toEqual(key({ ...tailscale, tag: "tag:jobs" }));
      expect(key(openai)).toEqual(key({ ...openai, scope: "test.responses" }));
      expect(key(anthropic)).toEqual(key({ ...anthropic, audience: "next" }));
      expect(key(tailscale)).not.toEqual(key({ ...tailscale, tailnet: "other.example" }));
      expect(key(openai)).not.toEqual(key({ ...openai, projectId: "proj_other" }));
      expect(key(anthropic)).not.toEqual(key({ ...anthropic, workspaceId: "wrkspc_other" }));
      for (const target of [openai, anthropic, tailscale]) {
        expect(key(target)).not.toEqual(targetOf({ app: { ...app, appId: "789" }, target }));
      }
    }),
  );
});
