import * as Anthropic from "@alchemy.run/ai/Anthropic/FederationRule";
import { withAdmin } from "@alchemy.run/ai/internal/Federation";
import * as OpenAI from "@alchemy.run/ai/OpenAI/FederationRule";
import * as Fly from "@alchemy.run/fly";
import * as Tailscale from "@alchemy.run/tailscale";
import { expect } from "@alchemy.run/test";
import * as Test from "@alchemy.run/test/Alchemy";
import * as Credentials from "@distilled.cloud/anthropic/Credentials";
import * as organizations from "@distilled.cloud/anthropic/organizations";
import * as tailnetApi from "@distilled.cloud/tailscale";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as HttpClient from "effect/http/HttpClient";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Schedule from "effect/Schedule";

const { test } = Test.make({
  providers: Layer.mergeAll(
    Fly.providers(),
    OpenAI.providers(),
    Anthropic.providers(),
    Tailscale.providers(),
  ),
});
const identity = (name: string) => Fly.appIdentity(Fly.App.lookup({ name }));
const untilGone = {
  schedule: Schedule.spaced("1 second"),
  times: 10,
  until: (gone: boolean) => gone,
};

test.provider.skipIf(process.env.FLY_TEST_FEDERATION !== "openai")(
  "two Fly apps can share one service account without sharing a rule",
  (stack) =>
    Effect.gen(function* () {
      yield* stack.destroy();
      const app = yield* Config.String("FLY_TEST_APP");
      const other = yield* Config.String("FLY_TEST_SECOND_APP");
      expect(other).not.toBe(app);
      const props = {
        projectId: yield* Config.String("FLY_TEST_OPENAI_PROJECT"),
        serviceAccountId: yield* Config.String("FLY_TEST_OPENAI_ACCOUNT"),
        identityProviderId: yield* Config.String("FLY_TEST_OPENAI_PROVIDER"),
        audience: yield* Config.String("FLY_TEST_AUDIENCE"),
        scope: "api.model.request",
      };
      const exists = (id: string) =>
        withAdmin(
          "OPENAI_ADMIN_KEY",
          Effect.gen(function* () {
            const url =
              "https://api.openai.com/v1/organization/workload_identity_providers/" +
              props.identityProviderId +
              "/federation_rules/" +
              id;
            const response = yield* HttpClient.get(url);
            expect([200, 404]).toContain(response.status);
            return response.status === 200;
          }),
        );
      const deploy = (both: boolean) =>
        stack.deploy(
          Effect.gen(function* () {
            const first = yield* OpenAI.FederationRule("One", {
              ...props,
              identity: identity(app),
            });
            const second = both
              ? yield* OpenAI.FederationRule("Two", { ...props, identity: identity(other) })
              : undefined;
            return { one: first.federationRuleId, two: second?.federationRuleId };
          }),
        );
      const { one, two } = yield* deploy(true);
      if (!two) return yield* Effect.fail(new Error("Missing second rule"));
      expect(two).not.toBe(one);
      expect(yield* deploy(true)).toEqual({ one, two });
      expect(yield* exists(two)).toBe(true);
      expect((yield* deploy(false)).one).toBe(one);
      expect(
        yield* exists(two).pipe(
          Effect.map((b) => !b),
          Effect.repeat(untilGone),
        ),
      ).toBe(true);
      expect(yield* exists(one)).toBe(true);
      yield* stack.destroy();
      expect(
        yield* exists(one).pipe(
          Effect.map((b) => !b),
          Effect.repeat(untilGone),
        ),
      ).toBe(true);
    }),
  { tags: ["live", "provider:fly", "provider:openai"], timeout: 120_000 },
);

test.provider.skipIf(process.env.FLY_TEST_FEDERATION !== "anthropic")(
  "update the token lifetime, then move the grant to a different workspace",
  (stack) =>
    Effect.gen(function* () {
      yield* stack.destroy();
      const app = yield* Config.String("FLY_TEST_APP");
      const first = yield* Config.String("FLY_TEST_ANTHROPIC_WORKSPACE");
      const next = yield* Config.String("FLY_TEST_ANTHROPIC_NEXT_WORKSPACE");
      expect(first).not.toBe(next);
      const props = {
        issuerId: yield* Config.String("FLY_TEST_ANTHROPIC_ISSUER"),
        serviceAccountId: yield* Config.String("FLY_TEST_ANTHROPIC_ACCOUNT"),
        audience: yield* Config.String("FLY_TEST_AUDIENCE"),
      };
      const active = (id: string) =>
        withAdmin(
          "ANTHROPIC_ORG_ADMIN_TOKEN",
          organizations.getFederationRule({ federation_rule_id: id }).pipe(
            Effect.map((rule) => (rule.archived_at ? undefined : rule)),
            Effect.catchTag("NotFound", () => Effect.succeed(undefined)),
            Effect.provide(Credentials.credentials({ apiKey: Redacted.make("") })),
          ),
        );
      const archived = (id: string) =>
        active(id).pipe(
          Effect.map((rule) => rule === undefined),
          Effect.repeat(untilGone),
        );
      const deploy = (workspaceId: string, tokenLifetimeSeconds: number) =>
        stack.deploy(
          Anthropic.FederationRule("Inference", {
            ...props,
            identity: identity(app),
            workspaceId,
            tokenLifetimeSeconds,
          }),
        );
      const { federationRuleId: id } = yield* deploy(first, 120);
      expect((yield* deploy(first, 300)).federationRuleId).toBe(id);
      expect((yield* active(id))?.token_lifetime_seconds).toBe(300);
      const replacement = yield* deploy(next, 300);
      expect(replacement.federationRuleId).not.toBe(id);
      expect(yield* archived(id)).toBe(true);
      expect((yield* active(replacement.federationRuleId))?.workspace_id).toBe(next);
      yield* stack.destroy();
      expect(yield* archived(replacement.federationRuleId)).toBe(true);
    }),
  { tags: ["live", "provider:fly", "provider:anthropic"], timeout: 120_000 },
);

test.provider.skipIf(process.env.FLY_TEST_FEDERATION !== "tailscale")(
  "create, change and revoke an enrollment identity without enrolling a device",
  (stack) =>
    Effect.gen(function* () {
      yield* stack.destroy();
      const app = yield* Config.String("FLY_TEST_APP");
      const tailnet = yield* Config.String("FLY_TEST_TAILNET");
      const first = yield* Config.String("FLY_TEST_TAG");
      const next = yield* Config.String("FLY_TEST_NEXT_TAG");
      const apiKey = yield* Config.Redacted("TAILSCALE_API_KEY");
      expect(next).not.toBe(first);
      const deploy = (tag: string) =>
        stack.deploy(
          Tailscale.FederatedIdentity("Device", { identity: identity(app), tailnet, tag }),
        );
      const created = yield* deploy(first);
      const active = tailnetApi.getKey({ tailnet, keyId: created.clientId }).pipe(
        Effect.map((key) => (key.revoked || key.invalid ? undefined : key)),
        Effect.catchTag("NotFound", () => Effect.succeed(undefined)),
        Effect.provide([tailnetApi.fromApiKey({ apiKey }), FetchHttpClient.layer]),
        Effect.provideService(FetchHttpClient.RequestInit, { redirect: "error" }),
      );
      expect((yield* active)?.audience).toBe(created.audience);
      expect((yield* deploy(first)).clientId).toBe(created.clientId);
      expect((yield* deploy(next)).clientId).toBe(created.clientId);
      expect((yield* active)?.tags).toEqual([next]);
      yield* stack.destroy();
      expect(
        yield* active.pipe(
          Effect.map((key) => key === undefined),
          Effect.repeat(untilGone),
        ),
      ).toBe(true);
    }),
  { tags: ["live", "provider:fly", "provider:tailscale"], timeout: 120_000 },
);
