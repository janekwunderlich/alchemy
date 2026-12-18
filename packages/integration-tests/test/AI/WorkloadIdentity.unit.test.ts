import * as AI from "@alchemy.run/ai";
import * as Anthropic from "@alchemy.run/ai/Anthropic";
import * as OpenAI from "@alchemy.run/ai/OpenAI";
import { describe, expect, test } from "@alchemy.run/test";
import { type BaseRuntimeContext, OidcTokenError, RuntimeContext } from "alchemy/RuntimeContext";
import { LanguageModel } from "effect/ai";
import * as Cause from "effect/Cause";
import * as ConfigProvider from "effect/ConfigProvider";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";

class Chat extends AI.Model<Chat>()("chat") {}

const openAI = {
  audience: "openai-test",
  identityProviderId: "wip_test",
  serviceAccountId: "svc_acct_test",
};
const anthropic = {
  audience: "anthropic-test",
  organizationId: "org-test",
  federationRuleId: "fdrl_test",
  serviceAccountId: "svac_test",
  workspaceId: "wrkspc_test",
};
const open = OpenAI.Model(Chat, { model: "gpt-5.4-mini", workloadIdentity: openAI });
const claude = Anthropic.Model(Chat, { model: "claude-opus-5-5", workloadIdentity: anthropic });

const host = (issuer: Pick<BaseRuntimeContext, "oidcToken" | "oidcAudience">) =>
  Layer.succeed(RuntimeContext, {
    Type: "test",
    id: "test",
    env: {},
    get: () => Effect.succeed(undefined),
    set: () => Effect.die("must not bind a secret"),
    ...issuer,
  });

const mint = (audience: string) => Effect.succeed(Redacted.make("assertion-" + audience));
const rejected = () =>
  Response.json(
    {
      type: "error",
      error: { type: "authentication_error", message: "Rejected bearer test-bearer" },
    },
    { status: 401 },
  );

// Run both real clients up to a refused inference and inspect what crossed the wire.
const ask = Effect.fnUntraced(function* (
  live: Layer.Layer<Chat, unknown>,
  runtime: Layer.Layer<RuntimeContext> = host({ oidcToken: mint }),
  refuse = rejected,
) {
  const requests: Request[] = [];
  const fetch = Object.assign(
    async (url: RequestInfo | URL, init?: RequestInit) => {
      const req = new Request(url, init);
      requests.push(req);
      return req.url.endsWith("/oauth/token")
        ? Response.json({ access_token: "test-bearer", token_type: "Bearer", expires_in: 600 })
        : refuse();
    },
    { preconnect() {} },
  );
  const model = yield* Chat.pipe(
    Effect.provide(live),
    Effect.provide(ConfigProvider.layer(ConfigProvider.fromUnknown({}))),
    Effect.provide(runtime),
  );
  expect(model.options).toEqual({});
  const error = yield* LanguageModel.generateText({ prompt: "Hello" }).pipe(
    Effect.flip,
    Effect.provide(model.languageModel),
    Effect.provide(runtime),
    Effect.provideService(FetchHttpClient.RequestInit, {
      redirect: "follow",
      headers: { authorization: "Bearer ambient", "x-api-key": "ambient" },
    }),
    Effect.provideService(FetchHttpClient.Fetch, fetch),
  );
  return { requests, error };
});

describe("AI workload identity", { tags: ["unit"] }, () => {
  test.effect("the host declares the audience before OpenAI requests an assertion", () =>
    Effect.gen(function* () {
      const events: string[] = [];
      const runtime = host({
        oidcAudience: ({ audience }) =>
          Effect.sync(() => {
            events.push("declare " + audience);
            return undefined;
          }),
        oidcToken: (audience) => {
          events.push("issue " + audience);
          return mint(audience);
        },
      });
      const {
        requests: [exchange, inference],
      } = yield* ask(open, runtime);
      expect(events).toEqual(["declare openai-test", "issue openai-test"]);
      expect(exchange.url).toBe("https://auth.openai.com/oauth/token");
      expect(yield* Effect.promise(() => exchange.json())).toMatchObject({
        subject_token: "assertion-openai-test",
        identity_provider_id: openAI.identityProviderId,
        service_account_id: openAI.serviceAccountId,
      });
      expect(inference.url).toBe("https://api.openai.com/v1/responses");
    }),
  );

  test.effect(
    "an explicit source overrides the host and Anthropic receives its OAuth headers",
    () =>
      Effect.gen(function* () {
        const live = Anthropic.Model(Chat, {
          model: "claude-opus-5-5",
          workloadIdentity: { ...anthropic, oidcToken: mint },
        });
        const runtime = host({
          oidcToken: () => Effect.die("unexpected host token"),
          oidcAudience: () => Effect.die("unexpected host binding"),
        });
        const {
          requests: [exchange, inference],
        } = yield* ask(live, runtime);
        expect(exchange.url).toBe("https://api.anthropic.com/v1/oauth/token");
        expect(yield* Effect.promise(() => exchange.json())).toMatchObject({
          assertion: "assertion-anthropic-test",
          federation_rule_id: anthropic.federationRuleId,
          organization_id: anthropic.organizationId,
          service_account_id: anthropic.serviceAccountId,
          workspace_id: anthropic.workspaceId,
        });
        expect(exchange.headers.get("anthropic-beta")).toContain("oidc-federation");
        expect(inference.headers.get("anthropic-beta")).toContain("oauth-");
      }),
  );

  test.effect("a missing host or a rejected issuer never falls back to another credential", () =>
    Effect.gen(function* () {
      const failing = OpenAI.Model(Chat, {
        model: "gpt-5.4-mini",
        workloadIdentity: {
          ...openAI,
          oidcToken: () => Effect.fail(new OidcTokenError({ message: "Machine unavailable" })),
        },
      });
      const missing = yield* ask(open, host({}));
      const refused = yield* ask(failing);
      expect(missing.requests).toEqual([]);
      expect(refused.requests).toEqual([]);
      expect(Cause.pretty(Cause.fail(missing.error))).toContain("oidcToken");
      expect(Cause.pretty(Cause.fail(refused.error))).toContain("Machine unavailable");
    }),
  );

  test.effect("keeps retry delays, request IDs and quota failures distinct", () =>
    Effect.gen(function* () {
      const rateLimit = (code: string) => () =>
        Response.json(
          { error: { message: "Rejected", code } },
          {
            status: 429,
            headers: { "retry-after": "42", "x-request-id": "req_retry" },
          },
        );
      const {
        error: { reason },
      } = yield* ask(open, undefined, rateLimit("rate_limit_exceeded"));
      expect(reason._tag).toBe("RateLimitError");
      if (reason._tag === "RateLimitError") {
        expect(reason.retryAfter).toEqual(Duration.seconds(42));
        expect(reason.metadata.openai?.requestId).toBe("req_retry");
      }
      const quota = yield* ask(open, undefined, rateLimit("insufficient_quota"));
      expect(quota.error.reason._tag).toBe("QuotaExhaustedError");
    }),
  );

  test.effect("only inference gets a bearer and a refusal keeps the diagnostic without it", () =>
    Effect.gen(function* () {
      for (const live of [open, claude]) {
        const { requests, error } = yield* ask(live);
        expect(requests.map((r) => r.headers.get("authorization"))).toEqual([
          null,
          "Bearer test-bearer",
        ]);
        for (const request of requests) {
          expect(request.headers.has("x-api-key")).toBe(false);
          expect(request.redirect).not.toBe("follow");
        }
        expect(error.message).toContain("Rejected bearer");
        expect(error.message).not.toContain("test-bearer");
        expect(JSON.stringify(error)).not.toContain("test-bearer");
      }
    }),
  );

  test.effect("rejects mixed credentials or a custom endpoint before requesting a token", () =>
    Effect.gen(function* () {
      for (const conflict of [
        { apiUrl: "https://proxy.example" },
        { apiKey: Redacted.make("key") },
      ]) {
        const options = { model: "gpt", workloadIdentity: openAI, ...conflict };
        const result = yield* Chat.pipe(Effect.provide(OpenAI.Model(Chat, options)), Effect.flip);
        expect(result._tag).toBe("ConfigError");
      }
    }),
  );
});
