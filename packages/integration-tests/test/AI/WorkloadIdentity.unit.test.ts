import * as AI from "@alchemy.run/ai";
import * as Anthropic from "@alchemy.run/ai/Anthropic";
import * as OpenAI from "@alchemy.run/ai/OpenAI";
import { describe, expect, test } from "@alchemy.run/test";
import { type BaseRuntimeContext, OidcTokenError, RuntimeContext } from "alchemy/RuntimeContext";
import { LanguageModel } from "effect/ai";
import * as ConfigProvider from "effect/ConfigProvider";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Stream from "effect/Stream";
import * as TestClock from "effect/testing/TestClock";

class Chat extends AI.Model<Chat>()("chat") {}

const openAI = {
  audience: "openai-test",
  identityProviderId: "wip_test",
  serviceAccountId: "svc-test",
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

const token = (index = 1) => ({
  access_token: `test-bearer-${index}`,
  token_type: "Bearer",
  expires_in: 100,
});
const answer = () =>
  Response.json({
    id: "resp_1",
    created_at: 1,
    model: "gpt-5.4-mini",
    output: [
      {
        type: "message",
        id: "msg_1",
        role: "assistant",
        status: "completed",
        content: [{ type: "output_text", text: "Hello", annotations: [] }],
      },
    ],
  });
const anthropicAnswer = () =>
  Response.json({
    type: "message",
    id: "msg_1",
    role: "assistant",
    model: "claude-opus-5-5",
    content: [{ type: "text", text: "Hello" }],
    stop_reason: "end_turn",
    stop_sequence: null,
    usage: { input_tokens: 4, output_tokens: 1 },
  });
const ask = LanguageModel.generateText({ prompt: "Say hello." });

const run = <A, E>(
  live: Layer.Layer<Chat, unknown>,
  fetch: (request: Request, init?: RequestInit) => Promise<Response>,
  oidcToken: BaseRuntimeContext["oidcToken"],
  program: Effect.Effect<A, E, LanguageModel.LanguageModel>,
) =>
  Effect.gen(function* () {
    const service = yield* Chat.pipe(Effect.provide(live));
    expect(service.options).toEqual({});
    const runtime =
      oidcToken === undefined
        ? RuntimeContext.phantom
        : Layer.succeed(RuntimeContext, {
            Type: "Fly.Service",
            id: "test",
            env: {},
            oidcToken,
            get: () => Effect.succeed(undefined),
            set: () => Effect.die("must not bind secrets"),
          });
    return yield* program.pipe(Effect.provide(service.languageModel), Effect.provide(runtime));
  }).pipe(
    Effect.provide(ConfigProvider.layer(ConfigProvider.fromUnknown({}))),
    Effect.provideService(FetchHttpClient.RequestInit, {
      redirect: "follow",
      headers: { authorization: "Bearer ambient", "x-api-key": "ambient" },
    }),
    Effect.provideService(
      FetchHttpClient.Fetch,
      Object.assign(
        (input: RequestInfo | URL, init?: RequestInit) => fetch(new Request(input, init), init),
        { preconnect: () => {} },
      ),
    ),
  );

const mint = () => Effect.succeed(Redacted.make("test-assertion"));

describe("AI workload identity", { tags: ["unit"] }, () => {
  test.effect("an explicit issuer works without an Alchemy runtime for both providers", () =>
    Effect.gen(function* () {
      const audiences: string[] = [];
      const oidcToken = (audience: string) => {
        audiences.push(audience);
        return mint();
      };
      const models = [
        OpenAI.Model(Chat, { model: "gpt-5.4-mini", workloadIdentity: { ...openAI, oidcToken } }),
        Anthropic.Model(Chat, {
          model: "claude-opus-5-5",
          workloadIdentity: { ...anthropic, oidcToken },
        }),
      ];
      const exchanges: string[] = [];
      for (const live of models) {
        const result = yield* run(
          live,
          async (request) => {
            if (request.url.endsWith("/oauth/token")) {
              exchanges.push(request.url);
              return Response.json(token());
            }
            expect(request.headers.get("authorization")).toBe("Bearer test-bearer-1");
            return request.url.startsWith("https://api.anthropic.com/")
              ? anthropicAnswer()
              : answer();
          },
          undefined,
          ask,
        );
        expect(result.text).toBe("Hello");
      }
      expect(audiences).toEqual(["openai-test", "anthropic-test"]);
      expect(exchanges).toEqual([
        "https://auth.openai.com/oauth/token",
        "https://api.anthropic.com/v1/oauth/token",
      ]);
    }),
  );

  test.effect("a failing explicit issuer never falls back to the surrounding host", () =>
    Effect.gen(function* () {
      const live = OpenAI.Model(Chat, {
        model: "gpt-5.4-mini",
        workloadIdentity: {
          ...openAI,
          oidcToken: () => Effect.fail(new OidcTokenError({ message: "private diagnostic" })),
        },
      });
      let attempts = 0;
      const error = yield* run(
        live,
        async () => {
          attempts++;
          return new Response(null, { status: 403 });
        },
        mint,
        Effect.flip(ask),
      );
      expect(attempts).toBe(0);
      expect(String(error)).not.toContain("private diagnostic");
    }),
  );

  test.effect("keeps both assertions and bearers out of verbose fetch logs", () =>
    Effect.gen(function* () {
      const options: unknown[] = [];
      yield* run(
        open,
        async (request, init) => {
          options.push(init && "verbose" in init ? init.verbose : undefined);
          return request.url === "https://auth.openai.com/oauth/token"
            ? Response.json(token())
            : answer();
        },
        mint,
        ask,
      );
      expect(options).toEqual([false, false]);
    }),
  );

  test.effect("bounds the exchange body even without a Content-Length", () =>
    Effect.gen(function* () {
      let exchanges = 0;
      let models = 0;
      yield* run(
        open,
        async (request) => {
          if (request.url !== "https://auth.openai.com/oauth/token") {
            models++;
            return answer();
          }
          if (++exchanges > 1) return Response.json(token());
          const encoder = new TextEncoder();
          return new Response(
            new ReadableStream<Uint8Array>({
              start(controller) {
                controller.enqueue(encoder.encode(JSON.stringify(token())));
                controller.enqueue(encoder.encode(" ".repeat(32 * 1024)));
                controller.close();
              },
            }),
          );
        },
        mint,
        Effect.gen(function* () {
          expect((yield* Effect.exit(ask))._tag).toBe("Failure");
          expect((yield* ask).text).toBe("Hello");
        }),
      );
      expect(exchanges).toBe(2);
      expect(models).toBe(1);
    }),
  );

  test.effect("a late 401 cannot invalidate a newer bearer or replay inference", () =>
    Effect.gen(function* () {
      const firstSent = yield* Deferred.make<void>();
      const late = Promise.withResolvers<Response>();
      const used: (string | null)[] = [];
      let exchanges = 0;
      yield* run(
        open,
        async (req) => {
          if (req.url === "https://auth.openai.com/oauth/token")
            return Response.json(token(++exchanges));
          used.push(req.headers.get("authorization"));
          if (used.length === 1) {
            Deferred.doneUnsafe(firstSent, Effect.void);
            return late.promise;
          }
          return answer();
        },
        mint,
        Effect.gen(function* () {
          const first = yield* Effect.forkChild(Effect.exit(ask));
          yield* Deferred.await(firstSent);
          yield* TestClock.adjust("91 seconds");
          yield* ask;
          late.resolve(new Response(null, { status: 401 }));
          expect((yield* Fiber.join(first))._tag).toBe("Failure");
          yield* ask;
        }),
      );
      expect(used).toEqual([
        "Bearer test-bearer-1",
        "Bearer test-bearer-2",
        "Bearer test-bearer-2",
      ]);
      expect(exchanges).toBe(2);
    }),
  );

  test.effect("cancelling one waiter preserves the exchange needed by another", () =>
    Effect.gen(function* () {
      const started = yield* Deferred.make<void>();
      const pending = Promise.withResolvers<Response>();
      let exchanges = 0;
      let aborted = false;
      yield* run(
        open,
        async (req) => {
          if (req.url !== "https://auth.openai.com/oauth/token") return answer();
          exchanges++;
          req.signal.addEventListener("abort", () => {
            aborted = true;
          });
          Deferred.doneUnsafe(started, Effect.void);
          return pending.promise;
        },
        mint,
        Effect.gen(function* () {
          const first = yield* Effect.forkChild(ask);
          yield* Deferred.await(started);
          const second = yield* Effect.forkChild(ask);
          // Drain the second caller's preprocessing before interrupting the first.
          yield* TestClock.adjust("1 second");
          yield* Fiber.interrupt(first);
          pending.resolve(Response.json(token()));
          expect((yield* Fiber.join(second)).text).toBe("Hello");
        }),
      );
      expect(exchanges).toBe(1);
      expect(aborted).toBe(false);
    }),
  );

  test.effect("OpenAI shares one exchange and refreshes before the earlier absolute expiry", () =>
    Effect.gen(function* () {
      const audiences: string[] = [];
      const requests: Request[] = [];
      let exchanges = 0;
      yield* TestClock.setTime(1_000_000);
      const results = yield* run(
        open,
        async (request) => {
          requests.push(request);
          return request.url === "https://auth.openai.com/oauth/token"
            ? Response.json({ ...token(++exchanges), expires_at: 1000 + 50 * exchanges })
            : answer();
        },
        (audience) =>
          Effect.sync(() => {
            audiences.push(audience);
            return Redacted.make(`test-assertion-${audiences.length}`);
          }),
        Effect.gen(function* () {
          const pair = yield* Effect.all([ask, ask], { concurrency: 2 });
          yield* TestClock.adjust("44 seconds");
          yield* ask;
          yield* TestClock.adjust("2 seconds");
          yield* ask;
          return pair;
        }),
      );
      expect(results.map((r) => r.text)).toEqual(["Hello", "Hello"]);
      expect(JSON.stringify(results)).not.toContain("test-bearer");
      expect(audiences).toEqual(["openai-test", "openai-test"]);
      expect(requests.length).toBe(6);
      for (const req of requests) {
        expect(req.redirect).toBe("error");
        expect(req.method).toBe("POST");
        expect(req.headers.has("x-api-key")).toBe(false);
      }
      for (const [i, req] of [requests[0], requests[4]].entries()) {
        expect(req.headers.has("authorization")).toBe(false);
        expect(req.headers.get("content-type")).toBe("application/json");
        expect(yield* Effect.promise(() => req.json())).toEqual({
          grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
          subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
          subject_token: `test-assertion-${i + 1}`,
          identity_provider_id: "wip_test",
          service_account_id: "svc-test",
        });
      }
      const model = requests.filter((r) => r.url === "https://api.openai.com/v1/responses");
      expect(model.map((r) => r.headers.get("authorization"))).toEqual([
        "Bearer test-bearer-1",
        "Bearer test-bearer-1",
        "Bearer test-bearer-1",
        "Bearer test-bearer-2",
      ]);
    }),
  );

  test.effect("Anthropic uses the JWT bearer grant and refreshes using expires_in", () =>
    Effect.gen(function* () {
      const requests: Request[] = [];
      const audiences: string[] = [];
      let exchanges = 0;
      const result = yield* run(
        claude,
        async (req) => {
          requests.push(req);
          if (req.url === "https://api.anthropic.com/v1/oauth/token")
            return Response.json(token(++exchanges));
          return anthropicAnswer();
        },
        (audience) => {
          audiences.push(audience);
          return mint();
        },
        Effect.gen(function* () {
          const result = yield* ask;
          yield* TestClock.adjust("91 seconds");
          yield* ask;
          return result;
        }),
      );
      expect(result.text).toBe("Hello");
      expect(JSON.stringify(result)).not.toContain("test-bearer");
      expect(audiences).toEqual(["anthropic-test", "anthropic-test"]);
      expect(yield* Effect.promise(() => requests[0].json())).toEqual({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion: "test-assertion",
        organization_id: "org-test",
        federation_rule_id: "fdrl_test",
        service_account_id: "svac_test",
        workspace_id: "wrkspc_test",
      });
      expect(requests.map((r) => r.headers.get("authorization"))).toEqual([
        null,
        "Bearer test-bearer-1",
        null,
        "Bearer test-bearer-2",
      ]);
      expect(requests[1].url).toBe("https://api.anthropic.com/v1/messages?beta=true");
      expect(requests[1].headers.has("anthropic-version")).toBe(true);
      for (const req of requests) {
        expect(req.headers.has("x-api-key")).toBe(false);
        expect(req.redirect).toBe("error");
      }
    }),
  );

  test.effect("streaming uses bearer authentication on the two provider endpoints", () =>
    Effect.gen(function* () {
      for (const [live, endpoint] of [
        [open, "https://api.openai.com/v1/responses"],
        [claude, "https://api.anthropic.com/v1/messages"],
      ] as const) {
        const sent: Request[] = [];
        const parts = yield* run(
          live,
          async (req) => {
            sent.push(req);
            if (sent.length === 1) return Response.json(token());
            const event =
              live === open
                ? {
                    type: "response.completed",
                    sequence_number: 1,
                    response: await answer().json(),
                  }
                : { type: "message_stop" };
            return new Response(`event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`, {
              headers: { "content-type": "text/event-stream" },
            });
          },
          mint,
          LanguageModel.streamText({ prompt: "Hello" }).pipe(Stream.runCollect),
        );
        expect(parts.some((part) => part.type === "finish")).toBe(true);
        expect(JSON.stringify(parts)).not.toContain("test-bearer");
        expect(sent.length).toBe(2);
        expect(sent[1].url).toBe(endpoint);
        expect(sent[1].headers.get("authorization")).toBe("Bearer test-bearer-1");
        expect(sent[1].headers.has("x-api-key")).toBe(false);
        expect(sent[1].redirect).toBe("error");
      }
    }),
  );

  test.effect("even untyped callers cannot combine workload identity with a proxy or a key", () =>
    Effect.gen(function* () {
      for (const conflict of [
        { apiUrl: "https://proxy.example" },
        { apiKey: Redacted.make("key") },
      ]) {
        const a = { model: "claude", workloadIdentity: anthropic };
        const b = { model: "gpt", workloadIdentity: openAI };
        Object.assign(a, conflict);
        Object.assign(b, conflict);
        for (const live of [Anthropic.Model(Chat, a), OpenAI.Model(Chat, b)]) {
          const result = yield* Chat.pipe(Effect.provide(live), Effect.flip);
          expect(result._tag).toBe("ConfigError");
        }
      }
      const empty = OpenAI.Model(Chat, {
        model: "gpt",
        workloadIdentity: { ...openAI, audience: " " },
      });
      expect((yield* Chat.pipe(Effect.provide(empty), Effect.flip))._tag).toBe("ConfigError");
    }),
  );

  test.effect("rejects an invalid explicit issuer before selecting a host", () =>
    Effect.gen(function* () {
      for (const oidcToken of [null, "not a function"]) {
        const a = { ...anthropic };
        const b = { ...openAI };
        Object.assign(a, { oidcToken });
        Object.assign(b, { oidcToken });
        for (const live of [
          Anthropic.Model(Chat, { model: "claude", workloadIdentity: a }),
          OpenAI.Model(Chat, { model: "gpt", workloadIdentity: b }),
        ]) {
          const result = yield* Chat.pipe(Effect.provide(live), Effect.flip);
          expect(result._tag).toBe("ConfigError");
        }
      }
    }),
  );

  test.effect("unavailable and failing hosts never send requests or reveal host errors", () =>
    Effect.gen(function* () {
      let sent = 0;
      for (const host of [
        undefined,
        () => Effect.succeed(Redacted.make(" ")),
        () => Effect.succeed(Redacted.make("x".repeat(32 * 1024 + 1))),
        () => Effect.fail(new OidcTokenError({ message: "test-assertion" })),
      ]) {
        const exit = yield* run(
          open,
          async () => {
            sent++;
            return answer();
          },
          host,
          Effect.exit(ask),
        );
        expect(exit._tag).toBe("Failure");
        expect(String(exit)).not.toContain("test-assertion");
      }
      expect(sent).toBe(0);
    }),
  );

  test.effect(
    "malformed and refused exchanges fail closed, release the lookup, and keep diagnostics private",
    () =>
      Effect.gen(function* () {
        const bad = [
          () => Response.json({ error: "test-assertion" }, { status: 403 }),
          () => new Response("invalid json test-assertion"),
          () => Response.json({ ...token(), token_type: "Basic" }),
          () => Response.json({ ...token(), expires_in: 0 }),
          () => Response.json({ ...token(), expires_at: 0 }),
          () => Response.json({ ...token(), access_token: "bad\nheader" }),
          () => {
            throw new Error("test-assertion");
          },
        ];
        let models = 0;
        let exchanges = 0;
        yield* run(
          open,
          async (req) => {
            if (req.url === "https://auth.openai.com/oauth/token") {
              const fail = bad[exchanges++];
              return fail ? fail() : Response.json(token());
            }
            models++;
            if (models === 1) throw new Error("test-bearer-1");
            if (models === 2)
              return Response.json({ error: { message: "test-bearer-1" } }, { status: 401 });
            return answer();
          },
          mint,
          Effect.gen(function* () {
            for (let i = 0; i < bad.length + 2; i++) {
              const exit = yield* Effect.exit(ask);
              expect(exit._tag).toBe("Failure");
              expect(String(exit)).not.toContain("test-assertion");
              expect(String(exit)).not.toContain("test-bearer");
              expect(JSON.stringify(exit)).not.toContain("test-bearer");
            }
            expect((yield* ask).text).toBe("Hello");
          }),
        );
        expect(exchanges).toBe(bad.length + 2);
        expect(models).toBe(3);
      }),
  );

  test.effect("a stalled issuer times out without poisoning the next call", () =>
    Effect.gen(function* () {
      let attempts = 0;
      yield* run(
        open,
        async (req) =>
          req.url === "https://auth.openai.com/oauth/token" ? Response.json(token()) : answer(),
        () => (++attempts === 1 ? Effect.never : mint()),
        Effect.gen(function* () {
          const stalled = yield* Effect.forkChild(Effect.exit(ask));
          yield* TestClock.adjust("31 seconds");
          expect((yield* Fiber.join(stalled))._tag).toBe("Failure");
          expect((yield* ask).text).toBe("Hello");
        }),
      );
      expect(attempts).toBe(2);
    }),
  );

  test.effect("interrupting the last waiter aborts exchange and permits a fresh lookup", () =>
    Effect.gen(function* () {
      const started = yield* Deferred.make<void>();
      let exchanges = 0;
      let aborted = false;
      yield* run(
        open,
        async (req) => {
          if (req.url !== "https://auth.openai.com/oauth/token") return answer();
          if (++exchanges > 1) return Response.json(token());
          return new Promise<Response>((_, reject) => {
            req.signal.addEventListener("abort", () => {
              aborted = true;
              reject(req.signal.reason);
            });
            Deferred.doneUnsafe(started, Effect.void);
          });
        },
        mint,
        Effect.gen(function* () {
          const fiber = yield* Effect.forkChild(ask);
          yield* Deferred.await(started);
          yield* Fiber.interrupt(fiber);
          expect((yield* ask).text).toBe("Hello");
        }),
      );
      expect(aborted).toBe(true);
      expect(exchanges).toBe(2);
    }),
  );
});
