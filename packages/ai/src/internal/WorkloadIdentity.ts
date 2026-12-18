import { type BaseRuntimeContext, CurrentRuntimeContext } from "alchemy/RuntimeContext";
import { reveal } from "alchemy/Util/Redaction";
import * as Cache from "effect/Cache";
import * as Clock from "effect/Clock";
import * as Config from "effect/Config";
import * as ConfigProvider from "effect/ConfigProvider";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientError from "effect/http/HttpClientError";
import * as HttpClientResponse from "effect/http/HttpClientResponse";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";

export interface OidcSource {
  /** Audience configured for this provider. */
  readonly audience: string;
  /** Mint a fresh token for that audience. Defaults to the runtime's issuer. */
  readonly oidcToken?: BaseRuntimeContext["oidcToken"];
}

export type WithWorkloadIdentity<Options, Identity> =
  | (Options & { readonly workloadIdentity?: never })
  | (Omit<Options, "apiKey" | "apiUrl"> & {
      readonly workloadIdentity: Identity;
      readonly apiKey?: never;
      readonly apiUrl?: never;
    });

export const invalidIdentity = new Config.ConfigError(
  new ConfigProvider.SourceError({
    message:
      "Set an audience and provider IDs without apiKey or apiUrl. If supplied, oidcToken must be a function.",
  }),
);

export const identifier = (value: unknown) =>
  typeof value === "string" && value.length > 0 && value.trim() === value;

export const validSource = (source: OidcSource) =>
  identifier(source?.audience) &&
  (source.oidcToken === undefined || typeof source.oidcToken === "function");

interface Grant extends OidcSource {
  readonly endpoint: string;
  readonly modelUrl: string;
  readonly body: (jwt: string) => Record<string, string | undefined>;
}

// Bun can print even the Authorization header when fetch debugging is on.
const privateFetch = {
  redirect: "error",
  credentials: "omit",
  verbose: false,
  proxy: false,
} as const;

const readExchange = async (response: Response): Promise<unknown> => {
  if (!response.body) return undefined;
  const reader = response.body.getReader();
  const bytes = new Uint8Array(32 * 1024);
  let size = 0;
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      if (part.value.byteLength > bytes.length - size) {
        await reader.cancel();
        return undefined;
      }
      bytes.set(part.value, size);
      size += part.value.byteLength;
    }
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, size)));
  } finally {
    reader.releaseLock();
  }
};

const isToken = Schema.is(
  Schema.Struct({
    access_token: Schema.String,
    token_type: Schema.String,
    expires_in: Schema.Int,
    expires_at: Schema.optional(Schema.Int),
  }),
);

const exchange = (grant: Grant, oidcToken: OidcSource["oidcToken"]) =>
  Effect.gen(function* () {
    if (typeof oidcToken !== "function")
      return yield* Effect.fail("This host cannot issue OIDC tokens");
    const jwt = yield* oidcToken(grant.audience).pipe(
      Effect.mapError(() => "Host OIDC token issuance failed"),
    );
    const assertion = reveal(jwt);
    if (!identifier(assertion) || assertion.length > 32 * 1024)
      return yield* Effect.fail("Host OIDC token issuance failed");
    const fetch = yield* FetchHttpClient.Fetch;
    const started = yield* Clock.currentTimeMillis;
    // Keep the assertion out of traced HTTP requests and discard transport and decoder causes.
    const { status, result } = yield* Effect.tryPromise({
      try: async (signal): Promise<{ status: number; result?: unknown }> => {
        const response = await fetch(grant.endpoint, {
          method: "POST",
          ...privateFetch,
          headers: { "content-type": "application/json" },
          body: JSON.stringify(grant.body(assertion)),
          signal,
        });
        if (!response.ok) {
          await response.body?.cancel();
          return { status: response.status };
        }
        return { status: response.status, result: await readExchange(response) };
      },
      catch: () => "Workload identity exchange failed",
    });
    if (status < 200 || status >= 300) {
      return yield* Effect.fail(`Workload identity exchange failed (HTTP ${status})`);
    }
    if (
      !isToken(result) ||
      result.token_type.toLowerCase() !== "bearer" ||
      !/^[a-zA-Z0-9._~+/-]+=*$/.test(result.access_token) ||
      result.expires_in <= 0
    ) {
      return yield* Effect.fail("Workload identity exchange returned no valid bearer token");
    }
    const expiry = Math.min(
      started + result.expires_in * 1000,
      (result.expires_at ?? Infinity) * 1000,
    );
    const remaining = expiry - (yield* Clock.currentTimeMillis);
    if (remaining <= 0) return yield* Effect.fail("Workload identity token already expired");
    return {
      token: Redacted.make(result.access_token),
      ttl: remaining - Math.min(60_000, remaining / 10),
    };
  }).pipe(
    Effect.timeoutOrElse({
      duration: "30 seconds",
      orElse: () => Effect.fail("Workload identity exchange timed out"),
    }),
  );

export const workloadClient = (grant: Grant) =>
  Layer.effect(
    HttpClient.HttpClient,
    Effect.gen(function* () {
      const client = yield* HttpClient.HttpClient;
      const oidcToken = grant.oidcToken ?? (yield* CurrentRuntimeContext)?.oidcToken;
      const tokens = yield* Cache.makeWith(() => exchange(grant, oidcToken), {
        capacity: 1,
        timeToLive: (exit) => (Exit.isSuccess(exit) ? exit.value.ttl : 0),
      });
      return HttpClient.transform(client, (send, request) =>
        Effect.gen(function* () {
          const failure = (description: string) =>
            new HttpClientError.HttpClientError({
              reason: new HttpClientError.TransportError({ request, description }),
            });
          if (
            request.method !== "POST" ||
            request.url.split("?", 1)[0] !== grant.modelUrl ||
            request.headers.authorization !== undefined ||
            request.headers["x-api-key"] !== undefined ||
            request.headers.host !== undefined
          ) {
            return yield* failure("Unexpected workload identity request");
          }
          const { token } = yield* Cache.get(tokens, grant.audience).pipe(Effect.mapError(failure));
          // RequestInit adds the bearer only at fetch. Effect AI retains the original
          // request in model metadata and errors, so it must never carry credentials.
          const response = yield* send.pipe(
            Effect.withTracerEnabled(false),
            Effect.provideService(FetchHttpClient.RequestInit, {
              ...privateFetch,
              headers: { authorization: `Bearer ${reveal(token)}` },
            }),
            Effect.mapError(() => failure("Authenticated model request failed")),
          );
          if (response.status >= 200 && response.status < 300) return response;
          if (response.status === 401) {
            yield* Cache.invalidateWhen(tokens, grant.audience, (cached) => cached.token === token);
          }
          // Providers may echo a rejected credential in their diagnostic body.
          const web = HttpClientResponse.toWeb(response);
          if (Option.isSome(web) && web.value.body) {
            const body = web.value.body;
            yield* Effect.ignore(
              Effect.tryPromise({ try: () => body.cancel(), catch: () => "cancel failed" }),
            );
          }
          return HttpClientResponse.fromWeb(
            request,
            new Response(null, { status: response.status }),
          );
        }),
      );
    }),
  ).pipe(Layer.provide(FetchHttpClient.layer));
