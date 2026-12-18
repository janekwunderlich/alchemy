import {
  type BaseRuntimeContext,
  CurrentRuntimeContext,
  OidcTokenError,
} from "alchemy/RuntimeContext";
import * as Config from "effect/Config";
import * as ConfigProvider from "effect/ConfigProvider";
import * as Effect from "effect/Effect";
import * as Hash from "effect/Hash";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientResponse from "effect/http/HttpClientResponse";
import * as Layer from "effect/Layer";

export interface OidcSource {
  /** The exact `aud` value accepted by the provider's trust rule. */
  readonly audience: string;
  /** Mint a fresh assertion for this audience. Defaults to the host's issuer. */
  readonly oidcToken?: BaseRuntimeContext["oidcToken"];
}

const invalid = (message: string) =>
  Effect.fail(new Config.ConfigError(new ConfigProvider.SourceError({ message })));

export const identityTokenFor = Effect.fnUntraced(function* (
  source: OidcSource,
  apiKey: unknown,
  apiUrl: string | undefined,
) {
  if (apiKey !== undefined || apiUrl !== undefined) {
    return yield* invalid("Workload identity cannot be combined with apiKey or apiUrl.");
  }
  if (typeof source?.audience !== "string" || !source.audience.trim()) {
    return yield* invalid("Set the OIDC audience accepted by the provider.");
  }
  const { audience, oidcToken } = source;
  if (oidcToken !== undefined && typeof oidcToken !== "function") {
    return yield* invalid("workloadIdentity.oidcToken must be a function.");
  }
  // Workers need the binding at construction. The assertion belongs to the running host.
  const host = yield* CurrentRuntimeContext;
  if (!oidcToken && host?.oidcAudience) {
    yield* host.oidcAudience({ name: `AI_${Hash.string(audience) >>> 0}`, audience });
  }
  return Effect.gen(function* () {
    const issue = oidcToken ?? (yield* CurrentRuntimeContext)?.oidcToken;
    if (!issue) {
      return yield* new OidcTokenError({
        message: "This host has no OIDC issuer. Supply workloadIdentity.oidcToken.",
      });
    }
    return yield* issue(audience);
  });
});

// A provider can echo the rejected bearer in an error. Keep its diagnostics and retry headers.
export const workloadHttp = Layer.effect(
  HttpClient.HttpClient,
  Effect.map(HttpClient.HttpClient, (client) =>
    HttpClient.transform(client, (send, request) =>
      Effect.gen(function* () {
        const bearer = request.headers.authorization?.slice("Bearer ".length);
        const init = {
          redirect: bearer ? "error" : "manual",
          credentials: "omit",
          verbose: false,
        } as const;
        const response = yield* Effect.provideService(send, FetchHttpClient.RequestInit, init);
        if (!bearer || response.status < 400) return response;
        const redact = (value: string) => value.replaceAll(bearer, "<redacted>");
        const headers = new Headers();
        for (const [name, value] of Object.entries(response.headers)) {
          if (name !== "content-length" && name !== "content-encoding")
            headers.set(name, redact(value));
        }
        const body = yield* response.json.pipe(
          Effect.map((json) => JSON.stringify(json)),
          Effect.catch(() => response.text),
        );
        return HttpClientResponse.fromWeb(
          request,
          new Response(redact(body), { status: response.status, headers }),
        );
      }),
    ),
  ),
).pipe(Layer.provide(FetchHttpClient.layer));
