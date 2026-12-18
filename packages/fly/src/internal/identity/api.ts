import { reveal } from "alchemy/Util/Redaction";
import * as Config from "effect/Config";
import * as Data from "effect/Data";
import * as Effect from "effect/Effect";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as Schema from "effect/Schema";
import { Grant, validId } from "./config.ts";

const adminSettings = {
  openai: "OPENAI_ADMIN_KEY",
  anthropic: "ANTHROPIC_ORG_ADMIN_TOKEN",
  tailscale: "TAILSCALE_API_TOKEN",
};

export class GrantError extends Data.TaggedError("Fly.WorkloadIdentityGrantError")<{
  message: string;
}> {}

export type JsonObject = Record<string, unknown>;
export const object = Schema.is(Schema.Record(Schema.String, Schema.Unknown));
export const objects = Schema.is(Schema.Array(Schema.Record(Schema.String, Schema.Unknown)));

export const invalid = (message = "Unexpected response from the identity provider") =>
  new GrantError({ message });

export type Result<A> = Effect.Effect<A, GrantError>;
export type Request = (
  url: string,
  method?: "GET" | "POST" | "PUT" | "DELETE",
  body?: JsonObject,
) => Result<JsonObject>;

export interface FlyIdentity {
  name: string;
  issuer: string;
  subject: string;
  claims: { org_id: string; app_id: string; app_name: string };
}

export type Access =
  | { workloadIdentity: { audience: string; identityProviderId: string; serviceAccountId: string } }
  | {
      workloadIdentity: {
        audience: string;
        organizationId: string;
        serviceAccountId: string;
        workspaceId: string;
        federationRuleId: string;
      };
    }
  | { clientId: string; audience: string; tag: string; tailnet: string };

export function owner(label: unknown, name: string) {
  if (label === name) return "stack";
  if (typeof label === "string" && /^fly-[a-z0-9-]+-[a-f0-9]{32}$/.test(label)) return "other";
  return "external";
}

export interface GrantApi {
  list(id?: string): Result<JsonObject[]>;
  related(rule: JsonObject): boolean;
  owner(rule: JsonObject): ReturnType<typeof owner>;
  inScope(rule: JsonObject): boolean;
  matches(rule: JsonObject): Result<boolean>;
  create(): Result<JsonObject>;
  update(id: string): Result<JsonObject>;
  revoke(id: string): Result<void>;
  access(id: string): Access;
}

export const listRules = Effect.fn(function* (
  request: Request,
  url: string,
  provider: "openai" | "anthropic",
) {
  const records: JsonObject[] = [];
  const seen = new Set<string>();
  const next = new URL(url);
  while (true) {
    const page = yield* request(next.href);
    if (!objects(page.data) || !page.data.every((rule) => validId(rule.id)))
      return yield* invalid();
    records.push(...page.data);
    if (provider === "openai") {
      if (typeof page.has_more !== "boolean") return yield* invalid();
      if (!page.has_more) break;
    } else if (page.next_page === null) break;
    const cursor = provider === "openai" ? page.last_id : page.next_page;
    if (typeof cursor !== "string" || !cursor || seen.has(cursor)) return yield* invalid();
    seen.add(cursor);
    next.searchParams.set(provider === "openai" ? "after" : "page", cursor);
  }
  return records;
});

export const adminRequest = Effect.fn(function* (grant: Grant) {
  if (!Schema.is(Grant)(grant)) return yield* invalid("Invalid Fly grant");
  const provider = grant.target.provider;
  const token = yield* Config.Redacted(adminSettings[provider]);
  if (!reveal(token).trim()) return yield* invalid("Missing " + adminSettings[provider]);
  const client = yield* HttpClient.HttpClient;
  // Add credentials at fetch so the request retained by tracing and errors never has them.
  const options = {
    redirect: "error",
    credentials: "omit",
    verbose: false,
    proxy: false,
    headers: {
      authorization: "Bearer " + reveal(token),
      ...(provider === "anthropic" ? { "anthropic-version": "2026-10-21" } : {}),
    },
  } as const;
  const request: Request = (url, method = "GET", body) =>
    Effect.gen(function* () {
      const req = HttpClientRequest.make(method)(url);
      const response = yield* client
        .execute(body ? HttpClientRequest.bodyJsonUnsafe(req, body) : req)
        .pipe(
          Effect.provideService(FetchHttpClient.RequestInit, options),
          Effect.withTracerEnabled(false),
          Effect.mapError(() => invalid("Grant request failed")),
        );
      if (response.status < 200 || response.status >= 300) {
        yield* Effect.ignore(response.arrayBuffer);
        return yield* invalid(`${provider} grant request failed (HTTP ${response.status})`);
      }
      if (method === "DELETE" && provider === "tailscale") {
        yield* Effect.ignore(response.arrayBuffer);
        return {};
      }
      const data = yield* response.json.pipe(Effect.mapError(() => invalid()));
      if (!object(data)) return yield* invalid();
      return data;
    });
  return request;
}, Effect.provide(FetchHttpClient.layer));
