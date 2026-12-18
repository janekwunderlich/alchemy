import { isDeepStrictEqual } from "node:util";
import * as Config from "effect/Config";
import * as Data from "effect/Data";
import * as Effect from "effect/Effect";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";

const id = Schema.String.check(Schema.isPattern(/^[a-zA-Z0-9_-]+$/));
const slug = Schema.String.check(Schema.isPattern(/^[a-z0-9]+(?:-[a-z0-9]+)*$/));
const audience = Schema.String.check(Schema.isPattern(/^\S+$/));

export const Grant = Schema.Struct({
  app: Schema.Struct({ org: slug, orgId: id, name: slug, appId: id }),
  target: Schema.Union([
    Schema.Struct({
      provider: Schema.Literal("openai"),
      identityProviderId: id,
      projectId: id,
      serviceAccountId: id,
      audience,
      scope: Schema.String.check(Schema.isPattern(/^[a-zA-Z0-9_.:-]+$/)),
    }),
    Schema.Struct({
      provider: Schema.Literal("anthropic"),
      issuerId: id,
      organizationId: id,
      serviceAccountId: id,
      workspaceId: id,
      audience,
    }),
    Schema.Struct({
      provider: Schema.Literal("tailscale"),
      tailnet: Schema.String.check(Schema.isPattern(/^[a-zA-Z0-9][a-zA-Z0-9.-]+$/)),
      tag: Schema.String.check(Schema.isPattern(/^tag:[a-z][a-z0-9-]*$/)),
    }),
  ]),
});
export type Grant = typeof Grant.Type;

const adminSettings = {
  openai: "OPENAI_ADMIN_KEY",
  anthropic: "ANTHROPIC_ORG_ADMIN_TOKEN",
  tailscale: "TAILSCALE_API_TOKEN",
};

export class GrantError extends Data.TaggedError("GrantError")<{ message: string }> {}

type JsonObject = Record<string, unknown>;
const object = Schema.is(Schema.Record(Schema.String, Schema.Unknown));
const objects = Schema.is(Schema.Array(Schema.Record(Schema.String, Schema.Unknown)));
const validId = Schema.is(id);

function check(
  ok: unknown,
  message = "Unexpected response from the identity provider",
): asserts ok {
  if (!ok) throw new GrantError({ message });
}

type Request = (url: string, body?: JsonObject) => Promise<JsonObject>;

// A second attempt after losing a create response must find the existing grant.
async function ensure(
  request: Request,
  url: string,
  body: JsonObject,
  candidates: readonly JsonObject[],
  matches: (rule: JsonObject) => boolean,
) {
  check(candidates.length <= 1, "Ambiguous grant. Inspect the provider before continuing.");
  const rule = candidates[0] ?? (await request(url, body));
  check(
    validId(rule.id) && matches(rule),
    "Grant differs from the requested policy. Inspect the provider before continuing.",
  );
  return rule.id;
}

async function rules(request: Request, url: string, provider: "openai" | "anthropic") {
  const records: JsonObject[] = [];
  const seen = new Set<string>();
  const next = new URL(url);
  while (true) {
    const page = await request(next.href);
    check(objects(page.data) && page.data.every((rule) => validId(rule.id)));
    records.push(...page.data);
    if (provider === "openai") {
      check(typeof page.has_more === "boolean");
      if (!page.has_more) break;
    } else if (page.next_page === null) break;
    const cursor = provider === "openai" ? page.last_id : page.next_page;
    check(typeof cursor === "string" && cursor.length && !seen.has(cursor));
    seen.add(cursor);
    next.searchParams.set(provider === "openai" ? "after" : "page", cursor);
  }
  return records;
}

async function provision({ app, target }: Grant, request: Request) {
  const issuer = `https://oidc.fly.io/${app.org}`;
  const subject = `${app.org}:${app.name}:*`;
  const claims = { org_id: app.orgId, app_id: app.appId, app_name: app.name };
  const name = `fly-${app.org}-${app.name}`;

  if (target.provider === "openai") {
    const { identityProviderId, projectId, serviceAccountId, audience, scope } = target;
    const providerUrl = `https://api.openai.com/v1/organization/workload_identity_providers/${identityProviderId}`;
    const provider = await request(providerUrl);
    check(
      provider.id === identityProviderId &&
        provider.issuer === issuer &&
        provider.enabled === true &&
        provider.audience === audience &&
        object(provider.verification) &&
        provider.verification.type === "discovery" &&
        (provider.verification.discovery_url == null ||
          provider.verification.discovery_url === issuer + "/.well-known/openid-configuration"),
      "Expected an enabled OpenAI provider with this Fly issuer and audience",
    );
    const url = providerUrl + "/federation_rules";
    const body = {
      name,
      enabled: true,
      project_id: projectId,
      service_account_id: serviceAccountId,
      attribute_matchers: claims,
      permissions: { type: "restricted", scopes: [scope] },
    };
    const existing = await rules(request, url, target.provider);
    await ensure(
      request,
      url,
      body,
      existing.filter((r) => r.name === name || r.service_account_id === serviceAccountId),
      (r) =>
        r.workload_identity_provider_id === identityProviderId &&
        r.service_account_id === serviceAccountId &&
        r.project_id === projectId &&
        r.enabled === true &&
        isDeepStrictEqual(r.attribute_matchers, claims) &&
        isDeepStrictEqual(r.permissions, body.permissions),
    );
    return { workloadIdentity: { identityProviderId, serviceAccountId, audience } };
  }

  if (target.provider === "anthropic") {
    const { organizationId, issuerId, serviceAccountId, workspaceId, audience } = target;
    const org = "https://api.anthropic.com/v1/organizations";
    const provider = await request(`${org}/federation_issuers/${issuerId}`);
    check(
      provider.id === issuerId &&
        provider.issuer_url === issuer &&
        provider.archived_at === null &&
        object(provider.jwks) &&
        provider.jwks.type === "discovery" &&
        provider.jwks.ca_cert_pem == null &&
        (provider.jwks.discovery_base == null || provider.jwks.discovery_base === issuer),
      "Expected an active Anthropic issuer using Fly discovery",
    );
    const url = org + "/federation_rules";
    const body = {
      name,
      issuer_id: issuerId,
      match: { audience, claims, subject_prefix: subject },
      target: { type: "service_account", service_account_id: serviceAccountId },
      workspace_id: workspaceId,
      applies_to_all_workspaces: false,
      oauth_scope: "workspace:inference",
    };
    const existing = await rules(request, url + "?issuer_id=" + issuerId, target.provider);
    const federationRuleId = await ensure(
      request,
      url,
      body,
      existing.filter(
        (r) =>
          r.name === name ||
          (object(r.target) &&
            r.target.service_account_id === serviceAccountId &&
            object(r.match) &&
            r.match.audience === audience &&
            (r.match.subject_prefix === subject ||
              (object(r.match.claims) && r.match.claims.app_id === app.appId))),
      ),
      (r) =>
        r.issuer_id === issuerId &&
        r.archived_at === null &&
        r.oauth_scope === body.oauth_scope &&
        r.applies_to_all_workspaces === false &&
        isDeepStrictEqual(r.workspace_ids ?? [r.workspace_id], [workspaceId]) &&
        object(r.target) &&
        r.target.type === "service_account" &&
        r.target.service_account_id === serviceAccountId &&
        object(r.match) &&
        r.match.audience === audience &&
        r.match.subject_prefix === subject &&
        r.match.condition == null &&
        isDeepStrictEqual(r.match.claims, claims),
    );
    return {
      workloadIdentity: {
        organizationId,
        serviceAccountId,
        workspaceId,
        audience,
        federationRuleId,
      },
    };
  }

  const url = `https://api.tailscale.com/api/v2/tailnet/${target.tailnet}/keys`;
  const { keys } = await request(url + "?all=true");
  check(objects(keys));
  const existing: JsonObject[] = [];
  for (const entry of keys) {
    check(validId(entry.id));
    if (entry.keyType && entry.keyType !== "federated") continue;
    const key =
      entry.keyType === undefined ||
      entry.issuer === undefined ||
      entry.customClaimRules === undefined
        ? await request(url + "/" + entry.id)
        : entry;
    check(key.id === entry.id && typeof key.keyType === "string");
    if (
      key.keyType === "federated" &&
      (key.description === name ||
        (key.issuer === issuer &&
          (key.subject === subject ||
            (object(key.customClaimRules) && key.customClaimRules.app_id === app.appId))))
    )
      existing.push(key);
  }
  const body = {
    keyType: "federated",
    description: name,
    scopes: ["auth_keys"],
    tags: [target.tag],
    issuer,
    subject,
    customClaimRules: claims,
  };
  const clientId = await ensure(
    request,
    url,
    body,
    existing,
    (r) =>
      r.keyType === "federated" &&
      r.invalid !== true &&
      validId(r.id) &&
      !r.id.startsWith("tskey-") &&
      r.issuer === issuer &&
      r.subject === subject &&
      r.audience === "api.tailscale.com/" + r.id &&
      isDeepStrictEqual(r.scopes, body.scopes) &&
      isDeepStrictEqual(r.tags, body.tags) &&
      isDeepStrictEqual(r.customClaimRules, claims),
  );
  return { clientId, audience: "api.tailscale.com/" + clientId };
}

export const bootstrap = Effect.fn(function* (grant: Grant) {
  if (!Schema.is(Grant)(grant)) return yield* new GrantError({ message: "Invalid Fly grant" });
  const provider = grant.target.provider;
  const token = yield* Config.Redacted(adminSettings[provider]);
  const fetch = yield* FetchHttpClient.Fetch;
  return yield* Effect.tryPromise({
    try: (signal) =>
      provision(grant, async (url, body) => {
        const options = { proxy: false, verbose: false } as const;
        const response = await fetch(url, {
          ...options,
          signal,
          redirect: "error",
          credentials: "omit",
          method: body ? "POST" : "GET",
          headers: {
            authorization: "Bearer " + Redacted.value(token),
            ...(provider === "anthropic" ? { "anthropic-version": "2026-10-21" } : {}),
            ...(body ? { "content-type": "application/json" } : {}),
          },
          body: body && JSON.stringify(body),
        });
        if (!response.ok) {
          await response.body?.cancel();
          throw new GrantError({
            message: `${provider} grant request failed (HTTP ${response.status})`,
          });
        }
        const value: unknown = await response.json();
        check(object(value));
        return value;
      }),
    catch: (cause) =>
      cause instanceof GrantError ? cause : new GrantError({ message: "Grant request failed" }),
  }).pipe(Effect.timeout("30 seconds"));
});
