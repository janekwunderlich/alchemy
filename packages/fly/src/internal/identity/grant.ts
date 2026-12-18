import * as Effect from "effect/Effect";
import { flyOidcIssuer } from "../Oidc.ts";
import { anthropic } from "./anthropic.ts";
import { type Access, invalid, adminRequest, type GrantApi, type JsonObject } from "./api.ts";
import { type Grant, validId } from "./config.ts";
import { openai } from "./openai.ts";
import { tailscale } from "./tailscale.ts";

export interface GrantState {
  id: string;
  ownership: "stack" | "external";
  inSync: boolean;
  access: Access;
}

export function flyIdentity(app: Grant["app"], instanceId: string) {
  // Alchemy persists the generation's random ID before creation. The same marker
  // survives a lost create reply. Tailscale descriptions are limited to 50 chars.
  return {
    name: `fly-${app.name.slice(0, 12)}-${instanceId}`,
    issuer: flyOidcIssuer(app.org),
    subject: `${app.org}:${app.name}:*`,
    claims: { org_id: app.orgId, app_id: app.appId, app_name: app.name },
  };
}

const provider = Effect.fn(function* (grant: Grant, instanceId: string) {
  const request = yield* adminRequest(grant);
  const { app, target } = grant;
  // Alchemy persists the generation's random ID before creation. The same marker
  // survives a lost create reply. Tailscale descriptions are limited to 50 chars.
  const identity = {
    name: `fly-${app.name.slice(0, 12)}-${instanceId}`,
    issuer: flyOidcIssuer(app.org),
    subject: `${app.org}:${app.name}:*`,
    claims: { org_id: app.orgId, app_id: app.appId, app_name: app.name },
  };
  switch (target.provider) {
    case "openai":
      return yield* openai(target, identity, request);
    case "anthropic":
      return yield* anthropic(target, identity, request);
    case "tailscale":
      return tailscale(target, identity, request);
  }
});

const verifyIdentity = Effect.fn(function* (
  api: GrantApi,
  rule: JsonObject,
  previous?: GrantState,
) {
  if (!validId(rule.id) || !api.inScope(rule))
    return yield* invalid("Grant differs from the requested target.");
  const owner = api.owner(rule);
  if (owner === "other")
    return yield* invalid("Grant belongs to another stack. Use a separate grant.");
  if (
    previous &&
    (rule.id !== previous.id || (previous.ownership === "stack" && owner !== "stack"))
  ) {
    return yield* invalid("Grant ownership changed. Inspect the provider before continuing.");
  }
  return { id: rule.id, ownership: previous?.ownership ?? owner } as const;
});

const examine = Effect.fn(function* (api: GrantApi, rule: JsonObject, previous?: GrantState) {
  const identity = yield* verifyIdentity(api, rule, previous);
  const inSync = yield* api.matches(rule);
  return { ...identity, inSync, access: api.access(identity.id) } satisfies GrantState;
});

const observe = Effect.fn(function* (
  api: GrantApi,
  previous: GrantState | undefined,
  mode: "read" | "reconcile",
) {
  const rules = yield* api.list(previous?.id);
  // Alchemy also reads with no output to clean up an interrupted creation.
  // Only reconcile may reuse a matching grant created by someone else.
  const candidates = rules.filter((rule) => {
    if (previous) return rule.id === previous.id;
    return api.owner(rule) === "stack" || (mode === "reconcile" && api.related(rule));
  });
  if (candidates.length > 1)
    return yield* invalid("Ambiguous grant. Inspect the provider before continuing.");
  if (!candidates.length) {
    // Returning undefined for a known ID would let drift repair undo a revocation.
    if (previous)
      return yield* invalid(
        "Grant removed outside Alchemy. Destroy this stage before issuing a new grant.",
      );
    return undefined;
  }
  const found = yield* examine(api, candidates[0], previous);
  if (!previous && !found.inSync && found.ownership === "external") {
    return yield* invalid(
      "Grant differs from the requested policy. Inspect the provider before continuing.",
    );
  }
  return found;
});

export const read = Effect.fn(function* (grant: Grant, instanceId: string, previous?: GrantState) {
  const api = yield* provider(grant, instanceId);
  return yield* observe(api, previous, "read");
}, Effect.timeout("30 seconds"));

export const reconcile = Effect.fn(function* (
  grant: Grant,
  instanceId: string,
  previous?: GrantState,
) {
  const api = yield* provider(grant, instanceId);
  const found = yield* observe(api, previous, "reconcile");
  if (found?.inSync) return found;
  if (found?.ownership === "external")
    return yield* invalid("Cannot change an external grant. Update it at the provider.");
  const written = found ? yield* api.update(found.id) : yield* api.create();
  const result = yield* examine(api, written, found);
  if (result.ownership !== "stack" || !result.inSync)
    return yield* invalid("Grant differs from the requested policy.");
  return result;
}, Effect.timeout("30 seconds"));

export const revoke = Effect.fn(function* (grant: Grant, instanceId: string, previous: GrantState) {
  if (previous.ownership !== "stack") return;
  const api = yield* provider(grant, instanceId);
  // Never find a replacement by name or claims when deleting.
  const rules = yield* api.list(previous.id);
  const existing = rules.find((r) => r.id === previous.id);
  if (!existing) return;
  const owned = yield* verifyIdentity(api, existing, previous);
  yield* api.revoke(owned.id);
}, Effect.timeout("30 seconds"));
