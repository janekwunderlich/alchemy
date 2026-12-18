import { isDeepStrictEqual } from "node:util";
import * as Effect from "effect/Effect";
import {
  invalid,
  type FlyIdentity,
  type GrantApi,
  owner,
  listRules,
  object,
  type Request,
} from "./api.ts";
import type { Grant } from "./config.ts";

export const anthropic = Effect.fn(function* (
  target: Extract<Grant["target"], { provider: "anthropic" }>,
  { issuer, claims, subject, name }: FlyIdentity,
  request: Request,
) {
  const { organizationId, issuerId, serviceAccountId, workspaceId, audience } = target;
  const org = "https://api.anthropic.com/v1/organizations";
  const provider = yield* request(`${org}/federation_issuers/${issuerId}`);
  const trusted =
    provider.id === issuerId &&
    provider.issuer_url === issuer &&
    provider.archived_at === null &&
    object(provider.jwks) &&
    provider.jwks.type === "discovery" &&
    provider.jwks.ca_cert_pem == null &&
    (provider.jwks.discovery_base == null || provider.jwks.discovery_base === issuer);
  if (!trusted) return yield* invalid("Expected an active Anthropic issuer using Fly discovery");
  const url = org + "/federation_rules";
  const policy = {
    match: { audience, claims, subject_prefix: subject },
    oauth_scope: "workspace:inference",
  };
  return {
    list: () =>
      listRules(request, url + "?issuer_id=" + issuerId, "anthropic").pipe(
        Effect.map((rules) => rules.filter((rule) => rule.archived_at == null)),
      ),
    related: (rule) =>
      object(rule.target) &&
      rule.target.service_account_id === serviceAccountId &&
      object(rule.match) &&
      rule.match.audience === audience &&
      (rule.match.subject_prefix === subject ||
        (object(rule.match.claims) && rule.match.claims.app_id === claims.app_id)),
    owner: (rule) => owner(rule.name, name),
    inScope: (rule) =>
      rule.issuer_id === issuerId &&
      rule.archived_at === null &&
      object(rule.target) &&
      rule.target.type === "service_account" &&
      rule.target.service_account_id === serviceAccountId,
    matches(rule) {
      // Older rules have an empty workspace_ids array and one workspace_id.
      const workspaces =
        rule.workspace_ids == null || isDeepStrictEqual(rule.workspace_ids, [])
          ? [rule.workspace_id]
          : rule.workspace_ids;
      if (rule.applies_to_all_workspaces !== false || !isDeepStrictEqual(workspaces, [workspaceId]))
        return Effect.fail(
          invalid(
            "Grant differs from the requested workspace. Inspect the rule before continuing.",
          ),
        );
      return Effect.succeed(
        rule.oauth_scope === policy.oauth_scope &&
          object(rule.match) &&
          rule.match.audience === audience &&
          rule.match.subject_prefix === subject &&
          rule.match.condition == null &&
          isDeepStrictEqual(rule.match.claims, claims),
      );
    },
    create: () =>
      request(url, "POST", {
        name,
        issuer_id: issuerId,
        workspace_id: workspaceId,
        applies_to_all_workspaces: false,
        target: { type: "service_account", service_account_id: serviceAccountId },
        ...policy,
      }),
    update: (id) => request(url + "/" + id, "POST", policy),
    revoke: Effect.fn(function* (id: string) {
      const rule = yield* request(url + "/" + id + "/archive", "POST");
      if (rule.id !== id || typeof rule.archived_at !== "string" || !rule.archived_at)
        return yield* invalid("Anthropic did not confirm rule archival");
    }),
    access: (federationRuleId) => ({
      workloadIdentity: {
        organizationId,
        serviceAccountId,
        workspaceId,
        audience,
        federationRuleId,
      },
    }),
  } satisfies GrantApi;
});
