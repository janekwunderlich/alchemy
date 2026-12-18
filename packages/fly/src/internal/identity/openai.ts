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

export const openai = Effect.fn(function* (
  target: Extract<Grant["target"], { provider: "openai" }>,
  { issuer, claims, name }: FlyIdentity,
  request: Request,
) {
  const { identityProviderId, projectId, serviceAccountId, audience, scope } = target;
  const providerUrl = `https://api.openai.com/v1/organization/workload_identity_providers/${identityProviderId}`;
  const provider = yield* request(providerUrl);
  const trusted =
    provider.id === identityProviderId &&
    provider.issuer === issuer &&
    provider.enabled === true &&
    provider.audience === audience &&
    object(provider.verification) &&
    provider.verification.type === "discovery" &&
    (provider.verification.discovery_url == null ||
      provider.verification.discovery_url === issuer + "/.well-known/openid-configuration");
  if (!trusted)
    return yield* invalid("Expected an enabled OpenAI provider with this Fly issuer and audience");
  const url = providerUrl + "/federation_rules";
  const policy = {
    attribute_matchers: claims,
    permissions: { type: "restricted", scopes: [scope] },
  };
  return {
    list: () => listRules(request, url, "openai"),
    related: (rule) => rule.service_account_id === serviceAccountId,
    owner: (rule) => owner(rule.name, name),
    inScope: (rule) =>
      rule.workload_identity_provider_id === identityProviderId &&
      rule.service_account_id === serviceAccountId &&
      rule.project_id === projectId,
    matches(rule) {
      if (rule.enabled !== true)
        return Effect.fail(
          invalid("Grant differs from the requested policy. The OpenAI rule is disabled."),
        );
      return Effect.succeed(
        isDeepStrictEqual(rule.attribute_matchers, claims) &&
          isDeepStrictEqual(rule.permissions, policy.permissions),
      );
    },
    create: () =>
      request(url, "POST", {
        name,
        enabled: true,
        project_id: projectId,
        service_account_id: serviceAccountId,
        ...policy,
      }),
    update: (id) => request(url + "/" + id, "POST", policy),
    revoke: Effect.fn(function* (id: string) {
      const deleted = yield* request(url + "/" + id, "DELETE");
      if (deleted.id !== id || deleted.deleted !== true)
        return yield* invalid("OpenAI did not confirm rule deletion");
    }),
    access: () => ({ workloadIdentity: { identityProviderId, serviceAccountId, audience } }),
  } satisfies GrantApi;
});
