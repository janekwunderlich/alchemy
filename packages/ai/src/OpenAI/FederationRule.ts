import { isDeepStrictEqual } from "node:util";
import { isResolved } from "alchemy/Diff";
import * as Provider from "alchemy/Provider";
import { Resource } from "alchemy/Resource";
import * as Data from "effect/Data";
import * as Effect from "effect/Effect";
import * as HttpClient from "effect/http/HttpClient";
import * as Request from "effect/http/HttpClientRequest";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";
import { invalid, ruleOperations, validId, withAdmin } from "../internal/Federation.ts";

export class Providers extends Provider.ProviderCollection<Providers>()("OpenAI") {}

export interface FederationRuleProps {
  /** Registered workload identity provider ID (wip_…). */
  identityProviderId: string;
  /** The OpenAI project that owns the service account (proj_…). */
  projectId: string;
  /** Existing service account to impersonate (svc_acct_…). */
  serviceAccountId: string;
  /** Audience configured on the identity provider. */
  audience: string;
  /** One permitted scope, for example api.model.request. */
  scope: string;
  /** Restrict access to the host's issuer and exact token claims. */
  identity: {
    /** HTTPS issuer configured on the provider. */
    issuer: string;
    /** Every claim must match the host token. */
    claims: Record<string, string>;
  };
}

export type FederationRule = Resource<
  "OpenAI.FederationRule",
  FederationRuleProps,
  {
    /** ID of the service account mapping. */
    federationRuleId: string;
    /** Whether the observed rule still grants exactly the requested access. */
    inSync: boolean;
  },
  never,
  Providers,
  FederationRuleProps & { federationRuleId: string }
>;

/**
 * Bind one workload to an existing project service account with a restricted
 * scope. Removing the resource deletes just that mapping.
 *
 * ### Authorize one Fly App
 *
 * **Example:** Match one app across Machine replacements
 * ```typescript
 * const rule = yield* OpenAI.FederationRule("Inference", {
 *   identityProviderId: "wip_example",
 *   projectId: "proj_example",
 *   serviceAccountId: "svc_acct_example",
 *   audience: "example-jobs",
 *   scope: "api.model.request",
 *   identity: Fly.appIdentity(app),
 * });
 * ```
 *
 * @resource
 * @product Federation Rule
 */
export const FederationRule = Resource<FederationRule>("OpenAI.FederationRule");

const IdentityProvider = Schema.Struct({
  id: Schema.String,
  issuer: Schema.String,
  enabled: Schema.Boolean,
  audience: Schema.String,
  verification: Schema.Struct({
    type: Schema.String,
    discovery_url: Schema.String.pipe(Schema.NullOr, Schema.optional),
  }),
});
const Rule = Schema.Struct({
  id: Schema.String,
  name: Schema.NullOr(Schema.String),
  enabled: Schema.Boolean,
  workload_identity_provider_id: Schema.String,
  service_account_id: Schema.String,
  project_id: Schema.String,
  attribute_matchers: Schema.Record(
    Schema.String,
    Schema.Union([Schema.String, Schema.Boolean, Schema.Number]),
  ),
  permissions: Schema.Struct({
    type: Schema.String,
    scopes: Schema.String.pipe(Schema.Array, Schema.optional),
  }),
});
const Page = Schema.Struct({
  data: Schema.Array(Rule),
  has_more: Schema.Boolean,
  last_id: Schema.String.pipe(Schema.NullOr, Schema.optional),
});
const Deleted = Schema.Struct({ id: Schema.String, deleted: Schema.Boolean });
const ApiError = Schema.Struct({ error: Schema.Struct({ message: Schema.String }) });

const admin = <A, E extends Provider.ProviderError>(
  action: Effect.Effect<A, E, HttpClient.HttpClient>,
) => withAdmin("OPENAI_ADMIN_KEY", action);
const request = <A>(req: Request.HttpClientRequest, schema: Schema.Decoder<A>) =>
  Effect.gen(function* () {
    const response = yield* HttpClient.execute(req);
    if (response.status === 404) return yield* new Missing();
    const json = yield* response.json;
    if (response.status < 200 || response.status >= 300) {
      const detail = Schema.is(ApiError)(json)
        ? json.error.message
        : "check the provider and admin permissions";
      return yield* invalid(
        "OpenAI HTTP " +
          response.status +
          " (" +
          (response.headers["x-request-id"] ?? "no request ID") +
          "): " +
          detail,
      );
    }
    return yield* Schema.decodeEffect(schema)(json).pipe(
      Effect.mapError(() =>
        invalid("Unexpected OpenAI response for " + req.method + " " + req.url),
      ),
    );
  });
class Missing extends Data.TaggedError("OpenAI.FederationNotFound") {}

const base = (p: FederationRuleProps) =>
  "https://api.openai.com/v1/organization/workload_identity_providers/" + p.identityProviderId;
const rules = (p: FederationRuleProps) => base(p) + "/federation_rules";

const verifyIssuer = Effect.fn(function* (p: FederationRuleProps) {
  if (
    ![p.identityProviderId, p.projectId, p.serviceAccountId].every(validId) ||
    !p.identity.issuer.startsWith("https://") ||
    !p.audience ||
    !Object.keys(p.identity.claims).length ||
    !/^[A-Za-z0-9_.:-]+$/.test(p.scope)
  )
    return yield* invalid(
      "Specify the OpenAI provider, project, service account, audience, exact claims and one scope.",
    );
  const provider = yield* request(Request.get(base(p)), IdentityProvider);
  const discovery = provider.verification.discovery_url;
  if (
    !provider.enabled ||
    provider.id !== p.identityProviderId ||
    provider.audience !== p.audience ||
    provider.issuer !== p.identity.issuer ||
    provider.verification.type !== "discovery" ||
    (discovery != null && discovery !== p.identity.issuer + "/.well-known/openid-configuration")
  )
    return yield* invalid(
      "Expected an enabled OpenAI provider with the host issuer, discovery URL and audience.",
    );
});

const policy = (p: FederationRuleProps) => ({
  attribute_matchers: p.identity.claims,
  permissions: { type: "restricted", scopes: [p.scope] },
});

export const FederationRuleProvider = () =>
  Provider.succeed(FederationRule, {
    ...ruleOperations<FederationRuleProps, typeof Rule.Type, HttpClient.HttpClient>({
      admin,
      verifyIssuer,
      get: (p, id) =>
        request(Request.get(rules(p) + "/" + id), Rule).pipe(
          Effect.catchTag("OpenAI.FederationNotFound", () => Effect.succeed(undefined)),
        ),
      page: (p, after) =>
        request(Request.get(rules(p), { urlParams: after ? { after } : {} }), Page).pipe(
          Effect.map((page) => ({
            data: page.data,
            next: page.has_more ? (page.last_id ?? "") : undefined,
          })),
        ),
      sameTarget: (p, r) =>
        r.workload_identity_provider_id === p.identityProviderId &&
        r.project_id === p.projectId &&
        r.service_account_id === p.serviceAccountId,
      matches: (p, r) =>
        r.enabled &&
        isDeepStrictEqual(r.attribute_matchers, p.identity.claims) &&
        isDeepStrictEqual(r.permissions, policy(p).permissions),
      write: (p, name, live) => {
        if (live && !live.enabled)
          return Effect.fail(
            invalid("This OpenAI rule is disabled. Inspect it before granting access."),
          );
        const url = rules(p);
        const body = live
          ? policy(p)
          : {
              name,
              enabled: true,
              project_id: p.projectId,
              service_account_id: p.serviceAccountId,
              ...policy(p),
            };
        return request(
          Request.post(live ? url + "/" + live.id : url).pipe(Request.bodyJsonUnsafe(body)),
          Rule,
        );
      },
      revoke: Effect.fn(function* (p: FederationRuleProps, id: string) {
        const result = yield* request(Request.delete(rules(p) + "/" + id), Deleted).pipe(
          Effect.catchTag("OpenAI.FederationNotFound", () => Effect.succeed(undefined)),
        );
        if (result && (result.id !== id || !result.deleted))
          return yield* invalid("OpenAI did not confirm rule deletion.");
      }),
    }),
    diff: Effect.fn(function* ({ olds, news }) {
      if (
        isResolved(news) &&
        (olds.identityProviderId !== news.identityProviderId ||
          olds.projectId !== news.projectId ||
          olds.serviceAccountId !== news.serviceAccountId)
      )
        return { action: "replace" as const };
    }),
  });

/** Register the provider that manages service account mappings with OPENAI_ADMIN_KEY. */
export const providers = () =>
  Layer.effect(Providers, Provider.collection([FederationRule])).pipe(
    Layer.provide(FederationRuleProvider()),
  );
