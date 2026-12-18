import { isDeepStrictEqual } from "node:util";
import type { AnthropicOpContext } from "@distilled.cloud/anthropic";
import * as Credentials from "@distilled.cloud/anthropic/Credentials";
import * as Anthropic from "@distilled.cloud/anthropic/organizations";
import * as Retry from "@distilled.cloud/anthropic/Retry";
import { isResolved } from "alchemy/Diff";
import * as Provider from "alchemy/Provider";
import { Resource } from "alchemy/Resource";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import { invalid, ruleOperations, validId, withAdmin } from "../internal/Federation.ts";

export class Providers extends Provider.ProviderCollection<Providers>()("Anthropic") {}

export interface FederationRuleProps {
  /** ID of the federation issuer registered in the Claude Console (fdis_…). */
  issuerId: string;
  /** Service account that runs inference (svac_…). */
  serviceAccountId: string;
  /** The single workspace to which this rule grants access (wrkspc_…). */
  workspaceId: string;
  /** Expected audience of the host token. */
  audience: string;
  /** Upper bound on issued token lifetime, in seconds (60–86400). @default 3600 */
  tokenLifetimeSeconds?: number;
  /** Host identity that must match the incoming token. */
  identity: {
    /** Exact HTTPS issuer URL. */
    issuer: string;
    /** Exact subject or a prefix ending in *. */
    subject: string;
    /** Required claim values. */
    claims: Record<string, string>;
  };
}

export type FederationRule = Resource<
  "Anthropic.FederationRule",
  FederationRuleProps,
  {
    /** Rule ID to pass to the Anthropic token exchange. */
    federationRuleId: string;
    /** Whether the observed rule still grants exactly the requested access. */
    inSync: boolean;
  },
  never,
  Providers,
  FederationRuleProps & { federationRuleId: string }
>;

/**
 * Allow one workload to use an existing service account for inference in one
 * workspace. Destroy archives the rule. Previously issued tokens can remain
 * valid until they expire.
 *
 * ### Grant a Fly App access to a workspace
 *
 * **Example:** Match one app across Machine replacements
 * ```typescript
 * const rule = yield* Anthropic.FederationRule("Inference", {
 *   issuerId: "fdis_example",
 *   workspaceId: "wrkspc_example",
 *   serviceAccountId: "svac_example",
 *   audience: "https://api.anthropic.com",
 *   identity: Fly.appIdentity(app),
 * });
 * ```
 *
 * @resource
 * @product Federation Rule
 */
export const FederationRule = Resource<FederationRule>("Anthropic.FederationRule");

// Distilled normally sets x-api-key. The federation endpoints require an
// org:admin bearer instead, which withAdmin installs on this client only.
const admin = <A, E extends Provider.ProviderError>(
  action: Effect.Effect<A, E, AnthropicOpContext>,
) =>
  withAdmin(
    "ANTHROPIC_ORG_ADMIN_TOKEN",
    action.pipe(Retry.none, Effect.provide(Credentials.credentials({ apiKey: Redacted.make("") }))),
  );

const verifyIssuer = Effect.fn(function* (props: FederationRuleProps) {
  const { identity, issuerId, workspaceId, serviceAccountId, tokenLifetimeSeconds = 3600 } = props;
  if (
    ![issuerId, workspaceId, serviceAccountId].every(validId) ||
    !identity.issuer.startsWith("https://") ||
    !identity.subject ||
    identity.subject === "*" ||
    !props.audience ||
    !Object.keys(identity.claims).length
  )
    return yield* invalid(
      "Specify the Anthropic issuer, service account, workspace and a scoped workload identity.",
    );
  if (
    !Number.isInteger(tokenLifetimeSeconds) ||
    tokenLifetimeSeconds < 60 ||
    tokenLifetimeSeconds > 86400
  )
    return yield* invalid("Anthropic token lifetime must be between 60 and 86400 seconds.");
  const issuer = yield* Anthropic.getFederationIssuer({ federation_issuer_id: issuerId });
  const { jwks } = issuer;
  if (
    issuer.id !== issuerId ||
    issuer.archived_at !== null ||
    issuer.issuer_url !== identity.issuer ||
    jwks.type !== "discovery" ||
    "keys" in jwks ||
    "url" in jwks ||
    jwks.ca_cert_pem != null ||
    (jwks.discovery_base != null && jwks.discovery_base !== identity.issuer)
  )
    return yield* invalid(
      "Expected an active Anthropic issuer using the host’s own discovery document.",
    );
});

const policy = ({ identity, audience, tokenLifetimeSeconds = 3600 }: FederationRuleProps) => ({
  match: { audience, subject_prefix: identity.subject, claims: identity.claims },
  oauth_scope: "workspace:inference",
  token_lifetime_seconds: tokenLifetimeSeconds,
});

export const FederationRuleProvider = () =>
  Provider.succeed(FederationRule, {
    ...ruleOperations<FederationRuleProps, Anthropic.FederationRule, AnthropicOpContext>({
      admin,
      verifyIssuer,
      get: (_p, id) =>
        Anthropic.getFederationRule({ federation_rule_id: id }).pipe(
          Effect.map((r) => (r.archived_at ? undefined : r)),
          Effect.catchTag("NotFound", () => Effect.succeed(undefined)),
        ),
      page: (p, page) =>
        Anthropic.listFederationRules({
          issuer_id: p.issuerId,
          include_archived: false,
          page,
        }).pipe(
          Effect.map((result) => ({
            data: result.data.filter((r) => !r.archived_at),
            next: result.next_page,
          })),
        ),
      sameTarget: (p, r) =>
        r.issuer_id === p.issuerId &&
        r.target.type === "service_account" &&
        r.target.service_account_id === p.serviceAccountId,
      matches: (p, r) => {
        const expected = policy(p);
        // Older rules report only workspace_id.
        const workspaces = r.workspace_ids.length ? r.workspace_ids : [r.workspace_id];
        return (
          r.archived_at === null &&
          !r.applies_to_all_workspaces &&
          isDeepStrictEqual(workspaces, [p.workspaceId]) &&
          r.oauth_scope === expected.oauth_scope &&
          r.token_lifetime_seconds === expected.token_lifetime_seconds &&
          r.match.condition == null &&
          r.match.audience === p.audience &&
          r.match.subject_prefix === p.identity.subject &&
          isDeepStrictEqual(r.match.claims, p.identity.claims)
        );
      },
      write: (p, name, live) => {
        const access = {
          ...policy(p),
          workspace_id: p.workspaceId,
          applies_to_all_workspaces: false,
        };
        return live
          ? Anthropic.updateFederationRule({ federation_rule_id: live.id, ...access })
          : Anthropic.createFederationRule({
              name,
              issuer_id: p.issuerId,
              target: { type: "service_account", service_account_id: p.serviceAccountId },
              ...access,
            });
      },
      revoke: Effect.fn(function* (_p: FederationRuleProps, id: string) {
        const result = yield* Anthropic.archiveFederationRule({ federation_rule_id: id }).pipe(
          Effect.catchTag("NotFound", () => Effect.succeed(undefined)),
        );
        if (result && (result.id !== id || !result.archived_at))
          return yield* invalid("Anthropic did not confirm archival.");
      }),
    }),
    diff: Effect.fn(function* ({ olds, news }) {
      if (
        isResolved(news) &&
        (olds.issuerId !== news.issuerId ||
          olds.serviceAccountId !== news.serviceAccountId ||
          olds.workspaceId !== news.workspaceId)
      )
        return { action: "replace" as const };
    }),
  });

/** Register the provider that manages rules with ANTHROPIC_ORG_ADMIN_TOKEN. */
export const providers = () =>
  Layer.effect(Providers, Provider.collection([FederationRule])).pipe(
    Layer.provide(FederationRuleProvider()),
  );
