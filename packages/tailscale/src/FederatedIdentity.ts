import { isDeepStrictEqual } from "node:util";
import * as Tailscale from "@distilled.cloud/tailscale";
import { isResolved } from "alchemy/Diff";
import * as Provider from "alchemy/Provider";
import { Resource } from "alchemy/Resource";
import * as Config from "effect/Config";
import * as Data from "effect/Data";
import * as Effect from "effect/Effect";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import { isClientId, Tailnet, TailscaleTag } from "./internal/Identity.ts";

export class Providers extends Provider.ProviderCollection<Providers>()("Tailscale") {}

export interface FederatedIdentityProps {
  /** Tailnet ID or name. Use a specific tailnet, even when the credential has a default. */
  tailnet: string;
  /** The one tag this identity may request at enrollment, e.g. tag:reader. */
  tag: string;
  /** Restrict enrollment to one workload and its required OIDC claims. */
  identity: {
    /** HTTPS issuer URL. */
    issuer: string;
    /** The subject or subject pattern supplied by the host. */
    subject: string;
    /** Exact claim values that must also match. */
    claims: Record<string, string>;
  };
}

export type FederatedIdentity = Resource<
  "Tailscale.FederatedIdentity",
  FederatedIdentityProps,
  {
    /** Public ID of the federated client. */
    clientId: string;
    /** Audience to request when issuing a host token. */
    audience: string;
    /** Whether the current identity still grants exactly the requested access. */
    inSync: boolean;
  },
  never,
  Providers,
  FederatedIdentityProps & { clientId: string }
>;

/**
 * Allow a workload to enroll devices with a single tag. Removing the resource
 * revokes future enrollment. Already enrolled devices keep their access until
 * they expire or an administrator removes them.
 *
 * ### Enroll a Fly App
 *
 * **Example:** Match one app across Machine replacements
 * ```typescript
 * const client = yield* Tailscale.FederatedIdentity("Reader", {
 *   tailnet: "example.com",
 *   tag: "tag:reader",
 *   identity: Fly.appIdentity(app),
 * });
 * ```
 *
 * @resource
 * @product Federated Identity
 */
export const FederatedIdentity = Resource<FederatedIdentity>("Tailscale.FederatedIdentity");

export class FederatedIdentityError extends Data.TaggedError("Tailscale.FederatedIdentityError")<{
  message: string;
}> {}
const invalid = (message: string) => new FederatedIdentityError({ message });

const withClient = <A, E extends Provider.ProviderError>(
  action: Effect.Effect<A, E, Tailscale.TailscaleOpContext>,
) =>
  Effect.gen(function* () {
    const apiKey = yield* Config.Redacted("TAILSCALE_API_KEY");
    if (!Redacted.value(apiKey).trim()) return yield* invalid("TAILSCALE_API_KEY is empty.");
    return yield* action.pipe(
      Tailscale.Retry.none,
      Effect.provide([Tailscale.fromApiKey({ apiKey }), FetchHttpClient.layer]),
      Effect.provideService(FetchHttpClient.RequestInit, { redirect: "error" }),
      Effect.timeout("30 seconds"),
      Effect.mapError((e) =>
        invalid(
          e._tag +
            ": " +
            (e.message ?? "Tailscale request failed")
              .replaceAll(Redacted.value(apiKey), "[redacted]")
              .slice(0, 300),
        ),
      ),
    );
  });

const policy = ({ tailnet, tag, identity }: FederatedIdentityProps, instanceId: string) => ({
  tailnet,
  keyType: "federated",
  description: "alchemy-" + instanceId,
  scopes: ["auth_keys"],
  tags: [tag],
  issuer: identity.issuer,
  subject: identity.subject,
  customClaimRules: identity.claims,
});
type Policy = ReturnType<typeof policy>;

const check = (p: Policy) =>
  Schema.is(Tailnet)(p.tailnet) &&
  Schema.is(TailscaleTag)(p.tags[0]) &&
  p.issuer.startsWith("https://") &&
  p.subject &&
  p.subject !== "*" &&
  Object.keys(p.customClaimRules).length > 0
    ? Effect.void
    : Effect.fail(
        invalid("Specify a tailnet, a single tag, an HTTPS issuer, a scoped subject and claims."),
      );

const attributes = Effect.fn(function* (p: Policy, key: Tailscale.Key) {
  if (
    !isClientId(key.id) ||
    !key.audience ||
    key.keyType !== "federated" ||
    key.invalid ||
    key.revoked
  )
    return yield* invalid("Expected an active federated client with a public ID and audience.");
  return {
    clientId: key.id,
    audience: key.audience,
    inSync:
      key.issuer === p.issuer &&
      key.subject === p.subject &&
      isDeepStrictEqual(key.tags, p.tags) &&
      isDeepStrictEqual(key.scopes, p.scopes) &&
      isDeepStrictEqual(key.customClaimRules, p.customClaimRules),
  };
});

const get = Effect.fn(function* (tailnet: string, keyId: string) {
  if (!isClientId(keyId)) return yield* invalid("Expected a public Tailscale client ID.");
  const key = yield* Tailscale.getKey({ tailnet, keyId }).pipe(
    Effect.catchTag("NotFound", () => Effect.succeed(undefined)),
  );
  if (key && key.id !== keyId) return yield* invalid("Tailscale returned a different client ID.");
  return key?.invalid || key?.revoked ? undefined : key;
});

// List responses can omit descriptions. Resolve those entries before
// assuming an interrupted create did not reach Tailscale.
const byDescription = Effect.fn(function* (p: Policy) {
  const { keys } = yield* Tailscale.listTailnetKeys({ tailnet: p.tailnet, all: true });
  if (!keys) return yield* invalid("Tailscale omitted the key list.");
  let match: Tailscale.Key | undefined;
  for (const entry of keys) {
    if (entry.invalid || entry.revoked || (entry.keyType && entry.keyType !== "federated"))
      continue;
    if (entry.description !== undefined && entry.description !== p.description) continue;
    if (!entry.id) return yield* invalid("Tailscale omitted the client ID.");
    const key = yield* get(p.tailnet, entry.id);
    if (key?.description !== p.description) continue;
    if (match) return yield* invalid("Several clients have this identity's description.");
    match = key;
  }
  return match;
});

const find = Effect.fn(function* (p: Policy, clientId?: string) {
  yield* check(p);
  const key = clientId === undefined ? yield* byDescription(p) : yield* get(p.tailnet, clientId);
  if (!key) return;
  if (key.keyType !== "federated" || key.description !== p.description)
    return yield* invalid(
      "Tailscale identity ownership changed. Check the client before continuing.",
    );
  return yield* attributes(p, key);
});

const revoke = (tailnet: string, keyId: string) =>
  Tailscale.deleteKey({ tailnet, keyId }).pipe(
    Effect.catchTag("NotFound", () => Effect.void),
    Effect.asVoid,
  );

export const FederatedIdentityProvider = () =>
  Provider.succeed(FederatedIdentity, {
    nuke: { skip: true },
    lookup: Effect.fn(function* (props) {
      const p = policy(props, "lookup");
      yield* check(p);
      const key = yield* get(props.tailnet, props.clientId);
      if (!key) return;
      const observed = yield* attributes(p, key);
      if (!observed.inSync)
        return yield* invalid(
          "The existing identity does not match the requested workload and tag.",
        );
      return observed;
    }, withClient),
    read: ({ olds, instanceId, output }) =>
      withClient(find(policy(olds, instanceId), output?.clientId)),
    diff: Effect.fn(function* ({ olds, news }) {
      if (isResolved(news) && olds.tailnet !== news.tailnet) return { action: "replace" as const };
    }),
    reconcile: Effect.fn(function* ({ news, instanceId, output }) {
      const p = policy(news, instanceId);
      const live = yield* find(p, output?.clientId);
      if (live?.inSync) return live;
      const written = live
        ? yield* Tailscale.setKey({ ...p, keyId: live.clientId, audience: live.audience })
        : yield* Tailscale.createKey(p);
      const id = written.id;
      if (!isClientId(id) || (live && id !== live.clientId))
        return yield* invalid("Tailscale did not confirm the client ID.");
      const key =
        written.description && written.audience && written.keyType
          ? written
          : yield* get(p.tailnet, id);
      if (key?.description !== p.description || key.keyType !== "federated")
        return yield* invalid("Tailscale did not confirm the managed identity.");
      return yield* attributes(p, key).pipe(
        Effect.filterOrFail(
          (a) => a.inSync,
          () => invalid("Tailscale returned unexpected enrollment permissions."),
        ),
        Effect.tapError(() => (live ? Effect.void : revoke(p.tailnet, id))),
      );
    }, withClient),
    delete: Effect.fn(function* ({ olds, instanceId, output }) {
      const current = yield* find(policy(olds, instanceId), output.clientId);
      if (current) yield* revoke(olds.tailnet, current.clientId);
    }, withClient),
  });

/** Register the provider that manages federated enrollment with TAILSCALE_API_KEY. */
export const providers = () =>
  Layer.effect(Providers, Provider.collection([FederatedIdentity])).pipe(
    Layer.provide(FederatedIdentityProvider()),
  );
