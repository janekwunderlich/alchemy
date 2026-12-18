import { isDeepStrictEqual } from "node:util";
import { isResolved } from "alchemy/Diff";
import * as Provider from "alchemy/Provider";
import { Resource } from "alchemy/Resource";
import * as Effect from "effect/Effect";
import { type Grant, targetOf } from "./internal/identity/config.ts";
import { type GrantState, read, reconcile, revoke } from "./internal/identity/grant.ts";
import type { Providers } from "./Providers.ts";

export { Grant as WorkloadIdentityGrantProps } from "./internal/identity/config.ts";
export { GrantError as WorkloadIdentityGrantError } from "./internal/identity/api.ts";

export type WorkloadIdentityGrant = Resource<
  "Fly.WorkloadIdentityGrant",
  Grant,
  GrantState,
  never,
  Providers
>;

/**
 * Authorize one Fly app to exchange its Machine identity for access to
 * OpenAI, Anthropic or Tailscale. The deployment needs only the selected
 * provider's admin credential. The app receives public settings in `access`.
 *
 * An exact external grant stays read-only. Removing this resource revokes
 * only a grant it created, after checking its ID and ownership marker.
 *
 * @example
 * ```typescript
 * const grant = yield* Fly.WorkloadIdentityGrant("Tailnet", {
 *   app: { org: "example", orgId: "456", name: "example-api", appId: "123" },
 *   target: { provider: "tailscale", tailnet: "example.com", tag: "tag:reader" },
 * });
 * ```
 */
export const WorkloadIdentityGrant = Resource<WorkloadIdentityGrant>("Fly.WorkloadIdentityGrant");

export const WorkloadIdentityGrantProvider = () =>
  Provider.succeed(WorkloadIdentityGrant, {
    nuke: { skip: true },
    read: ({ olds, instanceId, output }) => read(olds, instanceId, output),
    diff: Effect.fn(function* ({ olds, news, instanceId, output }) {
      if (!isResolved(news)) return;
      if (!isDeepStrictEqual(targetOf(olds), targetOf(news))) return { action: "replace" as const };
      const live = yield* read(news, instanceId, output);
      if (!live?.inSync || !isDeepStrictEqual(live, output)) return { action: "update" as const };
    }),
    reconcile: ({ news, instanceId, output }) => reconcile(news, instanceId, output),
    delete: ({ olds, instanceId, output }) => revoke(olds, instanceId, output),
  });
