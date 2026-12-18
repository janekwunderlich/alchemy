import { flyOidcToken } from "./internal/Oidc.ts";
import { enroll, type TailscaleEnrollment } from "./internal/Tailscale.ts";

export { type TailscaleEnrollment, TailscaleEnrollmentError } from "./internal/Tailscale.ts";

/**
 * Join a running tailscaled on a Fly Machine using the Machine's OIDC identity.
 * An existing connection must match the requested tailnet and single tag.
 * New devices are ephemeral by default and respect device approval.
 *
 * This runs at Machine startup, with access to both local sockets. Run it
 * before starting the app, outside the deployment stack.
 *
 * @example
 * ```typescript
 * yield* Fly.enrollTailscale({
 *   clientId: "public-client-id",
 *   tailnet: "example.com",
 *   tag: "tag:reader",
 * });
 * ```
 */
export const enrollTailscale = (input: TailscaleEnrollment) =>
  enroll(input, flyOidcToken, "tailscale");
