import type { BaseRuntimeContext } from "alchemy/RuntimeContext";
import { reveal } from "alchemy/Util/Redaction";
import * as Data from "effect/Data";
import * as Effect from "effect/Effect";
import * as ChildProcess from "effect/process/ChildProcess";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";
import { isClientId, Tailnet, TailscaleTag } from "./internal/Identity.ts";

export class EnrollmentError extends Data.TaggedError("Tailscale.EnrollmentError")<{
  message: string;
}> {}

export interface Enrollment {
  /** Issues a short-lived OIDC assertion for the identity's audience. */
  readonly oidcToken: NonNullable<BaseRuntimeContext["oidcToken"]>;
  /** Audience returned by Tailscale. Defaults to api.tailscale.com/<clientId>. */
  readonly audience?: string;
  /** Absolute path to the CLI, for example /app/tailscale. Defaults to tailscale on the system path. */
  readonly binary?: string;
  /** Accept DNS settings from the tailnet on first login. @default false */
  readonly acceptDns?: boolean;
  /** The public client ID of a federated identity. */
  readonly clientId: string;
  /** The tailnet's stable ID or name, checked even on an existing connection. */
  readonly tailnet: string;
  /** The single tag granted to this device. */
  readonly tag: string;
  /** Override the local tailscaled Unix socket path. */
  readonly socket?: string;
  /** Use false only for a device with persistent tailscaled state. @default true */
  readonly ephemeral?: boolean;
}

const Status = Schema.Struct({
  BackendState: Schema.String,
  HaveNodeKey: Schema.optional(Schema.Boolean),
  Self: Schema.Struct({
    Tags: Schema.String.pipe(Schema.Array, Schema.optional),
    Expired: Schema.optional(Schema.Boolean),
  }).pipe(Schema.NullOr, Schema.optional),
  CurrentTailnet: Schema.Struct({
    Name: Schema.String,
    StableID: Schema.optional(Schema.String),
  }).pipe(Schema.NullOr, Schema.optional),
}).pipe(Schema.fromJsonString);

const failed = (message: string) => new EnrollmentError({ message });

const execution = {
  env: { PATH: "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin" },
  stderr: "ignore",
  forceKillAfter: "1 second",
} as const;

const status = Effect.fn(
  function* (binary: string, flags: string[]) {
    const proc = yield* ChildProcess.make(binary, [...flags, "status", "--json", "--peers=false"], {
      ...execution,
      stdin: "ignore",
    });
    const body = yield* proc.stdout.pipe(Stream.decodeText(), Stream.mkString);
    if ((yield* proc.exitCode) !== 0) return yield* failed("Cannot read tailscaled status.");
    return yield* Schema.decodeEffect(Status)(body);
  },
  Effect.scoped,
  Effect.mapError(() => failed("Cannot read tailscaled status. Check the daemon and socket.")),
);

const settled = Effect.fn(function* (binary: string, flags: string[]) {
  while (true) {
    const state = yield* status(binary, flags);
    if (state.BackendState === "NeedsMachineAuth")
      return yield* failed("Approve this device in the Tailscale admin console.");
    if (state.BackendState !== "Starting" && state.BackendState !== "NoState") return state;
    yield* Effect.sleep("250 millis");
  }
});

const absolutePath = (path: string) => path.startsWith("/") && !path.includes("\0");

/**
 * Join a running tailscaled daemon on first boot, or verify its saved identity.
 * A stopped, expired or mismatched device needs an operator's attention.
 */
export const enroll = Effect.fn(
  function* (config: Enrollment) {
    const {
      clientId,
      tailnet,
      tag,
      socket,
      ephemeral = true,
      acceptDns = false,
      binary = "tailscale",
      audience = "api.tailscale.com/" + clientId,
    } = config;
    if (
      !isClientId(clientId) ||
      !Schema.is(Tailnet)(tailnet) ||
      !Schema.is(TailscaleTag)(tag) ||
      typeof ephemeral !== "boolean" ||
      typeof acceptDns !== "boolean" ||
      !/^\S+$/.test(audience) ||
      (config.binary !== undefined && !absolutePath(binary)) ||
      (socket !== undefined && !absolutePath(socket))
    )
      return yield* failed(
        "Expected a Tailscale federated client ID, audience, tailnet, one tag and absolute local paths.",
      );

    const flags = socket ? ["--socket=" + socket] : [];
    let current = yield* settled(binary, flags);
    if (current.BackendState === "NeedsLogin") {
      if (current.HaveNodeKey)
        return yield* failed(
          "An existing device needs reauthentication. Inspect it before enrolling again.",
        );
      const token = yield* config
        .oidcToken(audience)
        .pipe(Effect.mapError(() => failed("The host could not issue an OIDC token.")));
      const jwt = reveal(token);
      if (jwt.length > 32768 || !/^[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+$/.test(jwt))
        return yield* failed("The host returned an invalid OIDC token.");

      // Node's stdio pipe can be a socket on Linux. Tailscale reopens /dev/stdin
      // by path, so give it a POSIX pipe. No credential is an argument or env var.
      const command = ChildProcess.make(
        "/bin/sh",
        [
          "-c",
          'cat | exec "$@"',
          "enroll",
          binary,
          ...flags,
          "up",
          "--login-server=https://controlplane.tailscale.com",
          "--accept-dns=" + acceptDns,
          "--client-id=" + clientId + "?ephemeral=" + ephemeral,
          "--id-token=file:/dev/stdin",
          "--advertise-tags=" + tag,
          "--timeout=15s",
        ],
        { ...execution, stdout: "ignore", stdin: Stream.make(new TextEncoder().encode(jwt)) },
      );
      const exit = yield* Effect.scoped(Effect.flatMap(command, (proc) => proc.exitCode)).pipe(
        Effect.mapError(() => failed("Could not start Tailscale enrollment.")),
      );
      current = yield* settled(binary, flags);
      if (exit !== 0 || current.BackendState !== "Running")
        return yield* failed(
          "Tailscale enrollment failed. Check the identity, tag and approval policy.",
        );
    }
    if (current.BackendState !== "Running" || current.Self?.Expired)
      return yield* failed("Tailscale is not running. Inspect the device before enrollment.");
    const network = current.CurrentTailnet;
    if (!network || (network.StableID !== tailnet && network.Name !== tailnet))
      return yield* failed("Tailscale is connected to a different tailnet.");
    if (current.Self?.Tags?.length !== 1 || current.Self.Tags[0] !== tag)
      return yield* failed("The device does not have exactly the requested Tailscale tag.");
  },
  Effect.timeoutOrElse({
    duration: "30 seconds",
    orElse: () => Effect.fail(failed("Tailscale enrollment timed out.")),
  }),
);
