import { enroll, type Enrollment } from "@alchemy.run/tailscale/Enroll";
import { describe, expect, test } from "@alchemy.run/test";
import { BunServices } from "@effect/platform-bun";
import { OidcTokenError } from "alchemy/RuntimeContext";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Path from "effect/Path";
import * as Redacted from "effect/Redacted";

const config = { clientId: "public_id", tag: "tag:reader", tailnet: "example.com" };
const ready = {
  BackendState: "Running",
  CurrentTailnet: { Name: "example.com", StableID: "tn123" },
  Self: { Tags: [config.tag] },
};
const login = { BackendState: "NeedsLogin" };

const machine = Effect.fn(function* (before: object, after: object = ready) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const dir = yield* fs.makeTempDirectoryScoped({ prefix: "tailscale-device-" });
  const binary = path.join(dir, "tailscale");
  const calls = path.join(dir, "calls");
  yield* fs.writeFileString(calls, "");
  yield* fs.writeFileString(path.join(dir, "status"), JSON.stringify(before));
  yield* fs.writeFileString(path.join(dir, "next"), JSON.stringify(after));
  yield* fs.writeFileString(
    binary,
    `#!/bin/sh
set -eu
cd "$(dirname "$0")"
printf '%s\\n' "$*" >> calls
case "$1" in --socket=*) shift ;; esac
case "$1" in
  status) cat status ;;
  up)
    test "$(cat /dev/stdin)" = 'test.jwt.signature'
    if env | grep -q 'test.jwt.signature'; then exit 3; fi
    mv next status
    ;;
  *) exit 2 ;;
esac
`,
  );
  yield* fs.chmod(binary, 0o700);
  const audiences: string[] = [];
  const issue = (audience: string) =>
    Effect.sync(() => {
      audiences.push(audience);
      return Redacted.make("test.jwt.signature");
    });
  return {
    binary,
    audiences,
    calls: fs.readFileString(calls),
    join: (input: Omit<Enrollment, "oidcToken"> = config) =>
      enroll({ binary, ...input, oidcToken: issue }),
  };
});

describe("Tailscale device enrollment", { tags: ["unit", "provider:tailscale"] }, () => {
  test.effect(
    "a fresh device passes one assertion by stdin and verifies the resulting connection",
    () =>
      Effect.gen(function* () {
        const device = yield* machine(login);
        yield* device.join();
        yield* device.join();
        expect(device.audiences).toEqual(["api.tailscale.com/public_id"]);
        const calls = yield* device.calls;
        expect(calls.split("\n").filter((line) => line.startsWith("up "))).toEqual([
          "up --login-server=https://controlplane.tailscale.com --accept-dns=false --client-id=public_id?ephemeral=true --id-token=file:/dev/stdin --advertise-tags=tag:reader --timeout=15s",
        ]);
        expect(calls).not.toContain("test.jwt.signature");
      }).pipe(Effect.scoped, Effect.provide(BunServices.layer)),
  );

  test.effect("persistent enrollment chooses the local socket without requesting preapproval", () =>
    Effect.gen(function* () {
      const device = yield* machine(login);
      yield* device.join({
        ...config,
        socket: "/run/tailscale/test.sock",
        ephemeral: false,
        audience: "custom-aud",
        acceptDns: true,
      });
      const calls = yield* device.calls;
      expect(calls).toContain("--socket=/run/tailscale/test.sock up");
      expect(calls).toContain("--client-id=public_id?ephemeral=false ");
      expect(calls).not.toContain("preauthorized");
      expect(calls).toContain("--accept-dns=true");
      expect(device.audiences).toEqual(["custom-aud"]);
    }).pipe(Effect.scoped, Effect.provide(BunServices.layer)),
  );

  test.effect(
    "a refused or malformed host assertion fails before up without logging its contents",
    () =>
      Effect.gen(function* () {
        const device = yield* machine(login);
        const refused = yield* Effect.flip(
          enroll({
            ...config,
            binary: device.binary,
            oidcToken: () => Effect.fail(new OidcTokenError({ message: "diagnostic value" })),
          }),
        );
        expect(refused.message).toBe("The host could not issue an OIDC token.");
        const bad = yield* Effect.flip(
          enroll({
            ...config,
            binary: device.binary,
            oidcToken: () => Effect.succeed(Redacted.make("diagnostic value")),
          }),
        );
        expect(bad.message).not.toContain("diagnostic value");
        expect(yield* device.calls).not.toContain("up ");
      }).pipe(Effect.scoped, Effect.provide(BunServices.layer)),
  );

  test.effect("a ready device accepts the stable tailnet ID without authenticating", () =>
    Effect.gen(function* () {
      const device = yield* machine(ready);
      yield* device.join({ ...config, tailnet: "tn123" });
      expect(device.audiences).toEqual([]);
      expect(yield* device.calls).toBe("status --json --peers=false\n");
    }).pipe(Effect.scoped, Effect.provide(BunServices.layer)),
  );

  test.effect("a stopped, expired, pending or mismatched device never reauthenticates", () =>
    Effect.gen(function* () {
      for (const state of [
        { BackendState: "Stopped" },
        { BackendState: "NeedsMachineAuth" },
        { ...login, HaveNodeKey: true },
        { ...ready, Self: { ...ready.Self, Expired: true } },
        { ...ready, CurrentTailnet: { Name: "other.example" } },
        { ...ready, Self: { Tags: [config.tag, "tag:admin"] } },
        { ...ready, Self: null },
      ]) {
        const device = yield* machine(state);
        expect((yield* Effect.flip(device.join()))._tag).toBe("Tailscale.EnrollmentError");
        expect(device.audiences).toEqual([]);
        expect(yield* device.calls).not.toContain("up ");
      }
    }).pipe(Effect.scoped, Effect.provide(BunServices.layer)),
  );

  test.effect(
    "device approval and the resulting identity are checked even after a successful up",
    () =>
      Effect.gen(function* () {
        for (const [after, reason] of [
          [{ BackendState: "NeedsMachineAuth" }, "Approve"],
          [{ ...ready, Self: { Tags: ["tag:other"] } }, "tag"],
          [{ ...ready, CurrentTailnet: { Name: "other.example" } }, "tailnet"],
        ] as const) {
          const device = yield* machine(login, after);
          expect((yield* Effect.flip(device.join())).message).toContain(reason);
          expect(device.audiences).toHaveLength(1);
        }
      }).pipe(Effect.scoped, Effect.provide(BunServices.layer)),
  );

  test.effect("rejects credential material and client ID options before spawning the CLI", () =>
    Effect.gen(function* () {
      const device = yield* machine(login);
      for (const input of [
        { ...config, clientId: "tskey-not-a-client" },
        { ...config, clientId: "test?preauthorized=true" },
        { ...config, tag: "tag:reader,tag:admin" },
        { ...config, tailnet: "-" },
        { ...config, binary: "./bad" },
        { ...config, audience: " " },
      ]) {
        expect((yield* Effect.flip(device.join(input))).message).toContain("client ID");
      }
      expect(yield* device.calls).toBe("");
      expect(device.audiences).toEqual([]);
    }).pipe(Effect.scoped, Effect.provide(BunServices.layer)),
  );
});
