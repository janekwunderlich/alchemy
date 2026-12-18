import { oidcToken } from "@alchemy.run/fly/Oidc";
import { enroll } from "@alchemy.run/tailscale/Enroll";
import { NodeRuntime, NodeServices } from "@effect/platform-node";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";

Effect.gen(function* () {
  yield* enroll({
    oidcToken,
    audience: yield* Config.String("TS_AUDIENCE"),
    clientId: yield* Config.String("TS_CLIENT_ID"),
    tailnet: yield* Config.String("TS_TAILNET"),
    tag: yield* Config.String("TS_TAG"),
  });
}).pipe(Effect.provide(NodeServices.layer), NodeRuntime.runMain);
