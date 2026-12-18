import { enrollTailscale } from "@alchemy.run/fly/Tailscale";
import { NodeRuntime, NodeServices } from "@effect/platform-node";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";

Effect.gen(function* () {
  yield* enrollTailscale({
    clientId: yield* Config.String("TS_CLIENT_ID"),
    tailnet: yield* Config.String("TS_TAILNET"),
    tag: yield* Config.String("TS_TAG"),
  });
}).pipe(Effect.provide(NodeServices.layer), NodeRuntime.runMain);
