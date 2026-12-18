import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as Fly from "@alchemy.run/fly";
import { flyOidcToken, requestOidcToken } from "@alchemy.run/fly/internal/Oidc";
import { oidcToken } from "@alchemy.run/fly/Oidc";
import { describe, expect, test } from "@alchemy.run/test";
import * as Effect from "effect/Effect";
import * as Redacted from "effect/Redacted";

const machine = (fetch: (req: Request) => Response | Promise<Response>) =>
  Effect.acquireRelease(
    Effect.sync(() => {
      const dir = mkdtempSync(join(tmpdir(), "fly-oidc-"));
      const unix = join(dir, "api");
      const server = Bun.serve({ unix, fetch });
      return { dir, unix, server };
    }),
    ({ dir, server }) =>
      Effect.promise(async () => {
        await server.stop(true);
        rmSync(dir, { recursive: true, force: true });
      }),
  );

describe("Fly Machine identity", { tags: ["unit", "provider:fly"] }, () => {
  test.effect("standalone and hosted code use the same issuer", () =>
    Effect.sync(() => {
      expect(oidcToken).toBe(flyOidcToken);
      expect(Fly.oidcToken).toBe(oidcToken);
    }),
  );

  test.effect("asks the Machine for the exact audience and returns a redacted token", () =>
    Effect.gen(function* () {
      const seen: unknown[] = [];
      const { unix } = yield* machine(async (request) => {
        seen.push([request.method, new URL(request.url).pathname, await request.json()]);
        return new Response("header.payload.signature\n");
      });
      const token = yield* requestOidcToken(unix, "https://example.com");
      expect(seen).toEqual([["POST", "/v1/tokens/oidc", { aud: "https://example.com" }]]);
      expect(Redacted.value(token)).toBe("header.payload.signature");
      expect(String(token)).not.toContain("payload");
    }).pipe(Effect.scoped),
  );

  test.effect("a refused or empty reply cannot expose the response body", () =>
    Effect.gen(function* () {
      const replies = [new Response("private diagnostic", { status: 403 }), new Response(" ")];
      const { unix } = yield* machine(() => replies.shift() ?? new Response());
      for (const status of [403, 200]) {
        const failure = yield* Effect.flip(requestOidcToken(unix, "a"));
        expect(failure._tag).toBe("OidcTokenError");
        expect(failure.message).toContain(String(status));
        expect(failure.message).not.toContain("private diagnostic");
      }
    }).pipe(Effect.scoped),
  );
});
