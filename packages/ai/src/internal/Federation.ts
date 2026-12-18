import type * as Provider from "alchemy/Provider";
import * as Config from "effect/Config";
import * as Data from "effect/Data";
import * as Effect from "effect/Effect";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as Redacted from "effect/Redacted";

export class FederationError extends Data.TaggedError("AI.FederationError")<{ message: string }> {}
export const invalid = (message: string) => new FederationError({ message });

export const validId = (id: string) => /^[A-Za-z0-9_-]+$/.test(id);

export const withAdmin = <A, E extends Provider.ProviderError>(
  variable: "ANTHROPIC_ORG_ADMIN_TOKEN" | "OPENAI_ADMIN_KEY",
  action: Effect.Effect<A, E, HttpClient.HttpClient>,
) =>
  Effect.gen(function* () {
    const token = yield* Config.Redacted(variable);
    if (!Redacted.value(token).trim()) return yield* invalid(variable + " is empty.");
    const client = yield* HttpClient.HttpClient;
    return yield* action.pipe(
      Effect.provideService(
        HttpClient.HttpClient,
        HttpClient.mapRequest(client, (request) =>
          request.pipe(
            HttpClientRequest.removeHeader("x-api-key"),
            HttpClientRequest.bearerToken(token),
          ),
        ),
      ),
      Effect.timeout("30 seconds"),
      Effect.mapError((e) =>
        invalid(
          e._tag +
            ": " +
            (e.message ?? "Federation request failed")
              .replaceAll(Redacted.value(token), "[redacted]")
              .slice(0, 300),
        ),
      ),
    );
  }).pipe(
    Effect.provide(FetchHttpClient.layer),
    Effect.provideService(FetchHttpClient.RequestInit, { redirect: "error" }),
  );

// The engine persists instanceId before create. Reuse only this generation's
// name on retry, even if another app targets the same service account.
const ruleName = (instanceId: string) => "alchemy-" + instanceId;

const findByName = <R extends { name?: string | null }, E, Env>(
  name: string,
  page: (
    cursor: string | undefined,
  ) => Effect.Effect<{ data: readonly R[]; next?: string | null }, E, Env>,
) =>
  Effect.gen(function* () {
    let found: R | undefined;
    const seen = new Set<string>();
    let cursor: string | undefined;
    do {
      const { data, next } = yield* page(cursor);
      for (const rule of data) {
        if (rule.name !== name) continue;
        if (found) return yield* invalid("Multiple federation rules have the same managed name.");
        found = rule;
      }
      if (next == null) break;
      if (!next || seen.has(next)) return yield* invalid("Invalid federation rule page cursor.");
      seen.add(next);
      cursor = next;
    } while (cursor);
    return found;
  });

type State = { federationRuleId: string; inSync: boolean };
type Operation<A, R> = Effect.Effect<A, Provider.ProviderError, R>;
type NamedRule = { id: string; name: string | null };

export function ruleOperations<P, Rule extends NamedRule, R>(api: {
  admin: <A>(task: Operation<A, R>) => Operation<A, never>;
  verifyIssuer: (props: P) => Operation<void, R>;
  get: (props: P, id: string) => Operation<Rule | undefined, R>;
  page: (
    props: P,
    cursor?: string,
  ) => Operation<{ data: readonly Rule[]; next?: string | null }, R>;
  sameTarget: (props: P, rule: Rule) => boolean;
  matches: (props: P, rule: Rule) => boolean;
  write: (props: P, name: string, live?: Rule) => Operation<Rule, R>;
  revoke: (props: P, id: string) => Operation<void, R>;
}) {
  type Saved = { olds: P; instanceId: string; output?: State };
  const observe = Effect.fn(function* (props: P, name: string, output?: State) {
    const rule = output
      ? yield* api.get(props, output.federationRuleId)
      : yield* findByName(name, (cursor) => api.page(props, cursor));
    if (!rule) return;
    if (
      rule.name !== name ||
      (output && output.federationRuleId !== rule.id) ||
      !validId(rule.id) ||
      !api.sameTarget(props, rule)
    )
      return yield* invalid(
        "The federation rule's owner or target changed. Inspect it before continuing.",
      );
    return rule;
  });
  return {
    nuke: { skip: true },
    lookup: Effect.fn(function* (props: P & { federationRuleId: string }) {
      yield* api.verifyIssuer(props);
      if (!validId(props.federationRuleId)) return yield* invalid("Expected a rule ID.");
      const rule = yield* api.get(props, props.federationRuleId);
      if (!rule) return;
      if (
        rule.id !== props.federationRuleId ||
        !api.sameTarget(props, rule) ||
        !api.matches(props, rule)
      )
        return yield* invalid("The existing rule differs from the requested policy.");
      return { federationRuleId: rule.id, inSync: true };
    }, api.admin),
    read: Effect.fn(function* ({ olds, instanceId, output }: Saved) {
      yield* api.verifyIssuer(olds);
      const rule = yield* observe(olds, ruleName(instanceId), output);
      if (rule) return { federationRuleId: rule.id, inSync: api.matches(olds, rule) };
    }, api.admin),
    reconcile: Effect.fn(function* ({
      news,
      instanceId,
      output,
    }: {
      news: P;
      instanceId: string;
      output?: State;
    }) {
      yield* api.verifyIssuer(news);
      const name = ruleName(instanceId);
      const live = yield* observe(news, name, output);
      if (live && api.matches(news, live)) return { federationRuleId: live.id, inSync: true };
      const rule = yield* api.write(news, name, live);
      if (!validId(rule.id) || rule.name !== name || (live && rule.id !== live.id))
        return yield* invalid("The provider did not confirm the managed rule.");
      if (!api.sameTarget(news, rule) || !api.matches(news, rule)) {
        if (!live) yield* api.revoke(news, rule.id);
        return yield* invalid(
          "The provider returned unexpected permissions. Check the rule and account.",
        );
      }
      return { federationRuleId: rule.id, inSync: true };
    }, api.admin),
    delete: Effect.fn(function* ({ olds, instanceId, output }: Saved & { output: State }) {
      const rule = yield* observe(olds, ruleName(instanceId), output);
      if (rule) yield* api.revoke(olds, rule.id);
    }, api.admin),
  };
}
