# Authorize a Fly app

This stack manages one OpenAI mapping, Anthropic rule or Tailscale enrollment identity. It reads an existing Fly app and returns the public settings a Machine needs. Keep the provider admin credential on the deployer.

[Fly tokens](https://fly.io/docs/security/openid-connect/) identify the organization, app and Machine. `Fly.appIdentity` checks for both numeric IDs so recreating an app under the same name cannot inherit access. All Machines of the app share the grant. Use separate apps for workloads with different privileges.

## Set up one target

Give the deployer read access to the app on Fly. Set `FLY_APP` to the app name. Set `GRANT_TARGET` to one JSON object like this one. Alchemy stores these public values in state.

```json
{
  "provider": "anthropic",
  "issuerId": "fdis_example",
  "organizationId": "00000000-0000-0000-0000-000000000000",
  "workspaceId": "wrkspc_example",
  "serviceAccountId": "svac_example",
  "audience": "https://api.anthropic.com",
  "tokenLifetimeSeconds": 300
}
```

For either model provider, register `https://oidc.fly.io/<org>` using OIDC discovery and choose an existing service account first. Use a separate audience for each provider. For Anthropic, install the optional `@distilled.cloud/anthropic` peer alongside `@alchemy.run/ai`. This example already includes it.

| `provider` | Other fields in `GRANT_TARGET` | Deployer credential |
| --- | --- | --- |
| [`openai`](https://developers.openai.com/api/docs/guides/workload-identity-federation) | `identityProviderId`, `projectId`, `serviceAccountId`, registered `audience` and one permitted `scope` | `OPENAI_ADMIN_KEY` with permission to manage the provider's rules |
| [`anthropic`](https://platform.claude.com/docs/en/manage-claude/wif-admin-api) | See above. Use the organization UUID. The rule grants `workspace:inference` in one workspace. `tokenLifetimeSeconds` is optional. | `ANTHROPIC_ORG_ADMIN_TOKEN` from an OAuth session with `org:admin` |
| [`tailscale`](https://tailscale.com/docs/features/workload-identity-federation) | `tailnet` (ID or name) and one `tag`, such as `tag:reader` | `TAILSCALE_API_KEY` authorized to manage federated identities for that tag |

Run these commands from the example directory. Use a separate stage per app and target, keep the local state and run one deployment at a time.

```sh
pnpm exec alchemy plan --stage example-api-anthropic
pnpm exec alchemy deploy --stage example-api-anthropic
```

For OpenAI or Anthropic, give the application the `workloadIdentity` output. For Tailscale, pass `clientId`, `audience`, `tailnet` and `tag` as `TS_CLIENT_ID`, `TS_AUDIENCE`, `TS_TAILNET` and `TS_TAG`.

## Join Tailscale on startup

Run [enroll.ts](./enroll.ts) after starting `tailscaled`. The launcher needs access to both the daemon socket and Fly's `/.fly/api`. The image needs a POSIX shell, `cat` and a Tailscale CLI with workload identity support. For a CLI outside the system path, pass its absolute path as `binary`.

`enroll` verifies the connected tailnet and tag before reusing saved state. A fresh device requests one host token and passes it to the CLI through stdin. Device approval follows your tailnet policy. To accept tailnet DNS, pass `acceptDns: true`. For a persistent device, mount the daemon state on a volume and pass `ephemeral: false`.

## Reuse or revoke access

The example creates a managed rule. To reference one you already manage elsewhere, use the resource's read-only `.lookup` with the same properties plus its `federationRuleId` or `clientId`. Alchemy checks the policy and leaves that rule alone on destroy.

Run `pnpm exec alchemy drift --stage example-api-anthropic` to check for changes. Repair can restore access you removed at the provider. To revoke permanently, remove the declaration and deploy, or destroy the example stage.

```sh
pnpm exec alchemy destroy --stage example-api-anthropic
```

Destroy verifies the saved ID and managed name, then deletes the OpenAI mapping, archives the Anthropic rule or revokes the Tailscale client. The issuer, service account and Fly app remain. Issued tokens can stay valid until expiry. **Enrolled devices keep tailnet access.** Remove them separately if their access should end.
