# Authorize one Fly app

This is a separate deployment stack. It can create an OpenAI mapping, an Anthropic federation rule or a Tailscale federated identity. Only the operator running the stack needs administrative access. The output contains public settings for the selected app. It never creates a service account, an API key or a Machine.

[Fly signs each token](https://fly.io/docs/security/openid-connect/) on behalf of a Machine. The rule checks the organization's issuer and exact `org_id`, `app_id` and `app_name` claims. Machine replacements keep working. All Machines in the same app share this trust boundary. Give workloads with different privileges separate Fly apps.

## Choose one target

Set `FLY_GRANT` to a JSON object with `app` and `target`. Use the string values Fly puts in the identity claims. The app name goes in `name`, the organization slug in `org`. Keep credentials out of this input because Alchemy stores it.

```json
{
  "app": {
    "org": "example",
    "orgId": "456",
    "name": "example-api",
    "appId": "123"
  },
  "target": {
    "provider": "anthropic",
    "issuerId": "fdis_example",
    "organizationId": "00000000-0000-0000-0000-000000000000",
    "workspaceId": "wrkspc_example",
    "serviceAccountId": "svac_example",
    "audience": "https://api.anthropic.com"
  }
}
```

For the model providers, first register `https://oidc.fly.io/<org>` using standard OIDC discovery and choose an existing service account. Use separate audiences for separate providers. The stack checks the issuer and leaves its lifecycle with the organization.

| Target | Fields in `target` besides `provider` | Credential for this deployment only |
| --- | --- | --- |
| [`openai`](https://developers.openai.com/api/docs/guides/workload-identity-federation) | `identityProviderId`, `projectId`, `serviceAccountId`, matching `audience`, one permitted inference `scope` | `OPENAI_ADMIN_KEY` with access to the provider and its federation rules |
| [`anthropic`](https://platform.claude.com/docs/en/api/http/organization/federation/rules/create) | See the example above. Use the organization UUID. Grants `workspace:inference` for one workspace. | `ANTHROPIC_ORG_ADMIN_TOKEN` from an OAuth session with `org:admin`. Anthropic rejects Admin API keys here. |
| [`tailscale`](https://tailscale.com/docs/features/workload-identity-federation) | `tailnet` (explicit DNS name) and one ACL `tag`, such as `tag:reader`. Grants only `auth_keys`. | `TAILSCALE_API_TOKEN` authorized to list and inspect keys and create the federated identity with that tag |

## Run the stack

Use a separate stage per app and target. Plan with the public settings, then supply the selected credential through the deployer's secret store for the deploy command.

```sh
pnpm exec alchemy plan --stage example-api-anthropic
pnpm exec alchemy deploy --stage example-api-anthropic
```

For OpenAI and Anthropic, the returned `workloadIdentity` contains the public IDs and audience your application needs to exchange a Fly token for model access. For Tailscale, pass the client ID and generated audience to the host's enrollment process. The host still needs to mint a Fly token for that audience and pass it to Tailscale. This example does not install or start a VPN daemon.

This is a bootstrap [Action](../../packages/alchemy/src/Action.ts). On execution it looks for the existing grant before writing, refuses conflicting or ambiguous matches and checks the creation response. Serialize deployments for each app and target. If a create response is lost, let the provider's inventory settle before retrying. An unchanged deployment skips the Action. Use `--force` to recheck it. Removing the Action or destroying the stack leaves the grant in place. Review and revoke obsolete grants at the provider.

Run `bun test` here for offline examples. The tests use simulated provider responses.
