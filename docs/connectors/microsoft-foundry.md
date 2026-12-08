# Connect Microsoft Foundry

## Connect Microsoft Foundry

The `microsoft` connector is a client for **Microsoft Foundry Agent Service** (formerly Azure AI
Foundry). It is scoped to **one Azure tenant, not one project**: you supply a tenant ID, a client ID
and a client secret, and nothing else. FlowAMP discovers downward from those credentials - the
subscriptions the service principal can see, the Foundry accounts in each of them
(`Microsoft.CognitiveServices/accounts` with `kind == AIServices`), the projects in each account, and
the agents in each project. It registers what it finds beside your AWS agents with
`system: Microsoft Foundry` and a Runtime of `Foundry Prompt Agent` (declarative config, Foundry runs
the loop) or `Foundry Hosted Agent` (your own container or zip). It is **inert until you configure
it**: a deploy with no Azure credentials calls nothing and reports the connector as not configured.

This mirrors how FlowAMP's `aws-org` connector sweeps an AWS Organization, and it is simpler: there
is no per-account role to assume, just one service principal whose Azure RBAC defines its reach.

1. **Register an application in Microsoft Entra ID.** Entra portal → **App registrations** → **New
   registration**, then add a **client secret** under *Certificates & secrets*. FlowAMP authenticates
   with the OAuth 2.0 client-credentials grant against
   `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token`. One app registration and one
   secret cover both Azure planes; only the requested token scope differs -
   `https://management.azure.com/.default` for the Azure Resource Manager enumeration
   (subscriptions, Foundry accounts, projects) and `https://ai.azure.com/.default` for reading the
   agents themselves. Keep the **tenant ID**, **client ID** and secret value.
2. **Assign `Foundry User` to that application, at the Foundry resource (account) scope.**
   Listing agents requires the data action
   `Microsoft.CognitiveServices/accounts/AIServices/agents/read`; `Foundry User`
   (`53ca6127-db72-4b80-b1b0-d745d6d5456d`) is the narrowest built-in role that carries it. Account
   scope inherits to every project, so one assignment covers all of them. Azure portal → your
   Foundry resource → **Access control (IAM)** → **Add role assignment** → `Foundry User` → your
   app registration. For an estate spanning several Foundry resources, assign at the resource
   group, subscription or management group scope instead.

   > **Allow up to 30 minutes for the assignment to take effect.** Data-plane authorization is
   > cached, so `GET /agents` can return **403** well after a correct assignment. If it persists
   > beyond that, confirm the role reached the **service principal's** object ID - a distinct value
   > from both the application (client) ID and the app registration's object ID, and the one the
   > portal does *not* show in its IAM list: `az ad sp show --id <client-id> --query id -o tsv`.

   For tighter privilege than `Foundry User` (which can also create, update and delete agents - more
   than a governance plane should hold over the agents it audits), a custom role works and is the
   better production answer. It needs `Microsoft.Authorization/roleDefinitions/write`, so an Azure
   Owner has to create it:

   ```json
   {
     "properties": {
       "roleName": "FlowAMP Agent Discovery (read-only)",
       "description": "Lists Foundry agents for governance discovery. No write access.",
       "assignableScopes": ["/subscriptions/<subscription-id>"],
       "permissions": [{
         "actions": ["Microsoft.CognitiveServices/*/read"],
         "notActions": [],
         "dataActions": ["Microsoft.CognitiveServices/accounts/AIServices/agents/read"],
         "notDataActions": []
       }]
     }
   }
   ```
3. **There is no endpoint to paste.** FlowAMP reads each Foundry account's own data-plane endpoint
   from its `properties.endpoints["AI Foundry API"]` value, then calls
   `GET <endpoint>/agents?api-version=v1` per project, following the paging cursor and filtering by
   agent `kind`. That is why the connector needs credentials only.
4. **Configure it in the FlowAMP UI**, on the **Sources** page. On the Microsoft Foundry row choose
   **Edit** (or **+ Add connector → Connect tenant**), enter the tenant ID, client ID and client
   secret, and then, in this order:

   1. **Save** - stores the configuration.
   2. **Test connection** - sweeps the tenant and reports how much of it the credentials reach
      (subscriptions, Foundry accounts, projects, agents found, and any project it was refused).
      The test runs against the *stored* configuration, so it has nothing to check until you have
      saved.
   3. **Discover** - syncs the agents into the catalog.

   The non-secret settings are stored in `AgentTable`; the client secret goes only to AWS Secrets
   Manager under `flowamp/connectors/microsoft` and is never returned by the API, which reports only
   *whether* a credential is set. After the first sync, agents refresh on the 6-hour schedule and
   whenever you trigger a sync by hand.

What Foundry agents do **not** get, and where the connector's coverage stops, is covered under
[production hardening](../production-hardening.md#production-hardening): no per-agent cost, no traffic metrics, no
Responsible-AI score, no AWS compliance evidence (FlowAMP's governance checks only), and a
discovery reach bounded by the Azure role
assignments you make outside FlowAMP.

For enforcement, a Foundry agent is identified by its Entra agent identity on a JWT gateway that trusts
your tenant (see [Enforcement](../enforcement.md#enforcement-coverage)); one with no Entra identity cannot
be gated.
