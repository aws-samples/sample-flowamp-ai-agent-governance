// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
import * as cdk from "aws-cdk-lib";
import * as s3 from "aws-cdk-lib/aws-s3";
import * as s3deploy from "aws-cdk-lib/aws-s3-deployment";
import * as cloudfront from "aws-cdk-lib/aws-cloudfront";
import * as origins from "aws-cdk-lib/aws-cloudfront-origins";
import * as dynamodb from "aws-cdk-lib/aws-dynamodb";
import * as lambda from "aws-cdk-lib/aws-lambda";
import * as apigateway from "aws-cdk-lib/aws-apigateway";
import * as cognito from "aws-cdk-lib/aws-cognito";
import * as cr from "aws-cdk-lib/custom-resources";
import * as iam from "aws-cdk-lib/aws-iam";
import * as events from "aws-cdk-lib/aws-events";
import * as targets from "aws-cdk-lib/aws-events-targets";
import * as logs from "aws-cdk-lib/aws-logs";
import * as sqs from "aws-cdk-lib/aws-sqs";
import * as lambdaEventSources from "aws-cdk-lib/aws-lambda-event-sources";
import * as secretsmanager from "aws-cdk-lib/aws-secretsmanager";
// Harness + Gateway are stable L1/L2s in aws-cdk-lib. The alpha agentcore package is
// needed only for the discovery-scanner runtime (which runs real Python, so a harness cannot
// host it) and is imported lazily where they are defined.
import * as agentcore from "aws-cdk-lib/aws-bedrockagentcore";
// AgentCore online-evaluation configs are created at runtime by the eval-provisioner
// Lambda, not as a CFN resource: the control plane validates at create time that the
// runtime-id-suffixed trace log groups already exist, and those names only exist once
// an agent has run. See the eval-provisioner block below.
import { Construct } from "constructs";
import * as path from "path";
import { assembleAgentBundle, assembleLambdaCode } from "./agent-bundle";
import { SAMPLE_AGENTS, addSampleHarness } from "./sample-agents";
import { AiInventory, AI_INVENTORY_CODE } from "./ai-inventory";
import { enableTraceDelivery } from "./trace-delivery";

/**
 * FlowAMP ("Agent Management Platform").
 *
 * Deploys into any account via the normal `cdk bootstrap` + `cdk deploy` flow. Lambda,
 * agent and site assets are sourced from ../assetsSrc.
 *
 * The management agent is an AgentCore harness (model, prompt and gateway tools supplied
 * as configuration) and always deploys. The discovery-scanner is an
 * AgentCore runtime, because it is a Python program and a harness runs no custom code.
 * The discovery-scanner owns single-account native discovery; the discovery-handler Lambda
 * owns external and cross-account discovery, and takes native discovery back when the
 * scanner is not deployed. Compliance evidence comes from AWS Security Hub CSPM and AWS Config
 * conformance packs, read by the discovery-handler; FlowAMP runs no compliance agent of its own.
 *
 * Context flags:
 *   - `deploySampleAgents=true` (default off) adds 3 sample workload harnesses.
 *   - `seedSampleData=true` (default off) loads a demo catalog and the simulated
 *     external connectors.
 *   - `enableCostExplorer` (default on) deploys the Cost Explorer FinOps collector.
 *   - `enableOrgDiscovery` (default on) cross-account discovery; requires the
 *     organization management or delegated-admin account.
 *   - `enableTransactionSearch=true` (default off) adds Gateway trace delivery. This is
 *     an account-wide setting that moves span ingestion onto CloudWatch pricing; Gateway
 *     request/response logs are delivered either way.
 *   - `deployGovernanceAgents` (default on) the discovery-scanner runtime. Setting `=false`
 *     drops the LLM enrichment from discovery, and is the
 *     only way to remove the `uv` synth prerequisite.
 *   - `deployUi` (default on) the S3 + CloudFront web UI. Setting `=false` leaves an
 *     API-only deployment, for accounts whose SCPs forbid CloudFront.
 */
export class TeamStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    const assetsSrc = path.join(__dirname, "..", "..", "assetsSrc");
    const sharedDir = path.join(assetsSrc, "agents", "_shared");
    const bundleStagingRoot = path.join(__dirname, "..", "cdk.out", "agent-bundles");
    // Handlers that write an input to the operating status recompute it, so they carry the one
    // copy of the rules (flowamp_status) vendored from _shared rather than their own.
    const lambdaStagingRoot = path.join(__dirname, "..", "cdk.out", "lambda-bundles");
    const statusAwareCode = (dir: string) =>
      lambda.Code.fromAsset(assembleLambdaCode({
        lambdaDir: path.join(assetsSrc, "lambda", dir),
        sharedDir,
        sharedPackages: ["flowamp_status"],
        stagingRoot: lambdaStagingRoot,
        bundleName: dir,
      }));

    // ─── Deploy-time context flags ───
    const seedSampleData = this.node.tryGetContext("seedSampleData") === "true";
    // The 3 optional sample workload harnesses.
    const deploySampleAgents = this.node.tryGetContext("deploySampleAgents") === "true";
    // Cost Explorer collector (daily) plus activation of the flowamp:agentId
    // cost-allocation tag. Cost data appears once the tag is activated in Billing (up to
    // ~48h) and spend accrues; until then the collector runs and writes nothing.
    const enableCostExplorer = this.node.tryGetContext("enableCostExplorer") !== "false";
    const COST_TAG_KEY = "flowamp:agentId";
    // Cross-account discovery via the aws-org connector. Requires the organization
    // management or delegated-admin account: organizations:ListAccounts plus assuming a
    // role in each member account. Elsewhere the connector returns nothing and surfaces a
    // warning in the UI rather than falling back to simulated data.
    const enableOrgDiscovery = this.node.tryGetContext("enableOrgDiscovery") !== "false";
    // The read-only member role from cdk/member-role/flowamp-org-discovery-role.json, rolled
    // out by StackSet. Discovery needs three List actions, so it must not default to
    // AWSControlTowerExecution: that role holds AdministratorAccess in every enrolled account,
    // behind an API any signed-in user can call. Admin roles still work if passed explicitly,
    // with a synth warning.
    const orgDiscoveryRoleName = this.node.tryGetContext("orgDiscoveryRoleName") || "FlowAMPOrgDiscoveryRole";
    if (["AWSControlTowerExecution", "OrganizationAccountAccessRole"].includes(orgDiscoveryRoleName)) {
      cdk.Annotations.of(this).addWarningV2(
        "flowamp:orgDiscoveryAdminRole",
        `orgDiscoveryRoleName=${orgDiscoveryRoleName} grants FlowAMP administrator access in ` +
          "every member account. Deploy cdk/member-role/flowamp-org-discovery-role.json and use " +
          "the default FlowAMPOrgDiscoveryRole instead.",
      );
    }
    const orgDiscoveryRegions = this.node.tryGetContext("orgDiscoveryRegions") || "";
    // AWS Agent Registry as a discovery source. `hybrid` (default): discovery finds agents and
    // the registry connector records where each is listed. `scan`: no registry is read. The
    // registries themselves are runtime configuration on the Sources page; agentRegistryArns
    // (comma-separated registry ARNs) only seeds the list before an operator first saves one.
    const discoveryMode = this.node.tryGetContext("discoveryMode") || "hybrid";
    if (!["hybrid", "scan"].includes(discoveryMode)) {
      throw new Error(`discoveryMode must be hybrid or scan, got "${discoveryMode}"`);
    }
    const agentRegistryArns = this.node.tryGetContext("agentRegistryArns") || "";
    // Enforcement write access (opt-in). With it, FlowAMP writes its Cedar gate into the policy
    // engines of the gateways configured on the Enforcement page and attaches the engine where the
    // gateway has none. Without it, the Enforcement page previews the gate and applies nothing.
    const enableEnforcementWrite = this.node.tryGetContext("enableEnforcementWrite") === "true";
    // The discovery-scanner runtime.
    //
    // `-c deployGovernanceAgents=false` removes features, not just resources: discovery
    // still populates the catalog but loses its LLM enrichment, and the scanner evaluation
    // config cannot be created. The UI routes around the absent API route via
    // window.DISCOVERY_SCAN_ENABLED. Compliance evidence, chat, the registry,
    // FinOps and RAI scoring are unaffected. It is also the only
    // component needing a direct-code bundle, so this is the only way to drop the `uv`
    // synth prerequisite.
    const deployGovernanceAgents =
      this.node.tryGetContext("deployGovernanceAgents") !== "false";
    // CloudWatch Transaction Search, required for the Gateway's trace delivery. Off by
    // default because it is an account-wide setting that moves span ingestion onto
    // CloudWatch pricing (1% of spans indexed free). Gateway request/response logs are
    // delivered either way; only distributed traces need this.
    const enableTransactionSearch =
      this.node.tryGetContext("enableTransactionSearch") === "true";
    // The S3 + CloudFront web UI. On by default.
    //
    // `-c deployUi=false` deploys the control plane without a front end: no site bucket, no
    // distribution, no origin access control, no upload. Everything else is unchanged, so
    // the API, Cognito, the agents and the scheduled jobs all still work and the ApiUrl
    // output is the entry point. It exists because a service control policy that denies
    // `cloudfront:CreateOriginAccessControl` (or CloudFront outright) fails the whole stack,
    // which otherwise leaves patching this file as the only way in.
    const deployUi = this.node.tryGetContext("deployUi") !== "false";

    // Set inside the core-agents block; wired to API routes below so the UI can
    // trigger the discovery-scanner directly.
    let discoveryScanInvokerFn: lambda.Function | undefined;
    let evalProvisionerFn: lambda.Function | undefined;

    // ─── DynamoDB ───
    // Single table for the whole platform. Composite key: agentId (PK) + sk (SK).
    //   - Agent / compliance: / aop: / access: records use sk = "INFO" (one row per entity).
    //   - Live cost ledger rows use sk = "COST#<YYYY-MM-DD>" under their agentId.
    //   - Append-only audit events use sk = "EVENT#<ISO-ts>#<eventId>"
    //     (agentId = the subject agent, or "system" for non-agent events).
    // Readers that want only entity rows filter sk = "INFO" so cost/event rows never
    // leak into agent/compliance/aop/access listings.
    const agentTable = new dynamodb.Table(this, "AgentTable", {
      partitionKey: { name: "agentId", type: dynamodb.AttributeType.STRING },
      sortKey: { name: "sk", type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      // Audit EVENT# rows carry a 90-day epoch "ttl" attribute; DynamoDB TTL
      // auto-expires them so the append-only log stays bounded.
      timeToLiveAttribute: "ttl",
    });

    // ─── Lambda: registry read API (served to the harness as MCP tools) ───
    const agentHandlerFn = new lambda.Function(this, "AgentHandlerFn", {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: "index.handler",
      code: lambda.Code.fromAsset(path.join(assetsSrc, "lambda", "agent-handler")),
      environment: { AGENT_TABLE_NAME: agentTable.tableName },
      timeout: cdk.Duration.seconds(30),
      // The chat agent waits on every tool call. Lambda scales CPU with memory, and at 128 MB a
      // table scan plus JSON shaping took 0.5-1.3 s per call.
      memorySize: 512,
    });
    agentTable.grantReadData(agentHandlerFn);

    // ─── Seed DynamoDB (demo catalog) - off by default ───
    // Loads ~30 demo agent rows so the UI has content in a sandbox. Left off, the catalog
    // starts empty and is populated only by discovery of the account's own agents. Opt in
    // with `-c seedSampleData=true`.
    if (seedSampleData) {
      const seedFn = new lambda.Function(this, "SeedDataFn", {
        runtime: lambda.Runtime.PYTHON_3_12,
        handler: "index.handler",
        code: lambda.Code.fromAsset(path.join(assetsSrc, "lambda", "seed-data")),
        environment: { AGENT_TABLE_NAME: agentTable.tableName },
        timeout: cdk.Duration.seconds(60),
      });
      agentTable.grantWriteData(seedFn);

      const seedProvider = new cr.Provider(this, "SeedProvider", { onEventHandler: seedFn });
      new cdk.CustomResource(this, "SeedData", { serviceToken: seedProvider.serviceToken });
    }

    // ─── Cognito ───
    // Authenticates the demo UI and gates the API. Self-signup is disabled: the
    // single demo user ("flowadmin") is seeded by a custom resource below, with
    // its password held in Secrets Manager. Corporate SSO in the UI is
    // a placeholder only, so no UserPoolDomain / hosted UI is provisioned.
    const userPool = new cognito.UserPool(this, "UserPool", {
      signInAliases: { username: true, email: true },
      selfSignUpEnabled: false,
      passwordPolicy: {
        minLength: 8,
        requireLowercase: true,
        requireUppercase: true,
        requireDigits: true,
        requireSymbols: true,
      },
      accountRecovery: cognito.AccountRecovery.EMAIL_ONLY,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    const userPoolClient = new cognito.UserPoolClient(this, "UserPoolClient", {
      userPool,
      generateSecret: false,
      authFlows: { userPassword: true, userSrp: true },
    });

    // Seed the single demo user. Its password is generated by Secrets Manager at
    // deploy time, so it never appears in the template, the custom resource
    // response, or the stack outputs. Returning it from the custom resource was the
    // previous design and leaked it twice: the Provider framework logs every handler
    // response (Data included) to CloudWatch Logs, and NoEcho only masks the GetAtt,
    // which makes it useless as a CfnOutput anyway. Operators read it with the
    // LoginPasswordCommand output instead.
    // Every symbol Secrets Manager draws from is on Cognito's accepted list; quotes,
    // backslash, backtick and space are excluded only so the value survives being
    // pasted into a shell or a login form.
    const loginPasswordSecret = new secretsmanager.Secret(this, "LoginPasswordSecret", {
      description: "Password for the seeded FlowAMP demo UI user (flowadmin).",
      generateSecretString: {
        passwordLength: 20,
        requireEachIncludedType: true,
        excludeCharacters: "\"'`\\ ",
      },
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    const cognitoSeedUserFn = new lambda.Function(this, "CognitoSeedUserFn", {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: "index.handler",
      code: lambda.Code.fromAsset(path.join(assetsSrc, "lambda", "cognito-seed-user")),
      environment: {
        USER_POOL_ID: userPool.userPoolId,
        USER_NAME: "flowadmin",
        PASSWORD_SECRET_ARN: loginPasswordSecret.secretArn,
      },
      timeout: cdk.Duration.seconds(60),
    });
    loginPasswordSecret.grantRead(cognitoSeedUserFn);
    cognitoSeedUserFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "cognito-idp:AdminCreateUser",
          "cognito-idp:AdminSetUserPassword",
          "cognito-idp:AdminGetUser",
        ],
        resources: [userPool.userPoolArn],
      })
    );

    const cognitoSeedProvider = new cr.Provider(this, "CognitoSeedProvider", {
      onEventHandler: cognitoSeedUserFn,
    });
    // The secret ARN is a property so that replacing the secret re-runs the seed.
    // Changing the secret's value out of band does not: set the Cognito password
    // directly, or redeploy with a change that touches this resource.
    const seedUser = new cdk.CustomResource(this, "CognitoSeedUser", {
      serviceToken: cognitoSeedProvider.serviceToken,
      properties: { PasswordSecretArn: loginPasswordSecret.secretArn },
    });

    // Admin group: changing connectors and triggering a cross-account sync require it
    // (discovery-handler checks the cognito:groups claim). Reads stay open to every user.
    const adminGroupName = "flowamp-admins";
    const adminGroup = new cognito.CfnUserPoolGroup(this, "AdminGroup", {
      userPoolId: userPool.userPoolId,
      groupName: adminGroupName,
      description: "FlowAMP administrators: connector configuration and organization sync.",
    });
    const seedUserAdmin = new cognito.CfnUserPoolUserToGroupAttachment(this, "SeedUserAdminGroup", {
      userPoolId: userPool.userPoolId,
      groupName: adminGroupName,
      username: "flowadmin",
    });
    // The user is created by the custom resource, not by CloudFormation, so the attachment
    // must wait for it as well as for the group.
    seedUserAdmin.node.addDependency(adminGroup, seedUser);

    // ─── Discovery Agent (multi-platform sync) ───
    // The Lambda connector handles external connectors + cross-account ORG discovery.
    // Native discovery is owned by exactly one component: the discovery-scanner when it
    // is deployed, this Lambda when it is not. NATIVE_DISCOVERY_ENABLED tells the Lambda
    // which, so the two never double-write the same agent under different keys.
    const nativeDiscoveryOwnedByLambda = !deployGovernanceAgents;
    // Declared once and reused by the harness itself, by the memory ARN patterns in its
    // execution role (which have to match the name AgentCore derives resources from), and by
    // native discovery below, which must recognise this harness's backing runtime.
    // Pattern: ^[a-zA-Z][a-zA-Z0-9_]{0,39}$ - underscores, no hyphens.
    const MANAGEMENT_HARNESS_NAME = "flowamp_management_agent";

    // Fixed name so the function can grant itself invoke via a constructed ARN
    // (referencing .functionArn in its own role policy is a circular dependency).
    const discoveryFnName = `${cdk.Stack.of(this).stackName}-DiscoveryHandler`;
    const discoveryFn = new lambda.Function(this, "DiscoveryHandlerFn", {
      functionName: discoveryFnName,
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: "index.handler",
      code: statusAwareCode("discovery-handler"),
      environment: {
        AGENT_TABLE_NAME: agentTable.tableName,
        NATIVE_DISCOVERY_ENABLED: nativeDiscoveryOwnedByLambda ? "true" : "false",
        // The okta/mulesoft connectors are hardcoded demo data, not API clients, so they
        // must stay gated or a default deploy writes invented agents into the catalog. The
        // microsoft connector is not gated here: it calls the real Microsoft Foundry API
        // and stays inert until an operator supplies credentials via /discovery/connectors.
        SEED_SAMPLE_DATA: seedSampleData ? "true" : "false",
        ORG_DISCOVERY_ENABLED: enableOrgDiscovery ? "true" : "false",
        ORG_DISCOVERY_ROLE_NAME: orgDiscoveryRoleName,
        ADMIN_GROUP_NAME: adminGroupName,
        ...(orgDiscoveryRegions ? { ORG_DISCOVERY_REGIONS: orgDiscoveryRegions } : {}),
        DISCOVERY_MODE: discoveryMode,
        ENFORCEMENT_WRITE_ENABLED: enableEnforcementWrite ? "true" : "false",
        // The runtime's botocore is 1.42.x in some Regions, which has
        // no AWS Agent Registry client. The bundle carries that one service model and botocore
        // loads it from here; see botocore_models/NOTICE. No SDK is vendored.
        AWS_DATA_PATH: "/var/task/botocore_models",
        // Empty means "no seed": the first sync adds the READY registries it can find.
        SEED_REGISTRY_ARNS: agentRegistryArns,
        // The harnesses this stack deploys, so native discovery recognises their backing
        // runtimes (`harness_<name>`) exactly when ListHarnesses is unavailable, instead of
        // guessing from the prefix. Otherwise FlowAMP's own management harness would trip the
        // prefix guard on every run and switch off runtime inactivation on this path.
        FLOWAMP_HARNESS_NAMES: [
          MANAGEMENT_HARNESS_NAME,
          ...(deploySampleAgents ? SAMPLE_AGENTS.map((d) => d.harnessName) : []),
        ].join(","),
      },
      timeout: cdk.Duration.seconds(300),
      // Headroom for a multi-account sync, not a substitute for sharing sessions. A separate
      // boto3 session per assumed account costs roughly 10 MB and is freed only by the cyclic
      // GC, so at the 128 MB default a handful of accounts exhausts memory and the sync stalls
      // until the timeout. The handler shares one session across accounts (_AssumedSession),
      // which stays flat as accounts are added; 256 MB leaves margin for more Regions and
      // larger responses.
      memorySize: 256,
    });
    agentTable.grantReadWriteData(discoveryFn);
    // Self-invoke: POST /discovery/sync fires an async copy of this function so a
    // multi-account org scan runs out of band (API Gateway's 29s cap would cut it
    // off). Constructed ARN avoids a circular dependency on .functionArn.
    discoveryFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["lambda:InvokeFunction"],
        resources: [`arn:aws:lambda:${this.region}:${this.account}:function:${discoveryFnName}`],
      })
    );
    // Native discovery reads real AWS agents: AgentCore harnesses, AgentCore
    // runtimes, and any legacy Bedrock Agents Classic agents the customer still
    // runs. List/Get only - discovery never invokes or mutates the agents it
    // governs. Granted regardless of the flag so the handler can enumerate when it
    // owns native discovery.
    discoveryFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "bedrock:ListAgents",
          "bedrock:GetAgent",
          "bedrock-agentcore:ListAgentRuntimes",
          // Harnesses are the execution surface FlowAMP's own agents run on, so
          // the registry must enumerate them and not just raw runtimes.
          "bedrock-agentcore:ListHarnesses",
          "bedrock-agentcore:GetHarness",
          // Enforcement coverage (read-only): each agent's execution role and workload identity
          // template, and every gateway's authorizer and policy engine.
          "bedrock-agentcore:GetAgentRuntime",
          "bedrock-agentcore:ListGateways",
          "bedrock-agentcore:GetGateway",
          "bedrock-agentcore:ListPolicyEngines",
          // EKS agents are identified by their service account's Pod Identity role. Only the
          // clusters and namespaces AWS Agent Registry names are read, so no ListClusters.
          "eks:ListPodIdentityAssociations",
          "eks:DescribePodIdentityAssociation",
        ],
        resources: ["*"],
      })
    );
    // AWS Agent Registry, read only: list registries (for suggestions), describe one, and list
    // its records. Any account's registry ARN, because a registry shared by AWS RAM is read with
    // this role's own credentials against the owner's ARN; the share's permission is the real
    // gate. No record-level reads or writes (write-back is a separate, opt-in phase).
    if (discoveryMode !== "scan") {
      discoveryFn.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ["agent-registry:ListRegistries"],
          resources: ["*"],
        })
      );
      discoveryFn.addToRolePolicy(
        new iam.PolicyStatement({
          // GetRegistryRecord only for manual records, to read customMetadata.flowampPlatformId.
          // `registry/*` also matches the record ARNs (registry/<id>/record/<id>).
          actions: [
            "agent-registry:GetRegistry",
            "agent-registry:ListRegistryRecords",
            "agent-registry:GetRegistryRecord",
          ],
          resources: [`arn:${this.partition}:agent-registry:*:*:registry/*`],
        })
      );
    }
    // AgentCore Evaluations inventory (read-only): online configs, batch runs and their scores in
    // this account; member accounts are read through the org discovery role.
    discoveryFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "bedrock-agentcore:ListOnlineEvaluationConfigs",
          "bedrock-agentcore:GetOnlineEvaluationConfig",
          "bedrock-agentcore:ListBatchEvaluations",
          "bedrock-agentcore:GetBatchEvaluation",
          "cloudwatch:ListMetrics",
          "cloudwatch:GetMetricData",
        ],
        resources: ["*"],
      })
    );
    // Compliance evidence (read-only): Security Hub CSPM findings and Config conformance pack
    // results, joined to agents: FlowAMP reads these rather than evaluating the controls itself.
    discoveryFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "securityhub:GetFindings",
          // Drops standards disabled in this account from its findings' standard lists (a finding
          // keeps naming a disabled standard until its control is next evaluated).
          "securityhub:GetEnabledStandards",
          // The same for member accounts the discovery role cannot read: the organization's
          // central configuration policy for each account (delegated administrator, home Region).
          "securityhub:GetConfigurationPolicyAssociation",
          "securityhub:GetConfigurationPolicy",
          // This account's conformance pack summaries, and which pack each rule belongs to.
          // Per-resource pack results arrive through Security Hub from every account.
          "config:DescribeConformancePacks",
          "config:DescribeConformancePackCompliance",
          // Native guardrail check: an account-level enforced guardrail covers every model call.
          "bedrock:ListEnforcedGuardrailsConfiguration",
        ],
        resources: ["*"],
      })
    );
    // Enforcement write access, only with -c enableEnforcementWrite=true. Policies: create, update and
    // read FlowAMP's own gate in this account's policy engines (FlowAMP never deletes a policy).
    // UpdateGateway attaches an engine to a gateway that has none; it re-sends the gateway's own role,
    // hence PassRole, limited to passing a role to AgentCore.
    if (enableEnforcementWrite) {
      discoveryFn.addToRolePolicy(
        new iam.PolicyStatement({
          actions: [
            "bedrock-agentcore:CreatePolicy",
            "bedrock-agentcore:UpdatePolicy",
            "bedrock-agentcore:GetPolicy",
            "bedrock-agentcore:ListPolicies",
            "bedrock-agentcore:GetPolicyEngine",
            // Only to replace one of FlowAMP's own policies that failed to create.
            "bedrock-agentcore:DeletePolicy",
          ],
          resources: [`arn:${this.partition}:bedrock-agentcore:*:${this.account}:policy-engine/*`],
        })
      );
      discoveryFn.addToRolePolicy(
        new iam.PolicyStatement({
          // ManageResourceScopedPolicy: creating or updating a policy whose resource is a gateway
          // (FlowAMP's gate and baseline are scoped to one gateway) is authorized on that gateway.
          // https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-permissions.html
          // ListGatewayTargets / GetGatewayTarget: CreatePolicy validates a gateway-scoped policy
          // against the gateway's tool schema, which it builds from the targets as the caller.
          // InvokeGateway: CreatePolicy/UpdatePolicy validate the Cedar statement by calling the
          // gateway as the caller ("Insufficient permissions to call gateway" otherwise). The gate
          // always exempts this role, so FlowAMP can still update its gate once it enforces.
          actions: [
            "bedrock-agentcore:UpdateGateway",
            "bedrock-agentcore:ManageResourceScopedPolicy",
            "bedrock-agentcore:ListGatewayTargets",
            "bedrock-agentcore:GetGatewayTarget",
            "bedrock-agentcore:InvokeGateway",
          ],
          resources: [`arn:${this.partition}:bedrock-agentcore:*:${this.account}:gateway/*`],
        })
      );
      discoveryFn.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ["iam:PassRole"],
          resources: [`arn:${this.partition}:iam::${this.account}:role/*`],
          conditions: { StringEquals: { "iam:PassedToService": "bedrock-agentcore.amazonaws.com" } },
        })
      );
    }
    // Connector credentials live in Secrets Manager, never in AgentTable: the platform
    // config row holds only the tenant/client ids plus the secret ARN, so no read path can
    // return the credential. This handler writes the secret (via the configuration API)
    // and reads it back on the scheduled sync.
    //
    // One path-scoped statement covers every action: CreateSecret accepts a name-prefix
    // ARN for a secret that does not exist yet, and the trailing `*` also absorbs the
    // random suffix Secrets Manager appends to every ARN. DescribeSecret lets an "is a
    // credential set?" check read metadata instead of decrypting the value. ListSecrets is
    // not granted: it cannot be resource-scoped, and the platform is always known from the
    // {platform} path parameter.
    discoveryFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "secretsmanager:CreateSecret",
          "secretsmanager:PutSecretValue",
          "secretsmanager:GetSecretValue",
          "secretsmanager:DescribeSecret",
          "secretsmanager:DeleteSecret",
        ],
        resources: [
          `arn:aws:secretsmanager:${this.region}:${this.account}:secret:flowamp/connectors/*`,
        ],
      })
    );
    // Real cross-account org discovery: enumerate the org + assume a read role in
    // each member account. Granted only when enabled so a normal single-account
    // deploy carries no cross-account privileges.
    if (enableOrgDiscovery) {
      discoveryFn.addToRolePolicy(
        new iam.PolicyStatement({
          // DescribeOrganization is only for display - the connector shows the org id in
          // its sync telemetry. It is a separate permission from ListAccounts, and
          // discovery works without it (the id renders empty), so it is granted but never
          // depended on.
          actions: [
            "organizations:ListAccounts",
            "organizations:DescribeOrganization",
            "sts:GetCallerIdentity",
          ],
          resources: ["*"],
        })
      );
      // Assume only the named discovery role, in any account (org-wide) - scoped to
      // the role name, not "*", so it can't assume arbitrary roles.
      discoveryFn.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ["sts:AssumeRole"],
          resources: [`arn:aws:iam::*:role/${orgDiscoveryRoleName}`],
        })
      );
      // The member role template trusts exactly this role (aws:PrincipalArn), so this is
      // the TrustedRoleArn parameter for the StackSet.
      new cdk.CfnOutput(this, "OrgDiscoveryCallerRoleArn", {
        value: discoveryFn.role!.roleArn,
        description:
          "TrustedRoleArn for cdk/member-role/flowamp-org-discovery-role.json (deploy it to member accounts by StackSet).",
      });
    }

    // AWS Agent Registry events, so a listing change (Draft, Pending Approval, Approved,
    // Rejected, Deprecated) or a quarantine lands in seconds instead of at the next 6-hourly sync.
    // The registry emits them to the default bus of the registry owner's account
    // (https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/registry-eventbridge.html),
    // so this rule sees registries owned by this account; a registry shared from another account
    // is covered by the scheduled sync. SQS sits between the rule and the handler so a burst
    // (auto-detection cataloguing a new account) arrives as a few batches, each record read once,
    // rather than one Lambda run per event; the handler reports partial batch failures, and what
    // still fails goes to the dead-letter queue. Deletions and lifted quarantines emit no event:
    // the scheduled sync stays the backstop for both.
    if (discoveryMode !== "scan") {
      const registryEventsDlq = new sqs.Queue(this, "RegistryEventsDlq", {
        retentionPeriod: cdk.Duration.days(14),
        encryption: sqs.QueueEncryption.SQS_MANAGED,
        enforceSSL: true,
      });
      const registryEvents = new sqs.Queue(this, "RegistryEventsQueue", {
        // Six times the function timeout, as Lambda recommends for an SQS event source.
        visibilityTimeout: cdk.Duration.seconds(1800),
        retentionPeriod: cdk.Duration.days(4),
        encryption: sqs.QueueEncryption.SQS_MANAGED,
        enforceSSL: true,
        deadLetterQueue: { queue: registryEventsDlq, maxReceiveCount: 3 },
      });
      new events.Rule(this, "RegistryRecordEvents", {
        description: "AWS Agent Registry record state and quarantine changes -> FlowAMP listing update",
        eventPattern: {
          source: ["aws.agent-registry"],
          detailType: events.Match.prefix("Registry Record "),
        },
      }).addTarget(new targets.SqsQueue(registryEvents));
      discoveryFn.addEventSource(
        new lambdaEventSources.SqsEventSource(registryEvents, {
          batchSize: 50,
          maxBatchingWindow: cdk.Duration.seconds(10),
          reportBatchItemFailures: true,
          // Two at most, so a burst cannot crowd out the scheduled sync and API calls.
          maxConcurrency: 2,
        })
      );
    }

    new events.Rule(this, "DiscoverySyncSchedule", {
      schedule: events.Schedule.rate(cdk.Duration.hours(6)),
      description: nativeDiscoveryOwnedByLambda
        ? "Sync agents from native AWS, Microsoft Foundry and the cross-account org connector every 6 hours"
        : "Sync Microsoft Foundry + the cross-account org connector every 6 hours (native discovery owned by the AgentCore scanner)",
    }).addTarget(new targets.LambdaFunction(discoveryFn));

    // ─── Operating status sweep (every 15 min) ───
    // Writers recompute an agent's operating status when they change an input; this catches what
    // changes with time alone (stale inputs, a budget period reset, days awaiting review) and
    // repairs any agent a writer failed to recompute.
    const statusSweeperFn = new lambda.Function(this, "StatusSweeperFn", {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: "index.handler",
      code: statusAwareCode("status-sweeper"),
      environment: { AGENT_TABLE_NAME: agentTable.tableName },
      timeout: cdk.Duration.minutes(5),
      memorySize: 256,
    });
    agentTable.grantReadWriteData(statusSweeperFn);
    new events.Rule(this, "StatusSweepSchedule", {
      schedule: events.Schedule.rate(cdk.Duration.minutes(15)),
      description: "Recompute every agent's operating status (time-based reasons, missed recomputes)",
    }).addTarget(new targets.LambdaFunction(statusSweeperFn));

    // ─── RAI Scorer (daily) ───
    const raiScorerFn = new lambda.Function(this, "RaiScorerFn", {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: "index.handler",
      code: lambda.Code.fromAsset(path.join(assetsSrc, "lambda", "rai-scorer")),
      environment: { AGENT_TABLE_NAME: agentTable.tableName },
      timeout: cdk.Duration.seconds(120),
    });
    agentTable.grantReadWriteData(raiScorerFn);
    raiScorerFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["cloudwatch:GetMetricStatistics", "cloudwatch:ListMetrics"],
        resources: ["*"],
      })
    );
    raiScorerFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["cloudtrail:LookupEvents"],
        resources: ["*"],
      })
    );
    new events.Rule(this, "RaiScorerSchedule", {
      schedule: events.Schedule.rate(cdk.Duration.days(1)),
    }).addTarget(new targets.LambdaFunction(raiScorerFn));

    // ─── FinOps: Cost Explorer collector (daily) ───
    // Pulls per-agent spend from AWS Cost Explorer, grouped by the flowamp:agentId
    // cost-allocation tag, and writes the COST#<date> rows the UI reads. Gated because
    // CE-grouped-by-tag data requires the tag to be activated in Billing (up to ~48h)
    // and real spend to accrue.
    if (enableCostExplorer) {
      // Cost Explorer in a member account returns only that account's costs, so the collector
      // reads each account through the org discovery role. That role trusts exactly the discovery
      // function's execution role (aws:PrincipalArn), so with org discovery on the collector runs
      // with that same role rather than widening the member role's trust.
      // Fixed name so the discovery function (the Cost page's Refresh) can be allowed to invoke it
      // without a reference cycle: the collector runs with the discovery function's own role.
      const finopsCollectorName = `${cdk.Stack.of(this).stackName}-FinopsCollector`;
      const finopsCollectorFn = new lambda.Function(this, "FinopsCollectorFn", {
        functionName: finopsCollectorName,
        runtime: lambda.Runtime.PYTHON_3_12,
        handler: "index.handler",
        code: lambda.Code.fromAsset(path.join(assetsSrc, "lambda", "finops-collector")),
        environment: {
          AGENT_TABLE_NAME: agentTable.tableName,
          COST_TAG_KEY,
          ORG_DISCOVERY_ROLE_NAME: enableOrgDiscovery ? orgDiscoveryRoleName : "",
        },
        timeout: cdk.Duration.seconds(300),
        ...(enableOrgDiscovery ? { role: discoveryFn.role } : {}),
      });
      agentTable.grantReadWriteData(finopsCollectorFn);
      // Refresh on demand: POST /discovery/sync {"platforms": ["finops"]} (admin only) starts it.
      discoveryFn.addEnvironment("FINOPS_COLLECTOR_FN", finopsCollectorName);
      discoveryFn.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ["lambda:InvokeFunction"],
          resources: [`arn:aws:lambda:${this.region}:${this.account}:function:${finopsCollectorName}`],
        })
      );
      // Cost Explorer is account-wide; ce:* actions do not support resource scoping. Tags are read
      // to learn each agent's cost-allocation tag value, which is what Cost Explorer groups by.
      finopsCollectorFn.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ["ce:GetCostAndUsage", "bedrock-agentcore:ListTagsForResource", "sts:GetCallerIdentity"],
          resources: ["*"],
        })
      );
      // Run daily at 03:00 UTC - a few hours after CE finalizes the prior UTC day.
      new events.Rule(this, "FinopsCollectorSchedule", {
        schedule: events.Schedule.cron({ minute: "0", hour: "3" }),
        description: "Collect per-agent spend from Cost Explorer in every account with agents (flowamp:agentId tag)",
      }).addTarget(new targets.LambdaFunction(finopsCollectorFn));

      // Best-effort activation of the cost-allocation tag (management account only;
      // fails gracefully elsewhere - see README for the manual Billing-console step).
      const costTagActivatorFn = new lambda.Function(this, "CostTagActivatorFn", {
        runtime: lambda.Runtime.PYTHON_3_12,
        handler: "index.handler",
        code: lambda.Code.fromAsset(path.join(assetsSrc, "lambda", "cost-tag-activator")),
        environment: { COST_TAG_KEY },
        timeout: cdk.Duration.seconds(60),
      });
      costTagActivatorFn.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ["ce:UpdateCostAllocationTagsStatus", "ce:ListCostAllocationTags"],
          // Cost Explorer actions are account-scoped and do not support resource-level
          // permissions, so "*" is required here.
          resources: ["*"],
        })
      );
      const costTagProvider = new cr.Provider(this, "CostTagActivatorProvider", {
        onEventHandler: costTagActivatorFn,
      });
      new cdk.CustomResource(this, "CostTagActivation", { serviceToken: costTagProvider.serviceToken });

      new cdk.CfnOutput(this, "FinopsCollectorFnName", { value: finopsCollectorFn.functionName });
    }

    // Cost-allocation tag on every taggable resource so Cost Explorer can attribute
    // spend. The stack-level value is "platform"; the discovery-scanner overrides it per
    // agent runtime. Applied regardless of enableCostExplorer, which gates activation and
    // collection rather than tagging, so tag history accrues from the first deploy.
    cdk.Tags.of(this).add(COST_TAG_KEY, "platform");

    // ─── Reasoning agent: AgentCore Harness + Gateway ───
    // A harness declares the model, system prompt and tools as configuration and lets
    // AgentCore run the agent loop, so it needs no container and no code bundle.
    //
    // Bedrock Agents Classic is not used: it is in maintenance mode, and CreateAgent is
    // refused in any account without Bedrock Agents usage in the prior 12 months, so it
    // cannot deploy into a fresh account. FlowAMP still discovers and audits Classic
    // agents that already exist.
    // https://docs.aws.amazon.com/bedrock/latest/userguide/agents-classic-maintenance-mode.html
    //
    // Both ids are required. The harness invokes the cross-region inference profile (`us.`
    // prefix), and invoking through a profile also authorizes against the underlying base
    // model, so the IAM policy below scopes to both ARNs. They must name the same model
    // version or the grant and the call disagree.
    const inferenceProfileId = "us.anthropic.claude-sonnet-5";
    const baseModelId = "anthropic.claude-sonnet-5";
    const inferenceProfileArn = `arn:aws:bedrock:${this.region}:${this.account}:inference-profile/${inferenceProfileId}`;

    // A Gateway fronts the agent-handler Lambda and exposes each operation as an MCP
    // tool, which the harness discovers and calls during its reasoning loop.
    //
    // Inbound auth is AWS IAM (SigV4), since the only caller is the harness in the same
    // account. Under SigV4 the harness does not propagate per-user identity into tool
    // calls, so FlowAMP authorizes per user at the API Gateway and Cognito edge.
    const gateway = new agentcore.Gateway(this, "AgentManagementGateway", {
      gatewayName: "flowamp-agent-management",
      description: "Read-only FlowAMP tools: agents, fleet status, compliance, enforcement, cost and sources.",
      authorizerConfiguration: agentcore.GatewayAuthorizer.usingAwsIam(),
    });
    // With enforcement write access, FlowAMP may attach a policy engine to this gateway; the
    // gateway's role then evaluates calls against it.
    if (enableEnforcementWrite) {
      gateway.role.addToPrincipalPolicy(
        new iam.PolicyStatement({
          actions: [
            "bedrock-agentcore:GetPolicyEngine",
            "bedrock-agentcore:AuthorizeAction",
            "bedrock-agentcore:PartiallyAuthorizeActions",
          ],
          resources: [
            `arn:${this.partition}:bedrock-agentcore:${this.region}:${this.account}:policy-engine/*`,
            `arn:${this.partition}:bedrock-agentcore:${this.region}:${this.account}:gateway/*`,
          ],
        })
      );
    }

    // Read-only MCP tools for the management agent (agent-handler). Few tools, each built around a
    // question operators ask, with descriptions that say when to use it and what it returns: the
    // description is what the model reasons over when choosing a tool. addLambdaTarget grants the
    // gateway role lambda:InvokeFunction on agentHandlerFn and adds the aws:SourceAccount /
    // aws:SourceArn confused-deputy conditions.
    const S = agentcore.SchemaDefinitionType;
    const str = (description: string) => ({ type: S.STRING, description });
    const agentRef = str("The agent's id (agentId) or its display name, e.g. sample_claims_triage.");
    const noInput = { type: S.OBJECT, properties: {} };

    gateway.addLambdaTarget("AgentManagementTarget", {
      gatewayTargetName: "agent-management",
      description: "FlowAMP read-only governance API backed by the agent-handler Lambda.",
      lambdaFunction: agentHandlerFn,
      toolSchema: agentcore.ToolSchema.fromInline([
        {
          name: "listAgents",
          description:
            "List agents in the FlowAMP catalog, worst operating status first, one compact row each " +
            "(name, operating status and its main reason, authorization, platform, account, owner). " +
            "Use for questions that span many agents or need filtering; use getAgent for one agent and " +
            "getFleetSummary for counts. Returns total and truncated so you know when the list is partial.",
          inputSchema: {
            type: S.OBJECT,
            properties: {
              operatingStatus: str("Only agents in this status: violation, blocked, unapproved, stopped, attention or operating."),
              platform: str("Only this platform: native (this AWS account), aws-org (member accounts), agent-registry, microsoft."),
              account: str("Only agents in this 12-digit AWS account."),
              owner: str("Only agents whose owner contains this text."),
              query: str("Only agents whose name or description contains this text."),
              limit: { type: S.NUMBER, description: "Maximum rows, 1-200 (default 50)." },
            },
          },
        },
        {
          name: "getAgent",
          description:
            "Everything FlowAMP knows about one agent: operating status with every reason, authorization, " +
            "registry listing, platform run state, owner, account, enforcement coverage (whether the gate can " +
            "identify it), compliance summary, 30-day cost and Responsible AI score. Use to explain why an " +
            "agent is in its status or what to do about it. Accepts an id or a name; an ambiguous name returns candidates.",
          inputSchema: { type: S.OBJECT, properties: { agent: agentRef }, required: ["agent"] },
        },
        {
          name: "getFleetSummary",
          description:
            "Fleet totals: agents by operating status, by authorization (a person's approval, which is not the " +
            "same as operating), by platform and by AWS account, plus the most common status reasons. Use for " +
            "'how many', 'how healthy is the fleet' and overview questions.",
          inputSchema: noInput,
        },
        {
          name: "getCompliance",
          description:
            "Fleet compliance from AWS Security Hub, AWS Config conformance packs (NIST AI RMF, EU AI Act) and " +
            "FlowAMP governance checks: per framework how many agents are evaluated and passing, which agents are " +
            "blocked by compliance and by which checks, the most common failing checks, and the operator's " +
            "blocking list. Use getAgentCompliance for one agent's detail.",
          inputSchema: {
            type: S.OBJECT,
            properties: { framework: str("Only frameworks whose name contains this text, e.g. NIST or EU AI Act.") },
          },
        },
        {
          name: "getAgentCompliance",
          description:
            "One agent's compliance evidence, one row per check (a rule reported by both Security Hub and a " +
            "conformance pack is one check): result, severity, whether it blocks the agent, the frameworks and " +
            "framework controls it maps to, and its sources. Failing checks first.",
          inputSchema: { type: S.OBJECT, properties: { agent: agentRef }, required: ["agent"] },
        },
        {
          name: "getEnforcement",
          description:
            "The FlowAMP gate: for each enforced AgentCore gateway its mode (LOG_ONLY records, ENFORCE denies), " +
            "apply status and how many agents it allows; how many agents the gate can identify (coverage status " +
            "counts); and how many are currently denied by policy. Use for 'is approve/deny enforced' questions.",
          inputSchema: noInput,
        },
        {
          name: "getCosts",
          description:
            "Agent spend from AWS Cost Explorer over the last N days, grouped by agent, AWS account or cost " +
            "component (model inference, agent compute, tool execution, storage, other), largest first. Model token " +
            "cost is usually not attributed to agents; say so when it matters.",
          inputSchema: {
            type: S.OBJECT,
            properties: {
              days: { type: S.NUMBER, description: "Window in days, 1-90 (default 30)." },
              groupBy: str("agent (default), account or component."),
              limit: { type: S.NUMBER, description: "Maximum rows (default 10)." },
            },
          },
        },
        {
          name: "listSources",
          description:
            "The connectors FlowAMP reads (this account, AWS Organizations, AWS Agent Registry, Microsoft " +
            "Foundry, compliance evidence, enforcement coverage) with each one's last sync time, status, summary " +
            "and error. Use when data looks missing or stale.",
          inputSchema: noInput,
        },
      ]),
    });

    // ─── Gateway observability (logs, and traces when opted in) ───
    // A Gateway emits no application logs or spans until vended log delivery is wired up,
    // unlike the harness, which AgentCore Runtime instruments automatically. Without this
    // the tool-call layer is invisible: you see that the agent chose a tool, but not
    // whether the gateway dispatched it, with what arguments, or why it failed. Logs are
    // therefore delivered by default.
    //
    // CloudWatch vended logs take three resources: a delivery source per log type on the
    // gateway ARN, a delivery destination (a log group for logs, X-Ray for traces), and a
    // delivery joining each pair.
    const gatewayLogGroup = new logs.LogGroup(this, "GatewayLogs", {
      // Vended log delivery requires the /aws/vendedlogs/ prefix.
      logGroupName: `/aws/vendedlogs/bedrock-agentcore/${cdk.Names.uniqueId(this).toLowerCase()}-gateway`,
      retention: logs.RetentionDays.ONE_MONTH,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    const gatewayLogSource = new logs.CfnDeliverySource(this, "GatewayLogSource", {
      name: `${this.stackName}-gw-logs`,
      logType: "APPLICATION_LOGS",
      resourceArn: gateway.gatewayArn,
    });
    const gatewayLogDestination = new logs.CfnDeliveryDestination(this, "GatewayLogDestination", {
      name: `${this.stackName}-gw-logs-dest`,
      deliveryDestinationType: "CWL",
      destinationResourceArn: gatewayLogGroup.logGroupArn,
    });
    const gatewayLogDelivery = new logs.CfnDelivery(this, "GatewayLogDelivery", {
      deliverySourceName: gatewayLogSource.name,
      deliveryDestinationArn: gatewayLogDestination.attrArn,
    });
    // A delivery can only be created once both ends exist. The source is referenced by
    // name (a plain string), so CloudFormation cannot infer that edge from the template.
    gatewayLogDelivery.node.addDependency(gatewayLogSource, gatewayLogDestination);

    // exceptionLevel is not set: delivery carries full MCP request/response tracing
    // without it.

    if (enableTransactionSearch) {
      // A traces delivery to X-Ray requires the account's trace segment destination to be
      // CloudWatch Logs already. Accounts default to X-Ray, so without the two resources
      // below the delivery fails and rolls back the stack.
      // https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Enable-TransactionSearch.html
      //
      // Step 1: allow X-Ray to write spans into the reserved log groups. This is an
      // account-level resource policy with a fixed name, not attached to a role.
      const spanIngestionPolicy = new logs.CfnResourcePolicy(this, "XraySpanIngestionPolicy", {
        policyName: `${this.stackName}-xray-span-ingestion`,
        policyDocument: JSON.stringify({
          Version: "2012-10-17",
          Statement: [
            {
              Sid: "TransactionSearchXRayAccess",
              Effect: "Allow",
              Principal: { Service: "xray.amazonaws.com" },
              Action: "logs:PutLogEvents",
              Resource: [
                `arn:aws:logs:${this.region}:${this.account}:log-group:aws/spans:*`,
                `arn:aws:logs:${this.region}:${this.account}:log-group:/aws/application-signals/data:*`,
              ],
              Condition: {
                ArnLike: { "aws:SourceArn": `arn:aws:xray:${this.region}:${this.account}:*` },
                StringEquals: { "aws:SourceAccount": this.account },
              },
            },
          ],
        }),
      });

      // Step 2: switch the account's trace segment destination to CloudWatch Logs and wait
      // for it to report ACTIVE. Two constraints shape this:
      //
      // 1. AWS::XRay::TransactionSearchConfig is an account+region singleton, so in an
      //    account where Transaction Search is already on it fails Create with
      //    AlreadyExists and rolls back the stack. UpdateTraceSegmentDestination is a PUT
      //    and therefore idempotent.
      // 2. That call is asynchronous: it returns PENDING, X-Ray finishes in the background,
      //    and it can still be rejected after responding. An AwsCustomResource would return
      //    immediately and the trace delivery would then be created against a PENDING
      //    account and fail, so this polls GetTraceSegmentDestination until it reports
      //    CloudWatchLogs and ACTIVE.
      //
      // Delete is a no-op: the setting is account-wide and pre-exists this stack in some
      // accounts, so reverting it could switch off tracing something else uses.
      const transactionSearchFn = new lambda.Function(this, "TransactionSearchFn", {
        runtime: lambda.Runtime.PYTHON_3_12,
        handler: "index.handler",
        // Spans can take ~10 min to become searchable; ACTIVE arrives well before that.
        timeout: cdk.Duration.minutes(10),
        code: lambda.Code.fromInline(
          [
            "import json, time, urllib.request",
            "import boto3",
            "",
            "def _respond(event, context, status, reason=None):",
            "    body = json.dumps({",
            "        'Status': status,",
            "        'Reason': reason or ('See CloudWatch log stream: ' + context.log_stream_name),",
            "        'PhysicalResourceId': 'xray-transaction-search',",
            "        'StackId': event['StackId'],",
            "        'RequestId': event['RequestId'],",
            "        'LogicalResourceId': event['LogicalResourceId'],",
            "        'Data': {},",
            "    }).encode('utf-8')",
            "    req = urllib.request.Request(event['ResponseURL'], data=body, method='PUT')",
            "    req.add_header('content-type', '')",
            "    req.add_header('content-length', str(len(body)))",
            "    urllib.request.urlopen(req, timeout=30)",
            "",
            "def handler(event, context):",
            "    try:",
            "        # Delete is a no-op on purpose: the setting is account-wide.",
            "        if event['RequestType'] == 'Delete':",
            "            _respond(event, context, 'SUCCESS', 'Delete is a no-op')",
            "            return",
            "        x = boto3.client('xray')",
            "        cur = x.get_trace_segment_destination()",
            "        if cur.get('Destination') != 'CloudWatchLogs':",
            "            r = x.update_trace_segment_destination(Destination='CloudWatchLogs')",
            "            print('update returned: %s' % json.dumps(r, default=str))",
            "        # Poll until ACTIVE. The update is async and can even be rejected",
            "        # after responding, so the GET is the only signal worth trusting.",
            "        deadline = time.time() + max(30, (context.get_remaining_time_in_millis() / 1000.0) - 45)",
            "        last = None",
            "        while time.time() < deadline:",
            "            d = x.get_trace_segment_destination()",
            "            last = (d.get('Destination'), d.get('Status'))",
            "            if last == ('CloudWatchLogs', 'ACTIVE'):",
            "                print('transaction search ACTIVE')",
            "                _respond(event, context, 'SUCCESS')",
            "                return",
            "            print('waiting, currently %s' % (last,))",
            "            time.sleep(10)",
            "        _respond(event, context, 'FAILED',",
            "                 'Transaction Search did not reach CloudWatchLogs/ACTIVE in time; last=%s' % (last,))",
            "    except Exception as e:",
            "        _respond(event, context, 'FAILED', reason=str(e))",
          ].join("\n")
        ),
      });
      // The caller needs far more than xray:*, because the call provisions the two
      // reserved span log groups and wires up Application Signals on your behalf. This
      // mirrors the "Prerequisites" policy in the docs; granting less fails part-way
      // through, leaving Transaction Search half-enabled.
      for (const statement of [
        new iam.PolicyStatement({
          // Account-scoped X-Ray configuration calls; no resource-level support.
          actions: [
            "xray:GetTraceSegmentDestination",
            "xray:UpdateTraceSegmentDestination",
            "xray:GetIndexingRules",
            "xray:UpdateIndexingRule",
          ],
          resources: ["*"],
        }),
        new iam.PolicyStatement({
          // Scoped to the two reserved span log groups the call manages.
          actions: ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutRetentionPolicy"],
          resources: [
            `arn:aws:logs:${this.region}:${this.account}:log-group:aws/spans:*`,
            `arn:aws:logs:${this.region}:${this.account}:log-group:/aws/application-signals/data:*`,
          ],
        }),
        new iam.PolicyStatement({
          // PutResourcePolicy is account-scoped (no resource-level support), and
          // DescribeResourcePolicies is needed to read the existing set first.
          actions: ["logs:PutResourcePolicy", "logs:DescribeResourcePolicies"],
          resources: ["*"],
        }),
        new iam.PolicyStatement({
          actions: ["application-signals:StartDiscovery"],
          resources: ["*"],
        }),
        new iam.PolicyStatement({
          // Application Signals needs its service-linked role to exist; GetRole is how
          // the call checks before creating it.
          actions: ["iam:CreateServiceLinkedRole"],
          resources: [
            "arn:aws:iam::*:role/aws-service-role/application-signals.cloudwatch.amazonaws.com/AWSServiceRoleForCloudWatchApplicationSignals",
          ],
          conditions: {
            StringLike: { "iam:AWSServiceName": "application-signals.cloudwatch.amazonaws.com" },
          },
        }),
        new iam.PolicyStatement({
          actions: ["iam:GetRole"],
          resources: [
            "arn:aws:iam::*:role/aws-service-role/application-signals.cloudwatch.amazonaws.com/AWSServiceRoleForCloudWatchApplicationSignals",
          ],
        }),
        new iam.PolicyStatement({
          actions: ["cloudtrail:CreateServiceLinkedChannel"],
          resources: ["arn:aws:cloudtrail:*:*:channel/aws-service-channel/application-signals/*"],
        }),
      ]) {
        transactionSearchFn.addToRolePolicy(statement);
      }

      const transactionSearch = new cdk.CustomResource(this, "TransactionSearchEnable", {
        serviceToken: transactionSearchFn.functionArn,
      });
      // The resource policy must exist first, or X-Ray cannot write the spans it is now
      // being told to send to CloudWatch Logs.
      transactionSearch.node.addDependency(spanIngestionPolicy);

      const gatewayTraceSource = new logs.CfnDeliverySource(this, "GatewayTraceSource", {
        name: `${this.stackName}-gw-traces`,
        logType: "TRACES",
        resourceArn: gateway.gatewayArn,
      });
      // Traces go to X-Ray, which has no destination resource of its own.
      const gatewayTraceDestination = new logs.CfnDeliveryDestination(
        this,
        "GatewayTraceDestination",
        { name: `${this.stackName}-gw-traces-dest`, deliveryDestinationType: "XRAY" }
      );
      const gatewayTraceDelivery = new logs.CfnDelivery(this, "GatewayTraceDelivery", {
        deliverySourceName: gatewayTraceSource.name,
        deliveryDestinationArn: gatewayTraceDestination.attrArn,
      });
      gatewayTraceDelivery.node.addDependency(gatewayTraceSource, gatewayTraceDestination);
      // The XRAY destination is only valid once Transaction Search is ACTIVE, and CFN
      // cannot infer that edge (nothing references the config), so state it explicitly
      // rather than relying on creation order.
      gatewayTraceDestination.node.addDependency(transactionSearch);
      gatewayTraceDelivery.node.addDependency(transactionSearch);
    }

    const harnessRole = new iam.Role(this, "ManagementHarnessRole", {
      assumedBy: new iam.ServicePrincipal("bedrock-agentcore.amazonaws.com", {
        // Confused-deputy protection: only AgentCore acting on this account's own
        // resources may assume the execution role.
        conditions: {
          StringEquals: { "aws:SourceAccount": this.account },
          ArnLike: { "aws:SourceArn": `arn:aws:bedrock-agentcore:${this.region}:${this.account}:*` },
        },
      }),
      description: "Execution role assumed by the FlowAMP management harness.",
    });

    // Model inference, scoped to the one inference profile plus the underlying
    // foundation model in every region the profile can route to.
    harnessRole.addToPrincipalPolicy(
      new iam.PolicyStatement({
        actions: ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
        resources: [inferenceProfileArn, `arn:aws:bedrock:*::foundation-model/${baseModelId}`],
      })
    );
    // The harness pulls its application container from ECR Public at session start.
    harnessRole.addToPrincipalPolicy(
      new iam.PolicyStatement({
        actions: ["ecr-public:GetAuthorizationToken", "sts:GetServiceBearerToken"],
        resources: ["*"],
      })
    );
    harnessRole.addToPrincipalPolicy(
      new iam.PolicyStatement({
        actions: ["bedrock-agentcore:InvokeGateway"],
        resources: [gateway.gatewayArn],
      })
    );
    // AgentCore Memory. A harness enables managed memory by default and provisions the
    // memory resource itself. Without these actions the first InvokeHarness fails with
    // AccessDeniedException on ListEvents, because the harness reads conversation history
    // before it answers. The sample execution-role policy in the AgentCore docs omits
    // memory, so it must be granted explicitly.
    //
    // The memory resource is named `<harnessName>-<suffix>` — NOT `harness_<harnessName>`.
    // The `harness_` prefix applies to the backing runtime and its log group, not to
    // memory, so a pattern built on that prefix never matches and chat fails on the very
    // first message. Scoped to this harness's own memory id, `<name>-` plus exactly ten
    // characters; see sample-agents.ts for why that form, and why not `memory/*`.
    harnessRole.addToPrincipalPolicy(
      new iam.PolicyStatement({
        actions: [
          "bedrock-agentcore:CreateEvent",
          "bedrock-agentcore:GetEvent",
          "bedrock-agentcore:ListEvents",
          "bedrock-agentcore:DeleteEvent",
          "bedrock-agentcore:RetrieveMemoryRecords",
        ],
        resources: [
          `arn:aws:bedrock-agentcore:${this.region}:${this.account}:memory/${MANAGEMENT_HARNESS_NAME}-??????????`,
        ],
      })
    );
    // Observability. A harness runs inside AgentCore Runtime, so its logs land under
    // /aws/bedrock-agentcore/runtimes/*. The metrics and X-Ray actions do not
    // support resource-level permissions, so those need Resource "*" (PutMetricData
    // is fenced to the bedrock-agentcore namespace instead).
    harnessRole.addToPrincipalPolicy(
      new iam.PolicyStatement({
        actions: ["logs:CreateLogGroup", "logs:DescribeLogStreams"],
        resources: [
          `arn:aws:logs:${this.region}:${this.account}:log-group:/aws/bedrock-agentcore/runtimes/*`,
        ],
      })
    );
    harnessRole.addToPrincipalPolicy(
      new iam.PolicyStatement({
        actions: ["logs:DescribeLogGroups"],
        resources: [`arn:aws:logs:${this.region}:${this.account}:log-group:*`],
      })
    );
    // Unified span destination: AgentCore delivers the harness's OTEL spans into the
    // agent's own log group (rather than the shared aws/spans group) only if the execution
    // role can grant X-Ray write access to that group. Without this the traces still
    // exist, but split away from the logs they belong to.
    harnessRole.addToPrincipalPolicy(
      new iam.PolicyStatement({
        actions: ["logs:PutResourcePolicy"],
        resources: [
          `arn:aws:logs:${this.region}:${this.account}:log-group:/aws/bedrock-agentcore/runtimes/*`,
        ],
      })
    );
    harnessRole.addToPrincipalPolicy(
      new iam.PolicyStatement({
        actions: ["logs:CreateLogStream", "logs:PutLogEvents"],
        resources: [
          `arn:aws:logs:${this.region}:${this.account}:log-group:/aws/bedrock-agentcore/runtimes/*:log-stream:*`,
        ],
      })
    );
    harnessRole.addToPrincipalPolicy(
      new iam.PolicyStatement({
        actions: [
          "xray:PutTraceSegments",
          "xray:PutTelemetryRecords",
          "xray:GetSamplingRules",
          "xray:GetSamplingTargets",
        ],
        resources: ["*"],
      })
    );
    harnessRole.addToPrincipalPolicy(
      new iam.PolicyStatement({
        actions: ["cloudwatch:PutMetricData"],
        resources: ["*"],
        conditions: { StringEquals: { "cloudwatch:namespace": "bedrock-agentcore" } },
      })
    );

    const harness = new agentcore.CfnHarness(this, "ManagementHarness", {
      // AWS::BedrockAgentCore::Harness documents a Description property, but the L1 in the
      // pinned aws-cdk-lib does not expose it.
      harnessName: MANAGEMENT_HARNESS_NAME,
      executionRoleArn: harnessRole.roleArn,
      model: {
        bedrockModelConfig: {
          modelId: inferenceProfileId,
          // Always set maxTokens. Left unset, Bedrock reserves the model's maximum output
          // budget per call against the account's token quota, which throttles far earlier
          // than real usage warrants.
          //
          // 8192, matching the scanner's _DEFAULT_MAX_TOKENS and the sample harnesses, so one
          // number governs every agent FlowAMP deploys. A harness turns the ceiling into a
          // terminal MaxTokensReachedException rather than a truncated reply, so a chat answer
          // that overruns it fails outright with no partial text; see sample-agents.ts.
          maxTokens: 8192,
        },
      },
      systemPrompt: [
        {
          text: `You are the FlowAMP assistant. FlowAMP is an agent management platform: it discovers the AI agents
running in an organization's AWS accounts (AgentCore runtimes and harnesses, Bedrock Agents, agents in AWS
Agent Registry, Amazon EKS) and Microsoft Foundry, and governs them. You help operators understand that fleet.
Your tools read FlowAMP's catalog; you cannot change anything.

How FlowAMP describes an agent:
- Operating status, worst first: violation (running or listed without approval), blocked (an enforcement point
  is stopping it: the gate's policy, a quarantine, a budget stop, or a blocking compliance check), unapproved
  (running, awaiting review), stopped (not running), attention (operating, but a non-critical requirement is
  unmet, such as no owner or failing controls), operating (every requirement met). Each status comes with reasons.
- Authorization is a person's decision to approve, suspend or reject an agent. It is not the same as operating:
  an approved agent can still be blocked or need attention. Listing is whether it is published in AWS Agent Registry.
- Enforcement: FlowAMP applies a Cedar gate on AgentCore gateways that denies every call unless the caller is an
  authorized agent it can identify. LOG_ONLY records decisions; ENFORCE denies.
- Compliance evidence comes from AWS Security Hub and AWS Config conformance packs (NIST AI RMF, EU AI Act) on the
  agent's own resources, plus FlowAMP governance checks (owner, approval, listing, guardrail, Responsible AI score).
- Cost is AWS spend from Cost Explorer attributed by the flowamp:agentId tag; model token cost is usually not
  attributed to agents.

Answer from tool data, not assumption, and pick the narrowest tool: getAgent for one agent, getFleetSummary for
counts, the compliance, enforcement and cost tools for those topics, listAgents for filtered lists. A greeting or a
general question about FlowAMP needs no tool. If a tool returns an error or candidates, use them to recover or ask
the user which agent they meant. When the user wants to change something (approve, deny, assign an owner, edit the
blocking list, apply the gate), say where to do it: the agent's panel on the Agents page, the Compliance page, or
the Enforcement page.

Lead with the answer. Keep it under about 200 words unless the user asks for detail; use a short list or table when
it helps, and name agents rather than quoting ids.`,
        },
      ],
      tools: [
        {
          // The tool-type enum is lower_snake_case: remote_mcp | agentcore_browser |
          // agentcore_gateway | inline_function | agentcore_code_interpreter. A
          // SHOUTING_CASE value is rejected by the AWS::EarlyValidation
          // ::PropertyValidation hook at change-set time, not at synth.
          type: "agentcore_gateway",
          name: "agentManagement",
          config: {
            agentCoreGateway: {
              gatewayArn: gateway.gatewayArn,
              // The gateway uses SigV4 inbound auth, so the harness calls it with
              // its own execution-role credentials rather than a stored token.
              outboundAuth: { awsIam: {} },
            },
          },
        },
      ],
      // Restrict the agent to the registry tools served by the gateway. Left unset,
      // allowedTools defaults to "*", which also exposes the harness's built-in `shell`
      // and `file_operations` tools (arbitrary command execution in the session microVM).
      allowedTools: ["@agentManagement/*"],
      // Bound the loop so a runaway reasoning chain cannot burn the account's token
      // budget. Eight iterations is ample for these read-only lookups.
      maxIterations: 8,
      timeoutSeconds: 120,
      // Per-agent cost-allocation tag, so a Cost Explorer group-by lines up with the
      // FinOps dashboard's rows.
      tags: [
        { key: "AgentId", value: "flowamp-management-agent" },
        { key: "BusinessUnit", value: "Platform" },
        { key: "CostCenter", value: "AI-Governance" },
      ],
    });
    // Tracing on its backing runtime: without it the management agent sends no spans, so Agent
    // Observability is empty and its online evaluation never scores a chat.
    enableTraceDelivery(this, "ManagementHarness", harness.attrEnvironmentAgentCoreRuntimeEnvironmentAgentRuntimeArn);
    // Its own cost tag value, not the stack-wide "platform": FinOps attributes Cost Explorer spend
    // by tag value, and "platform" would merge the management agent with FlowAMP's infrastructure.
    cdk.Tags.of(harness).add(COST_TAG_KEY, "flowamp_management_agent", { priority: 200 });
    // The harness resolves gateway tools at create time; make the ordering explicit
    // rather than relying on the gatewayArn reference alone.
    harness.node.addDependency(gateway);

    // ─── AgentCore Runtimes (Strands agents) ───
    // The governance agent (discovery-scanner) is an AgentCore
    // runtime: it is a real Python program, and a harness cannot host custom code. The
    // 3 sample workload agents (claims-triage, supply-chain, request-intake) are optional
    // demo content behind deploySampleAgents and are tool-less harnesses.
    {
      // Imported lazily so the alpha module is only loaded when used. Only Runtime comes
      // from alpha; Harness and Gateway are stable in aws-cdk-lib (imported at the top as
      // `agentcore`), so the two are kept visibly distinct here.
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const agentcoreAlpha = require("@aws-cdk/aws-bedrock-agentcore-alpha");

      // Least-privilege model-invocation policy shared by every runtime.
      const modelInvokeStatement = new iam.PolicyStatement({
        actions: [
          "bedrock:InvokeModel",
          "bedrock:InvokeModelWithResponseStream",
          "bedrock:GetInferenceProfile",
        ],
        resources: [
          inferenceProfileArn,
          `arn:aws:bedrock:*::foundation-model/${baseModelId}`,
          // The governance/sample agents may resolve model ids via inference
          // profiles in any region; scope to this account's profiles + base models.
          `arn:aws:bedrock:*:${this.account}:inference-profile/*`,
        ],
      });

      // Observability env shared by every runtime: activates the AgentCore ADOT pipeline so
      // the runtime injects the OTLP endpoint and the agent's Strands tracer exports spans
      // to aws/spans (Transaction Search). AGENT_OBSERVABILITY_ENABLED is required - without
      // it the runtime never sets OTEL_EXPORTER_OTLP_ENDPOINT, the tracer stays inert, no
      // spans are produced, and AgentCore Evaluations has nothing to score.
      const observabilityEnv: Record<string, string> = {
        AGENT_OBSERVABILITY_ENABLED: "true",
        OTEL_PYTHON_DISTRO: "aws_distro",
        OTEL_PYTHON_CONFIGURATOR: "aws_configurator",
        OTEL_EXPORTER_OTLP_PROTOCOL: "http/protobuf",
      };

      // ── Core governance agent: discovery scanner ──
      // A runtime rather than a harness: it is a Python program with custom tools,
      // DynamoDB writes and cross-account assume-role, whereas a harness runs only a model,
      // prompt and declared tools. The management agent is the ManagementHarness above.
      if (deployGovernanceAgents) {
      // discovery-scanner: enumerates and LLM-classifies real AgentCore runtimes and writes
      // normalized catalog rows. It owns native discovery whenever it is deployed.
      const discoveryScannerBundle = assembleAgentBundle({
        agentDir: path.join(assetsSrc, "agents", "discovery-scanner"),
        sharedDir,
        sharedPackages: ["flowamp_tools", "flowamp_status"],
        stagingRoot: bundleStagingRoot,
        bundleName: "discovery-scanner",
      });
      const discoveryScanner = new agentcoreAlpha.Runtime(this, "DiscoveryScannerRuntime", {
        runtimeName: "flowampDiscoveryScanner",
        // Direct-code deploy: bundle carries main.py, the vendored flowamp_tools
        // package, and all arm64 pip deps (installed by assembleAgentBundle).
        agentRuntimeArtifact: agentcoreAlpha.AgentRuntimeArtifact.fromCodeAsset({
          path: discoveryScannerBundle,
          runtime: agentcoreAlpha.AgentCoreRuntime.PYTHON_3_12,
          entrypoint: ["main.py"],
        }),
        environmentVariables: {
          AGENT_TABLE_NAME: agentTable.tableName,
          FLOWAMP_AGENT_ID: "flowamp_discovery_scanner",
          ENVIRONMENT: "local",
          PORT: "8080",
          ...observabilityEnv,
        },
        description: "FlowAMP discovery scanner — discovers and classifies AgentCore runtimes",
      });
      agentTable.grantReadWriteData(discoveryScanner);
      discoveryScanner.addToRolePolicy(modelInvokeStatement);
      // Unified span destination (agents created after 2026-07-20): AgentCore delivers the runtime's
      // spans into its own log group only if the execution role can put that group's resource
      // policy. Without it every PutResourcePolicy is denied (CloudTrail), no span is delivered and
      // CloudWatch Agent Observability stays empty, with no error in the runtime's own logs.
      discoveryScanner.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ["logs:PutResourcePolicy"],
          resources: [
            `arn:aws:logs:${this.region}:${this.account}:log-group:/aws/bedrock-agentcore/runtimes/flowampDiscoveryScanner-*`,
          ],
        })
      );
      cdk.Tags.of(discoveryScanner).add(COST_TAG_KEY, "flowampDiscoveryScanner");
      // Tracing on, or the scanner sends no spans and its online evaluation never scores a session.
      enableTraceDelivery(this, "DiscoveryScanner", discoveryScanner.agentRuntimeArn);
      // Discovery/enrichment: get runtimes, invoke them for self-description, tag them.
      // These actions support resource-level permissions on the AgentCore `runtime`
      // resource type, so scope them to this account+region's runtimes (and their
      // endpoints) rather than "*". The scanner discovers runtimes it does not know
      // ahead of time, so a runtime-id wildcard within the account is the tightest
      // feasible scope.
      discoveryScanner.addToRolePolicy(
        new iam.PolicyStatement({
          actions: [
            "bedrock-agentcore:GetAgentRuntime",
            "bedrock-agentcore:InvokeAgentRuntime",
            // Read before tag: the scanner reads flowamp:cost-center, and adds flowamp:agentId
            // only where the runtime does not carry one already.
            "bedrock-agentcore:ListTagsForResource",
            "bedrock-agentcore:TagResource",
          ],
          resources: [
            `arn:aws:bedrock-agentcore:${this.region}:${this.account}:runtime/*`,
            `arn:aws:bedrock-agentcore:${this.region}:${this.account}:runtime/*/*`,
          ],
        })
      );
      // Never FlowAMP's own runtimes (flowampDiscoveryScanner and
      // harness_flowamp_management_agent, the runtime backing the management harness):
      // this role's model reads text discovered agents control, so an injected instruction
      // must not be able to drive FlowAMP itself. A name pattern rather than the runtime ARN,
      // which would create a role -> runtime dependency cycle. `*` also matches the
      // `/runtime-endpoint/...` suffix. Explicit Deny wins over the runtime/* Allow above.
      discoveryScanner.addToRolePolicy(
        new iam.PolicyStatement({
          effect: iam.Effect.DENY,
          actions: ["bedrock-agentcore:InvokeAgentRuntime"],
          resources: [
            `arn:aws:bedrock-agentcore:${this.region}:${this.account}:runtime/flowamp*`,
            `arn:aws:bedrock-agentcore:${this.region}:${this.account}:runtime/harness_flowamp*`,
          ],
        })
      );
      // Fleet-enumeration and cross-inventory reads. The List actions do not support
      // resource-level permissions, and bedrock:GetAgent inspects the separate Bedrock
      // Agents Classic inventory. All read-only, so "*" is required.
      discoveryScanner.addToRolePolicy(
        new iam.PolicyStatement({
          actions: [
            "bedrock-agentcore:ListAgentRuntimes",
            // Harnesses must be enumerated as a first-class surface, or a harness is
            // registered under its backing-runtime name (harness_<name>) instead.
            "bedrock-agentcore:ListHarnesses",
            "bedrock-agentcore:GetHarness",
            "bedrock:ListAgents",
            "bedrock:GetAgent",
            // Display only: the account alias is the nearest thing to an account name
            // available from inside the account, so the registry's Account column can read
            // "<id> - <alias>". Discovery works without it (the label stays empty), and the
            // action does not support resource-level permissions.
            "iam:ListAccountAliases",
          ],
          resources: ["*"],
        })
      );
      // Emit the scanner's own operational metric (AgentsDiscovered, in
      // FlowAMP/DiscoveryScanner). The alpha Runtime construct already attaches a
      // PutMetricData statement, but it is conditioned on
      // `cloudwatch:namespace = bedrock-agentcore`, so it authorizes only the AgentCore
      // platform's own metrics and denies ours. PutMetricData has no resource types, so a
      // namespace condition on Resource "*" is the only way to scope it.
      // https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/iam-cw-condition-keys-namespace.html
      discoveryScanner.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ["cloudwatch:PutMetricData"],
          resources: ["*"],
          conditions: {
            StringEquals: { "cloudwatch:namespace": "FlowAMP/DiscoveryScanner" },
          },
        })
      );
      new cdk.CfnOutput(this, "DiscoveryScannerRuntimeArn", {
        value: discoveryScanner.agentRuntimeArn,
      });

      // Invoker Lambda bridging the UI "Discover agents" button to the scanner runtime
      // (which has no API of its own). Wired to POST /discovery/scan below. Fixed name so
      // the function can grant itself invoke via a constructed ARN string: referencing its
      // own .functionArn in its own role policy creates a CloudFormation circular
      // dependency (role -> function -> role).
      const scanInvokerName = `${cdk.Stack.of(this).stackName}-DiscoveryScanInvoker`;
      discoveryScanInvokerFn = new lambda.Function(this, "DiscoveryScanInvokerFn", {
        functionName: scanInvokerName,
        runtime: lambda.Runtime.PYTHON_3_12,
        handler: "index.handler",
        code: lambda.Code.fromAsset(path.join(assetsSrc, "lambda", "discovery-scan-invoker")),
        environment: {
          DISCOVERY_SCANNER_ARN: discoveryScanner.agentRuntimeArn,
          // The invoker returns 202 before the scan runs, so the HTTP response cannot carry
          // the outcome. It stamps the platform sentinel row (agentId=FLOWAMP_PLATFORMS,
          // sk=PLATFORM#native) that GET /discovery/connectors reads back: 'running' before
          // the long invoke, and 'error' when the invoke itself throws, which is precisely
          // the case where the scanner never started and so can report nothing itself.
          AGENT_TABLE_NAME: agentTable.tableName,
        },
        // Sized for the scan, not the API call: the API path returns 202 in under a second,
        // and this ceiling only bounds the async self-invocation that drains the scanner.
        // A scan takes 60-90s on a small fleet and grows with it (batched commits over a large
        // fleet run for minutes). It is longer than the client's 570s read timeout so a
        // silent stall is caught and stamped before the function dies; a scan that keeps
        // streaming past it is simply cut off, with retries off below so it is not re-run.
        timeout: cdk.Duration.seconds(600),
        // Never retried by Lambda. The async self-invocation that drains the scan would
        // otherwise be re-run twice on a failure or timeout (Lambda's default), each retry
        // a second concurrent scan of the same fleet. A failed scan is surfaced on the
        // status row and re-run by an operator or the next schedule, not silently doubled.
        retryAttempts: 0,
      });
      // One action on one row, written as an explicit statement rather than
      // agentTable.grantWriteData: that helper also grants Put/Delete/BatchWrite and extends
      // the resource list to `<table>/index/*`, which this function never touches and which
      // cdk-nag reports as AwsSolutions-IAM5. The stamp swallows its own errors, so
      // without this grant a scan still runs and the failure reporting silently does nothing.
      discoveryScanInvokerFn.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ["dynamodb:UpdateItem"],
          resources: [agentTable.tableArn],
        })
      );
      discoveryScanInvokerFn.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ["bedrock-agentcore:InvokeAgentRuntime"],
          resources: [
            discoveryScanner.agentRuntimeArn,
            `${discoveryScanner.agentRuntimeArn}/*`,
          ],
        })
      );
      // Self-invoke permission: the API path fires an async copy so the long scan runs out
      // of band. Constructed ARN, to avoid the circular dependency that .grantInvoke(self)
      // would introduce.
      discoveryScanInvokerFn.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ["lambda:InvokeFunction"],
          resources: [
            `arn:aws:lambda:${this.region}:${this.account}:function:${scanInvokerName}`,
          ],
        })
      );

      // The scanner owns in-account discovery, and the 6-hourly connector sync skips it, so
      // without this rule an in-account agent's platform reading goes stale 13 hours after the
      // last Discover and its status shows "?". Every 6 hours keeps two attempts inside that
      // window. `scheduled` makes the invoker claim the status row atomically and stand down
      // when a scan is already running, so the schedule never doubles a scan.
      new events.Rule(this, "DiscoveryScanSchedule", {
        schedule: events.Schedule.rate(cdk.Duration.hours(6)),
        description: "Run the AgentCore discovery-scanner every 6 hours (in-account discovery and platform run state)",
      }).addTarget(new targets.LambdaFunction(discoveryScanInvokerFn, {
        event: events.RuleTargetInput.fromObject({ async_scan: true, scheduled: true }),
      }));

      // ── AgentCore Online Evaluations (provisioned at runtime) ──
      // An online-eval config samples an agent runtime's traces and scores them with
      // built-in LLM-as-a-Judge evaluators. It cannot be created at deploy time: the eval
      // control plane validates that the agent's trace log group already exists, and that
      // group's name carries a runtime-id suffix that only exists once the agent has run.
      // The eval-provisioner Lambda below therefore discovers the live log groups and
      // service.name and calls CreateOnlineEvaluationConfig on demand via
      // POST /evaluations/enable. Judge invocations cost tokens, so this is opt-in.
      //
      // The role below is what the eval service assumes for each config: read agent traces,
      // write the results log group, emit EMF metrics, invoke the judge model. Always
      // created so the provisioner can pass its ARN.
      const evalExecutionRole = new iam.Role(this, "EvaluationsExecutionRole", {
        assumedBy: new iam.ServicePrincipal("bedrock-agentcore.amazonaws.com"),
        description: "Execution role for AgentCore online evaluations (reads traces, writes results, invokes judge model)",
      });
      // DescribeLogGroups is a list op - no resource-level scoping, must be "*".
      evalExecutionRole.addToPolicy(
        new iam.PolicyStatement({
          actions: ["logs:DescribeLogGroups"],
          resources: ["*"],
        })
      );
      // Read agent traces. Log-group query APIs require both the bare log-group ARN and its
      // ":*" (log-stream) form; the eval control plane rejects a role that lacks either.
      evalExecutionRole.addToPolicy(
        new iam.PolicyStatement({
          actions: ["logs:StartQuery", "logs:GetQueryResults", "logs:GetLogEvents", "logs:FilterLogEvents"],
          resources: [
            `arn:aws:logs:${this.region}:${this.account}:log-group:/aws/bedrock-agentcore/*`,
            `arn:aws:logs:${this.region}:${this.account}:log-group:/aws/bedrock-agentcore/*:*`,
            `arn:aws:logs:${this.region}:${this.account}:log-group:aws/spans`,
            `arn:aws:logs:${this.region}:${this.account}:log-group:aws/spans:*`,
          ],
        })
      );
      // Read the Transaction Search field-index policy and fields on aws/spans, which the
      // eval service needs to query spans. List-style actions, so "*".
      evalExecutionRole.addToPolicy(
        new iam.PolicyStatement({
          actions: ["logs:DescribeIndexPolicies", "logs:GetLogGroupFields", "logs:DescribeFieldIndexes"],
          resources: ["*"],
        })
      );
      // Write evaluation results.
      evalExecutionRole.addToPolicy(
        new iam.PolicyStatement({
          actions: ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
          resources: [`arn:aws:logs:${this.region}:${this.account}:log-group:/aws/bedrock-agentcore/evaluations/*`],
        })
      );
      // Emit EMF metrics (namespace Bedrock-AgentCore/Evaluations).
      evalExecutionRole.addToPolicy(
        new iam.PolicyStatement({ actions: ["cloudwatch:PutMetricData"], resources: ["*"] })
      );
      // Invoke the judge foundation model / inference profile.
      evalExecutionRole.addToPolicy(
        new iam.PolicyStatement({
          actions: ["bedrock:InvokeModel"],
          resources: [
            "arn:aws:bedrock:*::foundation-model/*",
            `arn:aws:bedrock:*:${this.account}:inference-profile/*`,
          ],
        })
      );

      // Provisioner Lambda: on POST /evaluations/enable it discovers each core agent's
      // live `-DEFAULT` runtime log group + service.name from CloudWatch and calls
      // bedrock-agentcore-control create_online_evaluation_config (idempotent - lists
      // first, skips/reactivates existing). POST /evaluations/disable flips them DISABLED.
      evalProvisionerFn = new lambda.Function(this, "EvalProvisionerFn", {
        runtime: lambda.Runtime.PYTHON_3_12,
        handler: "index.handler",
        code: lambda.Code.fromAsset(path.join(assetsSrc, "lambda", "eval-provisioner")),
        environment: {
          EVAL_EXECUTION_ROLE_ARN: evalExecutionRole.roleArn,
          EVAL_SERVICE_NAMES: "harness_flowamp_management_agent,flowampDiscoveryScanner",
        },
        timeout: cdk.Duration.seconds(120),
      });
      evalProvisionerFn.addToRolePolicy(
        new iam.PolicyStatement({
          // The API is on the `bedrock-agentcore-control` client, but the IAM action
          // namespace is `bedrock-agentcore:`, not `bedrock-agentcore-control:`.
          actions: [
            "bedrock-agentcore:CreateOnlineEvaluationConfig",
            "bedrock-agentcore:ListOnlineEvaluationConfigs",
            "bedrock-agentcore:UpdateOnlineEvaluationConfig",
            "bedrock-agentcore:GetOnlineEvaluationConfig",
          ],
          // "*" is required: CreateOnlineEvaluationConfig and ListOnlineEvaluationConfigs
          // have no resource type in the AgentCore IAM reference, and the config ids used by
          // Update/Get are AWS-assigned at create time, so they are unknown at synth. Because
          // Update therefore reaches every config in the account, the handler only ever
          // touches the exact config names it creates. No Delete: nothing deletes a config.
          resources: ["*"],
        })
      );
      // Discover the real runtime log-group names.
      evalProvisionerFn.addToRolePolicy(
        new iam.PolicyStatement({ actions: ["logs:DescribeLogGroups"], resources: ["*"] })
      );
      // CreateOnlineEvaluationConfig validates at create time that it can query the agent's
      // spans, which live in the Transaction Search index on `aws/spans`. The caller (this
      // Lambda role, not just the eval execution role) must therefore be able to read that
      // log group's field-index policy and fields and query the source groups, or the create
      // fails with "Access denied when accessing index policy for aws/spans". List-style
      // index/describe actions do not support resource scoping, hence "*".
      evalProvisionerFn.addToRolePolicy(
        new iam.PolicyStatement({
          actions: [
            "logs:DescribeIndexPolicies",
            "logs:GetLogGroupFields",
            "logs:DescribeFieldIndexes",
            "logs:StartQuery",
            "logs:GetQueryResults",
            "logs:GetLogEvents",
            "logs:FilterLogEvents",
          ],
          resources: ["*"],
        })
      );
      // Pass the eval execution role to the control plane when creating a config.
      evalProvisionerFn.addToRolePolicy(
        new iam.PolicyStatement({ actions: ["iam:PassRole"], resources: [evalExecutionRole.roleArn] })
      );

      } // end governance agents (deployGovernanceAgents)

      // ── Standalone sample agents (real discoverable workloads) ──
      // Tool-less harnesses, defined once in ./sample-agents so TeamStack and the standalone
      // SampleAgentsStack cannot drift apart.
      if (deploySampleAgents) {
        const sampleArns = SAMPLE_AGENTS.map((def) =>
          addSampleHarness(this, def, {
            region: this.region,
            account: this.account,
            inferenceProfileId,
            modelInvokeStatement,
            costTagKey: COST_TAG_KEY,
          })
        );
        new cdk.CfnOutput(this, "SampleAgentHarnessArns", {
          value: cdk.Fn.join(",", sampleArns),
          description: "ARNs of the 3 sample workload harnesses.",
        });
      } // end sample agents (deploySampleAgents)
    } // end AgentCore toolchain block

    // ─── API Gateway: Frontend → management harness ───
    // Chat runs as a job: POST queues it and the function invokes itself asynchronously to run
    // it, so a turn longer than API Gateway's 29 s limit still completes. The name is fixed so
    // the self-invoke grant can name it without a circular reference to the function's own ARN.
    const apiFnName = `${cdk.Stack.of(this).stackName}-ChatHandler`;
    const apiFn = new lambda.Function(this, "ApiHandlerFn", {
      functionName: apiFnName,
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: "index.handler",
      code: lambda.Code.fromAsset(path.join(assetsSrc, "lambda", "api-handler")),
      environment: {
        HARNESS_ARN: harness.attrArn,
        // Chat jobs and each user's conversation history (FLOWAMP_CHAT#<sub>).
        AGENT_TABLE_NAME: agentTable.tableName,
      },
      // Above the harness's own 120 s turn timeout.
      timeout: cdk.Duration.seconds(180),
      // Never retried: a retried job would run the same question through the agent twice.
      retryAttempts: 0,
    });
    apiFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["lambda:InvokeFunction"],
        resources: [`arn:aws:lambda:${this.region}:${this.account}:function:${apiFnName}`],
      })
    );

    // InvokeHarness requires both bedrock-agentcore:InvokeHarness and
    // bedrock-agentcore:InvokeAgentRuntime on the harness ARN: a harness is a managed
    // abstraction over a runtime, and the call authorizes against both. Granting only
    // InvokeHarness yields AccessDenied.
    apiFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "bedrock-agentcore:InvokeHarness",
          "bedrock-agentcore:InvokeAgentRuntime",
        ],
        resources: [harness.attrArn],
      })
    );
    // Lets the chat handler update_item the COST#/INFO rows for the live ledger.
    agentTable.grantReadWriteData(apiFn);

    // ─── Lambda: Data Handler (REST backend for the UI) ───
    // Serves the UI's read routes, the registry write routes, and the append-only audit
    // event rows those writes produce, so it is granted read+write on the table.
    const dataHandlerFn = new lambda.Function(this, "DataHandlerFn", {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: "index.handler",
      code: statusAwareCode("data-handler"),
      environment: {
        // Re-apply the enforcement gate after an approve/deny (async invoke of the discovery handler).
        ENFORCEMENT_WRITE_ENABLED: enableEnforcementWrite ? "true" : "false",
        DISCOVERY_FN_NAME: discoveryFnName,
        AGENT_TABLE_NAME: agentTable.tableName,
        // Online-evaluations wiring. Results land in
        // `/aws/bedrock-agentcore/evaluations/results/<config-id>`, and the config id is
        // assigned on create, so the handler discovers the group under this prefix via
        // logs:DescribeLogGroups rather than a hard-coded name.
        EVAL_RESULTS_LOG_GROUP_PREFIX: "/aws/bedrock-agentcore/evaluations/results/",
        // EMF metrics namespace AgentCore publishes evaluator scores under, keyed by
        // evaluator name + config id.
        EVAL_METRIC_NAMESPACE: "Bedrock-AgentCore/Evaluations",
        // OTEL service.name values of the evaluated core agents. For the management agent
        // this is the harness's backing runtime name (harness_<harnessName>), which is what
        // AgentCore uses for its log group and OTEL service.name, not the harness name.
        EVAL_SERVICE_NAMES: "harness_flowamp_management_agent,flowampDiscoveryScanner",
      },
      timeout: cdk.Duration.seconds(30),
    });
    agentTable.grantReadWriteData(dataHandlerFn);
    if (enableEnforcementWrite) {
      dataHandlerFn.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ["lambda:InvokeFunction"],
          resources: [`arn:aws:lambda:${this.region}:${this.account}:function:${discoveryFnName}`],
        })
      );
    }
    // Read evaluation results. Granted unconditionally so the UI readiness check works even
    // when evaluations are off: query the results log groups, read the EMF score metrics,
    // and probe X-Ray Transaction Search (a trace-segment destination of CloudWatch Logs is
    // the AgentCore evaluations readiness signal).
    dataHandlerFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "logs:StartQuery",
          "logs:GetQueryResults",
          "logs:FilterLogEvents",
        ],
        resources: [
          `arn:aws:logs:${this.region}:${this.account}:log-group:/aws/bedrock-agentcore/*`,
          `arn:aws:logs:${this.region}:${this.account}:log-group:/aws/bedrock-agentcore/*:*`,
          // aws/spans (Transaction Search) - the readiness spansPresent probe filters it.
          `arn:aws:logs:${this.region}:${this.account}:log-group:aws/spans`,
          `arn:aws:logs:${this.region}:${this.account}:log-group:aws/spans:*`,
        ],
      })
    );
    // DescribeLogGroups is a list operation and does not support resource-level scoping, so
    // it must be granted on "*". The readiness check's trafficPresent and resultsLogGroup
    // probes depend on it.
    dataHandlerFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["logs:DescribeLogGroups"],
        resources: ["*"],
      })
    );
    dataHandlerFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["cloudwatch:GetMetricData", "cloudwatch:ListMetrics"],
        resources: ["*"],
      })
    );
    dataHandlerFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["xray:GetTraceSegmentDestination"],
        resources: ["*"],
      })
    );
    // List existing online-eval configs so the readiness check knows whether any
    // config has been provisioned (configPresent) and the fleet view can label them.
    dataHandlerFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "bedrock-agentcore:ListOnlineEvaluationConfigs",
          "bedrock-agentcore:GetOnlineEvaluationConfig",
        ],
        resources: ["*"],
      })
    );
    // Re-read one agent's platform run state on activation, so an approval is not granted
    // against a reading from the last scheduled discovery. Read-only, one agent per human
    // action. Scoped to "*" because the target is whichever agent the reviewer is approving,
    // which is unknown at synth time. Same-account only: cross-account and Foundry agents
    // fall back to the stored sample, which the UI labels with its age.
    dataHandlerFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "bedrock-agentcore:GetAgentRuntime",
          "bedrock-agentcore:GetHarness",
          "bedrock:GetAgent",
        ],
        resources: ["*"],
      })
    );

    // Access log group for the API stage (Checkov CKV_AWS_76).
    const apiAccessLogs = new logs.LogGroup(this, "AgentApiAccessLogs", {
      retention: logs.RetentionDays.ONE_MONTH,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    // ─── S3 + CloudFront (created before the API so CORS can scope to the CloudFront origin) ───
    // Both stay undefined under `-c deployUi=false`; the API below falls back to a wildcard
    // CORS origin and the DemoUrl output is dropped.
    let siteBucket: s3.Bucket | undefined;
    let distribution: cloudfront.Distribution | undefined;
    if (deployUi) {
    siteBucket = new s3.Bucket(this, "DemoSiteBucket", {
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      // Not autoDeleteObjects: that helper empties the bucket once, which cannot work for a
      // bucket that is its own server-access-log target, since its own DELETE calls generate
      // log records S3 delivers back afterwards. SiteBucketDrain below handles this instead.
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      // Deny non-TLS requests via the bucket policy (cdk-nag AwsSolutions-S10 /
      // Checkov CKV_AWS_18). CloudFront already redirects viewers to HTTPS; this
      // enforces it at the bucket layer too.
      enforceSSL: true,
      // Server access logging (Checkov CKV_AWS_18). Logs to a prefix in the same
      // bucket to avoid spawning a second log bucket that trips the same finding.
      serverAccessLogsPrefix: "access-logs/",
      lifecycleRules: [
        {
          // Expire access logs after 7 days, which also keeps an abandoned bucket bounded if
          // a teardown is interrupted.
          id: "expire-access-logs",
          prefix: "access-logs/",
          expiration: cdk.Duration.days(7),
        },
      ],
    });

    // ─── Site bucket drain (replaces autoDeleteObjects) ───
    // On stack Delete, switch off the bucket's own access logging and then empty it, sweeping
    // until two consecutive passes come back clean so any log records already in flight are
    // collected. Bounded by the Lambda's remaining time, holding back a reserve so there is
    // always room to answer CloudFormation. Does nothing on Create or Update.
    const siteDrainFn = new lambda.Function(this, "SiteBucketDrainFn", {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: "index.handler",
      // Access-log delivery can lag well behind the last request, so allow time for the
      // in-flight queue to drain rather than the 3s default.
      timeout: cdk.Duration.minutes(14),
      code: lambda.Code.fromInline(
        [
          "import json, time, urllib.request",
          "import boto3",
          "",
          "def _respond(event, context, status, reason=None):",
          "    body = json.dumps({",
          "        'Status': status,",
          "        'Reason': reason or ('See CloudWatch log stream: ' + context.log_stream_name),",
          "        'PhysicalResourceId': event.get('PhysicalResourceId') or 'site-bucket-drain',",
          "        'StackId': event['StackId'],",
          "        'RequestId': event['RequestId'],",
          "        'LogicalResourceId': event['LogicalResourceId'],",
          "        'Data': {},",
          "    }).encode('utf-8')",
          "    req = urllib.request.Request(event['ResponseURL'], data=body, method='PUT')",
          "    req.add_header('content-type', '')",
          "    req.add_header('content-length', str(len(body)))",
          "    urllib.request.urlopen(req, timeout=30)",
          "",
          "def _empty_once(s3, bucket):",
          "    removed = 0",
          "    # Delete versions AND delete-markers too: a versioned bucket is not empty",
          "    # until both are gone, and S3 rejects the bucket delete otherwise.",
          "    for api, key in (('list_object_versions', 'Versions'),",
          "                     ('list_object_versions', 'DeleteMarkers'),",
          "                     ('list_objects_v2', 'Contents')):",
          "        try:",
          "            paginator = s3.get_paginator(api)",
          "            for page in paginator.paginate(Bucket=bucket):",
          "                objs = [{'Key': o['Key'], **({'VersionId': o['VersionId']} if 'VersionId' in o else {})}",
          "                        for o in page.get(key, [])]",
          "                for i in range(0, len(objs), 1000):",
          "                    s3.delete_objects(Bucket=bucket, Delete={'Objects': objs[i:i+1000]})",
          "                removed += len(objs)",
          "        except Exception as exc:",
          "            print('sweep pass on %s via %s/%s: %s' % (bucket, api, key, exc))",
          "    return removed",
          "",
          "def handler(event, context):",
          "    try:",
          "        if event['RequestType'] != 'Delete':",
          "            _respond(event, context, 'SUCCESS', 'Nothing to do on ' + event['RequestType'])",
          "            return",
          "        bucket = event['ResourceProperties']['BucketName']",
          "        s3 = boto3.client('s3')",
          "        # Switch off server access logging before sweeping. This bucket is its",
          "        # own log target, so while logging is on the sweep's own DELETE calls",
          "        # generate records S3 delivers back into it. Removing the log",
          "        # configuration turns an endless stream into a finite queue.",
          "        try:",
          "            s3.put_bucket_logging(Bucket=bucket, BucketLoggingStatus={})",
          "            print('disabled server access logging on %s' % bucket)",
          "        except Exception as exc:",
          "            # Non-fatal: the sweep still runs, it just has to out-wait deliveries.",
          "            print('could not disable logging on %s (continuing): %s' % (bucket, exc))",
          "        pause, reserve_ms, clean, attempt = 15, 45000, 0, 0",
          "        while context.get_remaining_time_in_millis() > reserve_ms + pause * 1000:",
          "            attempt += 1",
          "            removed = _empty_once(s3, bucket)",
          "            clean = clean + 1 if removed == 0 else 0",
          "            print('sweep %d removed %d (clean streak %d)' % (attempt, removed, clean))",
          "            if clean >= 2:",
          "                _respond(event, context, 'SUCCESS', 'Drained after %d pass(es)' % attempt)",
          "                return",
          "            time.sleep(pause)",
          "        # Out of time. Report SUCCESS anyway: failing here would leave the stack",
          "        # in DELETE_FAILED, which is worse than a bucket the 7-day lifecycle rule",
          "        # will empty. CloudFormation will surface the bucket delete failure itself.",
          "        _respond(event, context, 'SUCCESS', 'Stopped on time budget after %d pass(es)' % attempt)",
          "    except Exception as exc:",
          "        print('drain failed: %s' % exc)",
          "        _respond(event, context, 'SUCCESS', 'Drain error (non-fatal): %s' % exc)",
        ].join("\n")
      ),
    });
    siteBucket.grantRead(siteDrainFn);
    siteDrainFn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "s3:ListBucket",
          "s3:ListBucketVersions",
          "s3:DeleteObject",
          "s3:DeleteObjectVersion",
          // Needed to switch off this bucket's own access logging before sweeping (see the
          // handler). Without it the drain races an asynchronous log delivery it cannot
          // outrun.
          "s3:PutBucketLogging",
        ],
        resources: [siteBucket.bucketArn, `${siteBucket.bucketArn}/*`],
      })
    );
    const siteDrain = new cdk.CustomResource(this, "SiteBucketDrain", {
      serviceToken: siteDrainFn.functionArn,
      properties: { BucketName: siteBucket.bucketName },
    });
    // The drain must run before the bucket is deleted. CloudFormation deletes in reverse
    // dependency order, so having the drain depend on the bucket is what puts the drain
    // first on the way down.
    siteDrain.node.addDependency(siteBucket);

    distribution = new cloudfront.Distribution(this, "DemoDistribution", {
      defaultBehavior: {
        origin: origins.S3BucketOrigin.withOriginAccessControl(siteBucket),
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
      },
      defaultRootObject: "agent-management.html",
    });
    // Do NOT add `distribution.node.addDependency(siteDrain)` to force the distribution to
    // delete before the drain. The origin access control makes the bucket policy depend on
    // the distribution, and the drain depends on the bucket, so that edge closes a cycle and
    // synth fails with a circular dependency. Teardown ordering is handled inside the drain
    // instead: it switches access logging off before sweeping, so the bucket cannot refill
    // while the distribution is still being deleted.

    } // end web UI (deployUi)

    // With the UI deployed, it is served from CloudFront and calls this API cross-origin, so
    // the CloudFront distribution domain is the only legitimate origin. Scoping to it
    // (instead of Cors.ALL_ORIGINS) follows least-privilege for CORS.
    //
    // With `-c deployUi=false` there is no distribution and no origin to name: whoever
    // hosts the front end does so outside this stack, at an address unknown at synth time.
    // The fallback is a wildcard rather than a guess, which is safe here because CORS is not
    // what protects this API. Every data route carries the Cognito authorizer, the browser
    // sends no ambient credentials (a wildcard origin cannot be combined with
    // Access-Control-Allow-Credentials, and the UI authenticates with a bearer IdToken, not
    // a cookie), so a page on another origin still has no token to call with. The preflight
    // is kept rather than dropped so a self-hosted front end works at all; dropping it would
    // remove every OPTIONS method and block any browser client outright.
    const allowedOrigins = distribution
      ? [`https://${distribution.distributionDomainName}`]
      : apigateway.Cors.ALL_ORIGINS;

    // The handlers' own responses carry the same origin the preflight allows, not "*".
    const corsAllowOrigin = distribution ? `https://${distribution.distributionDomainName}` : "*";
    for (const fn of [apiFn, dataHandlerFn, discoveryFn, raiScorerFn, evalProvisionerFn, discoveryScanInvokerFn]) {
      fn?.addEnvironment("CORS_ALLOW_ORIGIN", corsAllowOrigin);
    }

    const api = new apigateway.RestApi(this, "AgentApi", {
      restApiName: "Agent Management API",
      defaultCorsPreflightOptions: {
        allowOrigins: allowedOrigins,
        // Must list every method any route accepts. The connector configuration API uses
        // PUT to save and DELETE to remove; omitting them here makes the browser's
        // preflight reject the request before it is sent, so the call never reaches API
        // Gateway and the UI reports a failure with no HTTP status to explain it.
        allowMethods: ["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allowHeaders: ["Content-Type", "Authorization"],
      },
      deployOptions: {
        accessLogDestination: new apigateway.LogGroupLogDestination(apiAccessLogs),
        accessLogFormat: apigateway.AccessLogFormat.jsonWithStandardFields(),
      },
    });

    // The RestApi construct auto-creates a CloudWatch logging role and an
    // ApiGateway::Account resource, both of which CDK defaults to
    // DeletionPolicy/UpdateReplacePolicy: Retain. Retained resources can block redeployment
    // retries, so force them to Delete. CloudWatchRole is an L2 construct (use its
    // defaultChild); Account is itself the L1 CfnResource (use it directly).
    for (const child of [
      api.node.tryFindChild("CloudWatchRole"),
      api.node.tryFindChild("Account"),
    ]) {
      if (!child) continue;
      const cfn = (child instanceof cdk.CfnResource
        ? child
        : child.node.defaultChild) as cdk.CfnResource | undefined;
      cfn?.applyRemovalPolicy(cdk.RemovalPolicy.DESTROY);
    }

    // Gate every data route behind the Cognito user pool. The UI obtains an IdToken
    // via USER_PASSWORD_AUTH and sends it as `Authorization: Bearer <token>`.
    const apiAuthorizer = new apigateway.CognitoUserPoolsAuthorizer(this, "ApiAuthorizer", {
      cognitoUserPools: [userPool],
    });
    const authedMethodOptions: apigateway.MethodOptions = {
      authorizer: apiAuthorizer,
      authorizationType: apigateway.AuthorizationType.COGNITO,
    };

    // POST /chat queues a turn (202 + jobId); GET /chat?jobId= polls it; GET /chat?view=conversations
    // and ?conversation= read the caller's history. All Cognito-authorized, and every read is keyed
    // by the caller's own Cognito sub, so a user only ever reaches their own jobs and history.
    const chatResource = api.root.addResource("chat");
    chatResource.addMethod("POST", new apigateway.LambdaIntegration(apiFn), authedMethodOptions);
    chatResource.addMethod("GET", new apigateway.LambdaIntegration(apiFn), authedMethodOptions);
    // DELETE /chat?conversation= removes one of the caller's own conversations from their history.
    chatResource.addMethod("DELETE", new apigateway.LambdaIntegration(apiFn), authedMethodOptions);

    // ─── Data API (REST backend for the UI) ───
    // Read routes the single-page UI calls directly (entity rows from the table). Kept
    // separate from agent-handler, which serves the harness's MCP tools. The write routes
    // also append audit EVENT# rows, which GET /events reads back on this same handler.
    const dataIntegration = new apigateway.LambdaIntegration(dataHandlerFn);
    let agentsResource: apigateway.Resource | undefined;
    let evaluationsResource: apigateway.Resource | undefined;
    // "compliance" serves the evidence views (?view=evidence|agents). "evaluations" is
    // fleet-wide online-evaluation scores plus readiness.
    // "enforcement" lists the gateways FlowAMP found as enforcement points (read-only).
    for (const name of ["agents", "compliance", "aops", "access", "events", "costs", "evaluations", "enforcement"]) {
      const r = api.root.addResource(name);
      r.addMethod("GET", dataIntegration, authedMethodOptions);
      if (name === "agents") agentsResource = r;
      if (name === "evaluations") evaluationsResource = r;
    }
    // GET /evaluations/readiness reports whether AgentCore online evaluations can run (X-Ray
    // Transaction Search enabled, config present), so the UI can show a preflight state
    // instead of an empty grid.
    evaluationsResource!.addResource("readiness").addMethod("GET", dataIntegration, authedMethodOptions);
    // POST /evaluations/enable and /disable create (or flip ENABLED/DISABLED) one online-eval
    // config per core agent, discovering each agent's runtime-id-suffixed trace log group at
    // call time. Synchronous, since list+create is well under API Gateway's 29s cap. Only
    // wired when the provisioner is deployed.
    if (evalProvisionerFn) {
      const evalProvisionerIntegration = new apigateway.LambdaIntegration(evalProvisionerFn);
      evaluationsResource!.addResource("enable").addMethod("POST", evalProvisionerIntegration, authedMethodOptions);
      evaluationsResource!.addResource("disable").addMethod("POST", evalProvisionerIntegration, authedMethodOptions);
    }

    // Write routes on the agents resource: register, field update, lifecycle.
    agentsResource!.addMethod("POST", dataIntegration, authedMethodOptions);
    const agentIdResource = agentsResource!.addResource("{agentId}");
    agentIdResource.addMethod("PATCH", dataIntegration, authedMethodOptions);
    agentIdResource.addResource("lifecycle").addMethod("POST", dataIntegration, authedMethodOptions);
    // GET /agents/{agentId}/evidence: Security Hub and Config conformance pack results for one agent.
    agentIdResource.addResource("evidence").addMethod("GET", dataIntegration, authedMethodOptions);
    // GET /agents/{agentId}/evaluations → online-evaluation scores for one agent.
    agentIdResource.addResource("evaluations").addMethod("GET", dataIntegration, authedMethodOptions);

    // AI Inventory (its own module, cdk/lib/ai-inventory.ts): Security Hub's AI inventory joined to
    // the catalog. On by default; -c enableAiInventory=false leaves it out.
    if (this.node.tryGetContext("enableAiInventory") !== "false") {
      new AiInventory(this, "AiInventory", {
        table: agentTable,
        api,
        methodOptions: authedMethodOptions,
        codeDir: AI_INVENTORY_CODE(assetsSrc),
        adminGroupName,
        corsAllowOrigin,
      });
    }

    // RAI scoring route: on-demand re-score triggered from the UI. The same
    // rai-scorer Lambda also runs on the daily EventBridge schedule above; its
    // handler detects API Gateway invocation and returns a proxy response.
    api.root
      .addResource("rai")
      .addResource("score")
      .addMethod("POST", new apigateway.LambdaIntegration(raiScorerFn), authedMethodOptions);

    // Discovery API routes
    const discoveryResource = api.root.addResource("discovery");
    const discoveryIntegration = new apigateway.LambdaIntegration(discoveryFn);
    discoveryResource.addResource("sync").addMethod("POST", discoveryIntegration, authedMethodOptions);
    discoveryResource.addResource("status").addMethod("GET", discoveryIntegration, authedMethodOptions);
    discoveryResource
      .addResource("platforms")
      .addMethod("GET", discoveryIntegration, authedMethodOptions);

    // Connector configuration API, served by discoveryFn so that the handler writing a
    // credential is the one reading it back on the scheduled sync; splitting them would
    // duplicate the Secrets Manager grant above.
    //
    // {platform} is a path parameter, so the child resource is added once and the methods
    // hang off it. API Gateway rejects a second resource with the same path part on the same
    // parent, so calling addResource("{platform}") per method fails at synth.
    const connectorsResource = discoveryResource.addResource("connectors");
    // GET /discovery/connectors returns every configured connector, redacted: the response
    // reports only whether a credential is set, never the credential.
    connectorsResource.addMethod("GET", discoveryIntegration, authedMethodOptions);
    const connectorPlatformResource = connectorsResource.addResource("{platform}");
    // PUT is an upsert rather than POST-then-PATCH: there is at most one config per
    // platform, and the client secret is optional on update so an operator can change
    // the endpoint without re-entering credentials.
    connectorPlatformResource.addMethod("PUT", discoveryIntegration, authedMethodOptions);
    // DELETE removes the config row and the secret together, so a removed connector
    // leaves no orphaned credential behind.
    connectorPlatformResource.addMethod("DELETE", discoveryIntegration, authedMethodOptions);
    // POST /discovery/connectors/{platform}/test proves the stored credentials can reach the
    // platform, so a misconfiguration surfaces here rather than as a silently empty scheduled
    // sync hours later. Synchronous: one token mint plus one list call is well inside API
    // Gateway's 29s cap.
    connectorPlatformResource
      .addResource("test")
      .addMethod("POST", discoveryIntegration, authedMethodOptions);
    // POST /discovery/connectors/enforcement/apply starts applying the enforcement gate (202; the
    // apply runs asynchronously because policies take tens of seconds to settle). Admin only, and a
    // no-op unless -c enableEnforcementWrite=true.
    connectorPlatformResource
      .addResource("apply")
      .addMethod("POST", discoveryIntegration, authedMethodOptions);

    // POST /discovery/scan invokes the AgentCore discovery-scanner, and is only wired when
    // that runtime is deployed. The UI's Discover button prefers this over /discovery/sync so
    // it triggers native discovery plus LLM classification.
    if (discoveryScanInvokerFn) {
      discoveryResource
        .addResource("scan")
        .addMethod(
          "POST",
          new apigateway.LambdaIntegration(discoveryScanInvokerFn),
          authedMethodOptions
        );
    }

    // ─── Deploy the static UI to the site bucket (bucket + distribution defined above) ───
    // Skipped entirely under `-c deployUi=false`: there is no bucket to deploy into. It has
    // to be here rather than up with the bucket because config.js carries the API URL.
    if (siteBucket) {
    new s3deploy.BucketDeployment(this, "DeploySite", {
      sources: [
        s3deploy.Source.asset(path.join(assetsSrc, "site")),
        s3deploy.Source.data(
          "config.js",
          `window.CHAT_API_URL="${api.url}chat";\n` +
            `window.COGNITO={ userPoolId:"${userPool.userPoolId}", clientId:"${userPoolClient.userPoolClientId}", region:"${this.region}" };\n` +
            // Tells the UI the AgentCore discovery-scanner route exists, so the Discover
            // button targets POST /discovery/scan instead of /discovery/sync.
            `window.DISCOVERY_SCAN_ENABLED=${discoveryScanInvokerFn ? "true" : "false"};\n` +
            // Shows the Labs section (demo and simulated pages) only on a stack seeded with
            // sample data, so a real deployment never presents invented agents or metrics.
            `window.SEED_SAMPLE_DATA=${seedSampleData ? "true" : "false"};`
        ),
      ],
      destinationBucket: siteBucket,
      // The bucket writes its own server-access records into `access-logs/`. Prune defaults to
      // true, which would try to delete every object not in the source asset (all the
      // accumulated logs), and because logging keeps adding objects during the sync the delete
      // set never drains and the deploy Lambda times out. Excluding the prefix keeps prune
      // working for the UI files.
      exclude: ["access-logs/*"],
      // `distribution`/`distributionPaths` are not passed. They only trigger a post-upload
      // CloudFront invalidation, which forces CDK to attach cloudfront:CreateInvalidation on
      // Resource:"*" to the deploy role (Checkov CKV_AWS_111). The bucket is populated into a
      // fresh, empty-cache distribution at provision time, so there is nothing to invalidate.
      // After any later UI change, invalidate manually.
    });
    } // end static UI upload (deployUi)

    // ─── Outputs ───
    // DemoUrl is omitted under `-c deployUi=false`, the same way SampleAgentHarnessArns and
    // the scanner ARNs are omitted when their own flags are off: an output naming a URL that
    // does not resolve is worse than no output.
    if (distribution) {
      new cdk.CfnOutput(this, "DemoUrl", {
        value: `https://${distribution.distributionDomainName}`,
        description: "Agent Management Platform URL",
      });
    } else {
      // The operator now has to host the front end themselves, so tell them what origin the
      // API's CORS preflight advertises; a mismatch here is otherwise only visible as a
      // blocked request in a browser console.
      new cdk.CfnOutput(this, "ApiAllowedOrigin", {
        value: allowedOrigins.join(","),
        description:
          "Origin(s) the API's CORS preflight allows. No UI is deployed (deployUi=false); " +
          "host assetsSrc/site yourself and point it at ApiUrl.",
      });
      // Nothing generates config.js when the upload is skipped, so the app-client id has to
      // be published: UserPoolId alone is not enough to sign in. Not a secret (the client is
      // created with generateSecret: false). Only emitted on this path so the default
      // deployment's output set is unchanged.
      new cdk.CfnOutput(this, "UserPoolClientId", {
        value: userPoolClient.userPoolClientId,
        description: "Cognito app client id, for the config.js of a self-hosted UI.",
      });
    }
    new cdk.CfnOutput(this, "ApiUrl", {
      value: api.url,
      description: "API Gateway URL (POST /chat)",
    });
    new cdk.CfnOutput(this, "AgentTableName", { value: agentTable.tableName });
    new cdk.CfnOutput(this, "ManagementHarnessArn", {
      value: harness.attrArn,
      description: "ARN of the AgentCore harness backing POST /chat.",
    });
    new cdk.CfnOutput(this, "AgentManagementGatewayArn", {
      value: gateway.gatewayArn,
      description: "ARN of the AgentCore Gateway exposing the registry tools to the harness.",
    });
    new cdk.CfnOutput(this, "LoginUsername", { value: "flowadmin" });
    new cdk.CfnOutput(this, "LoginPasswordSecretArn", {
      value: loginPasswordSecret.secretArn,
      description: "Secrets Manager secret holding the flowadmin password.",
    });
    new cdk.CfnOutput(this, "LoginPasswordCommand", {
      value: cdk.Fn.join("", [
        "aws secretsmanager get-secret-value --region ",
        this.region,
        " --secret-id ",
        loginPasswordSecret.secretArn,
        " --query SecretString --output text",
      ]),
      description: "Run this to print the flowadmin password.",
    });
    new cdk.CfnOutput(this, "UserPoolId", { value: userPool.userPoolId });
  }
}
