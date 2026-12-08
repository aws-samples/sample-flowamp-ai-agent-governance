# FlowAMP CDK app

This `cdk/` workspace is the AWS CDK app that deploys FlowAMP. It uses only public npm packages and the
standard `cdk bootstrap` + `cdk deploy` flow. To deploy, follow the root [README](../README.md#deploy);
everything about deploying and configuring is in [`docs/`](../docs/deployment.md).

## What's here

| Path | Purpose |
|---|---|
| `bin/cdk.ts` | App entry point. Deploys the `TeamStack` class as the stack **`FLOWAMP`**, or with `-c samplesOnly=true` only the three sample agents as **`SampleAgentsStack`** (for another account, so a FlowAMP running elsewhere has cross-account agents to discover). Also applies cdk-nag with `-c cdkNag=true`. |
| `lib/team-stack.ts` | The full FlowAMP stack. |
| `lib/sample-agents.ts` | The three sample harness definitions, used by `TeamStack` (`-c deploySampleAgents=true`) and by `SampleAgentsStack`, which is defined here too. |
| `lib/agent-bundle.ts` | Synth-time packaging: the discovery-scanner runtime's code plus its arm64 Python dependencies (vendored with `uv`, no Docker), and the shared packages copied into Lambda bundles. |
| `member-role/flowamp-org-discovery-role.json` | The read-only role FlowAMP assumes in member accounts. Deploy it with a StackSet: [Connect your AWS organization](../docs/connectors/aws-organizations.md). |
| `cdk.json` | CDK app config. Every context flag is listed in [Configuration flags](../docs/configuration.md). |

## Common commands

```bash
npm install
npx cdk synth                         # inspect the CloudFormation
npx cdk deploy                        # the FLOWAMP stack
npx cdk deploy -c samplesOnly=true SampleAgentsStack   # only the 3 sample agents
npx cdk deploy -c cdkNag=true         # run the cdk-nag AwsSolutions checks during synth
npx cdk destroy
```

`uv` must be installed: the discovery-scanner runtime is bundled with its arm64 dependencies at synth
time. See [Prerequisites](../docs/deployment.md#prerequisites).

## Where the details live

- Preflight errors, stack outputs, the sign-in password, UI redeploys and API-only deploys: [Deploying FlowAMP](../docs/deployment.md)
- The two core agents (harness vs runtime) and how the pieces fit: [Architecture and internals](../docs/architecture.md)
- Connectors: [AWS Organizations](../docs/connectors/aws-organizations.md), [AWS Agent Registry](../docs/connectors/agent-registry.md), [Microsoft Foundry](../docs/connectors/microsoft-foundry.md)
