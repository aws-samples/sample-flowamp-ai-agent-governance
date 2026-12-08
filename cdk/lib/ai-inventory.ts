// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
import * as path from "path";
import * as cdk from "aws-cdk-lib";
import * as apigateway from "aws-cdk-lib/aws-apigateway";
import * as dynamodb from "aws-cdk-lib/aws-dynamodb";
import * as events from "aws-cdk-lib/aws-events";
import * as targets from "aws-cdk-lib/aws-events-targets";
import * as iam from "aws-cdk-lib/aws-iam";
import * as lambda from "aws-cdk-lib/aws-lambda";
import { Construct } from "constructs";

export interface AiInventoryProps {
  /** AgentTable: the inventory is stored under its own FLOWAMP_AIINV partition. */
  readonly table: dynamodb.ITable;
  /** The stack's REST API and the Cognito method options every data route uses. */
  readonly api: apigateway.RestApi;
  readonly methodOptions: apigateway.MethodOptions;
  /** Path to assetsSrc/lambda/ai-inventory. */
  readonly codeDir: string;
  readonly adminGroupName: string;
  readonly corsAllowOrigin: string;
}

/**
 * AI Inventory: every AI resource AWS Security Hub's AI inventory lists (managed Bedrock, SageMaker
 * and AgentCore resources, self-hosted models, agents and endpoints, external AI APIs), joined to
 * FlowAMP's catalog so agents nobody governs stand out.
 *
 * Self-contained on purpose: its own function, role, schedule and routes, sharing only the table
 * and the API with the rest of the stack. It reads Security Hub in this account; when this account
 * is the Security Hub delegated administrator that covers every member account Security Hub runs
 * in, so it needs no cross-account role.
 *
 * Routes: GET /ai-inventory (read the stored copy), POST /ai-inventory/refresh (administrators:
 * collect now). Collected every 6 hours.
 */
export class AiInventory extends Construct {
  public readonly fn: lambda.Function;

  constructor(scope: Construct, id: string, props: AiInventoryProps) {
    super(scope, id);

    this.fn = new lambda.Function(this, "Fn", {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: "index.handler",
      code: lambda.Code.fromAsset(props.codeDir),
      timeout: cdk.Duration.seconds(120),
      memorySize: 256,
      description: "FlowAMP AI Inventory: Security Hub AI inventory joined to the agent catalog",
      environment: {
        AGENT_TABLE_NAME: props.table.tableName,
        ADMIN_GROUP_NAME: props.adminGroupName,
        CORS_ALLOW_ORIGIN: props.corsAllowOrigin,
        // A newer securityhub model ships with the function (botocore_models/NOTICE): the runtime's
        // drops ResourceSubCategory, DiscoveryType and AIDetails from GetResourcesV2.
        AWS_DATA_PATH: "/var/task/botocore_models",
      },
    });
    props.table.grantReadWriteData(this.fn);
    // Read-only. GetResourcesV2 lists resources; it has no resource-level scoping.
    // DescribeSecurityHubV2 tells an account that has not turned Security Hub on apart from a
    // caller that lacks the read: GetResourcesV2 answers AccessDeniedException for both.
    this.fn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "securityhub:GetResourcesV2",
          "securityhub:GetResourcesStatisticsV2",
          "securityhub:DescribeSecurityHubV2",
        ],
        resources: ["*"],
      })
    );

    new events.Rule(this, "Schedule", {
      description: "Collect the Security Hub AI inventory every 6 hours",
      schedule: events.Schedule.rate(cdk.Duration.hours(6)),
      targets: [new targets.LambdaFunction(this.fn, { event: events.RuleTargetInput.fromObject({ collect: true }) })],
    });

    const integration = new apigateway.LambdaIntegration(this.fn);
    const resource = props.api.root.addResource("ai-inventory");
    resource.addMethod("GET", integration, props.methodOptions);
    resource.addResource("refresh").addMethod("POST", integration, props.methodOptions);
  }
}

/** The Lambda source directory, relative to the repo layout. */
export const AI_INVENTORY_CODE = (assetsSrc: string) => path.join(assetsSrc, "lambda", "ai-inventory");
