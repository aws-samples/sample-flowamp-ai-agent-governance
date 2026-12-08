// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
import * as cdk from "aws-cdk-lib";
import * as logs from "aws-cdk-lib/aws-logs";
import { Construct } from "constructs";

/**
 * Turn on tracing for an AgentCore runtime: a TRACES delivery source on the runtime, delivered to
 * AWS X-Ray. This is the runtime's Tracing toggle in the console.
 *
 * Without it an agent sends no spans at all: X-Ray receives no traces, neither aws/spans nor the
 * agent's own `spans` log stream gets data, CloudWatch Agent Observability is empty, and AgentCore
 * Evaluations has nothing to score. No error appears anywhere. CloudWatch Transaction Search must
 * also be on in the account, and the execution role needs logs:PutResourcePolicy on the runtime's
 * log group (granted by the callers).
 *
 * For a harness pass its backing runtime ARN (attrEnvironmentAgentCoreRuntimeEnvironmentAgentRuntimeArn):
 * the harness's spans come from that runtime.
 * https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/observability-configure.html
 */
export function enableTraceDelivery(scope: Construct, id: string, runtimeArn: string): logs.CfnDelivery | undefined {
  const stack = cdk.Stack.of(scope);
  // X-Ray trace delivery requires CloudWatch Transaction Search in the account and Region
  // (https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-infrastructure-V2-XRayTraces.html);
  // in an account still sending trace segments to X-Ray the delivery fails and rolls back the
  // stack. So tracing is created only when the deploy turns Transaction Search on
  // (-c enableTransactionSearch=true) or states it is already on (-c enableAgentTracing=true).
  if (!agentTracingEnabled(stack)) {
    return undefined;
  }
  const destination = xrayDestination(stack);
  // Names are account-wide per Region; the stack name keeps two stacks in one account apart.
  const source = new logs.CfnDeliverySource(scope, `${id}TracesSource`, {
    name: `${stack.stackName}-${id}-traces`.slice(0, 60),
    logType: "TRACES",
    resourceArn: runtimeArn,
  });
  const delivery = new logs.CfnDelivery(scope, `${id}TracesDelivery`, {
    deliverySourceName: source.name,
    deliveryDestinationArn: destination.attrArn,
  });
  delivery.addDependency(source);
  // When this stack turns Transaction Search on, deliver only after it is active.
  const transactionSearch = stack.node.tryFindChild("TransactionSearchEnable");
  if (transactionSearch) {
    source.node.addDependency(transactionSearch);
    destination.node.addDependency(transactionSearch);
  }
  return delivery;
}

/** Whether agent trace delivery is created: see enableTraceDelivery. */
export function agentTracingEnabled(scope: Construct): boolean {
  const ctx = (k: string) => scope.node.tryGetContext(k) === "true";
  return ctx("enableTransactionSearch") || ctx("enableAgentTracing");
}

/** One X-Ray delivery destination per stack, shared by every agent's trace delivery. */
function xrayDestination(stack: cdk.Stack): logs.CfnDeliveryDestination {
  const id = "AgentTracesXRayDestination";
  return (stack.node.tryFindChild(id) as logs.CfnDeliveryDestination | undefined)
    ?? new logs.CfnDeliveryDestination(stack, id, {
      name: `${stack.stackName}-agent-traces-xray`.slice(0, 60),
      deliveryDestinationType: "XRAY",
    });
}
