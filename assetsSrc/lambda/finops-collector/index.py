# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""FinOps daily collector: per-agent spend from AWS Cost Explorer, in every account with agents.

For each AWS account that holds AgentCore agents FlowAMP knows, it:
  1. reads each agent's `flowamp:agentId` cost-allocation tag value (from the harness or runtime,
     else from a harness's backing runtime): Cost Explorer groups spend by that value, and the
     value is whatever the agent's owner tagged it with, not necessarily FlowAMP's agent id;
  2. runs one Cost Explorer query in THAT account, grouped by the tag and by service, over a
     window of days (14 on the first run, then the last 3, because Cost Explorer revises recent
     days for up to about 48 hours);
  3. writes one `COST#<date>` row per agent per day, the schema data-handler.get_costs reads.

Why per account: Cost Explorer in a member account returns only that account's costs. FlowAMP's
own account is read with the function's role; a member account through the org discovery role
(the same role discovery assumes, which is why this function runs with the discovery function's
execution role: the member role trusts exactly that role). Until Amazon Bedrock spend can be read
from a gateway, this is the only per-agent cost source.

Prerequisites outside FlowAMP: the tag is activated as a cost-allocation tag in the management
account (costs are tagged only from activation on), and member accounts' discovery role allows
ce:GetCostAndUsage and bedrock-agentcore:ListTagsForResource.

Model inference is usually untagged: Bedrock bills token usage to the model, not to the calling
runtime, so a runtime's tag does not carry it. It is reported when Cost Explorer does attribute it.

Cost Explorer notes: the endpoint is us-east-1; tag group keys come back as `<key>$<value>`; a
`Tags` filter needs values, so "has the tag" is `Not` + `MatchOptions: ABSENT`;
LimitExceededException is throttling and is re-raised so EventBridge retries.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import boto3
from boto3.dynamodb.conditions import Attr
from botocore.exceptions import ClientError

TABLE_NAME = os.environ.get("AGENT_TABLE_NAME", "")
COST_TAG_KEY = os.environ.get("COST_TAG_KEY", "flowamp:agentId")
ORG_ROLE_NAME = os.environ.get("ORG_DISCOVERY_ROLE_NAME", "")

FIRST_RUN_DAYS = 14
REFRESH_DAYS = 3
# Cost Explorer finalizes a day after roughly 48 hours; earlier rows stay 'estimated' and are
# rewritten on the next runs.
FINAL_AFTER_DAYS = 2

# Cost Explorer SERVICE values -> the UI's costByComponent keys. Anything else counts toward the
# total only.
_COMPONENTS = {
    "modelInference": ("Amazon Bedrock", "Amazon Bedrock Service"),
    "agentCompute": ("Amazon Bedrock AgentCore", "AWS Lambda", "Amazon Elastic Compute Cloud - Compute",
                     "Amazon Elastic Container Service", "Amazon Elastic Kubernetes Service"),
    "toolExecution": ("AWS Step Functions", "Amazon API Gateway"),
    "storage": ("Amazon Simple Storage Service", "Amazon DynamoDB"),
}
_SERVICE_COMPONENT = {svc: comp for comp, svcs in _COMPONENTS.items() for svc in svcs}
_TERMINAL_STATUSES = {"decommissioned", "rejected"}
_NON_AGENT_PREFIXES = ("compliance:", "aop:", "access:", "platform:", "FLOWAMP")


def component_of(service: str) -> str | None:
    if service in _SERVICE_COMPONENT:
        return _SERVICE_COMPONENT[service]
    # Third-party models sold through Bedrock appear as "<Model> (Amazon Bedrock Edition)".
    return "modelInference" if "(Amazon Bedrock Edition)" in service else None


def agentcore_arns(agent: dict) -> list:
    """The AgentCore ARNs that can carry an agent's cost tag, most specific first."""
    out = []
    for k in ("platformArn", "backingRuntimeArn"):
        arn = str(agent.get(k) or "")
        if arn.startswith("arn:aws") and ":bedrock-agentcore:" in arn and arn not in out:
            out.append(arn)
    return out


def agents_by_account(info_rows) -> dict:
    """{account: [agent]} for live agents with an AgentCore resource (only those can be tagged)."""
    out = {}
    for a in info_rows or ():
        aid = str(a.get("agentId") or "")
        if not aid or aid.startswith(_NON_AGENT_PREFIXES) or a.get("status") in _TERMINAL_STATUSES:
            continue
        arns = agentcore_arns(a)
        if arns:
            out.setdefault(arns[0].split(":")[4], []).append(a)
    return out


# Ownership tags teams already put on their AWS resources, read with the cost tag (same call) so
# the Cost page can group spend by business unit. FlowAMP's own keys win over the common ones.
OWNERSHIP_TAG_KEYS = {
    "businessUnit": ("flowamp:business-unit", "BusinessUnit", "business-unit", "businessUnit"),
    "costCenter": ("flowamp:cost-center", "CostCenter", "cost-center", "costCenter"),
}


def ownership_from_tags(tags) -> dict:
    """{'businessUnit': ..., 'costCenter': ...} from a resource's tags; only the ones present."""
    out = {}
    for field, keys in OWNERSHIP_TAG_KEYS.items():
        for k in keys:
            v = str((tags or {}).get(k) or "").strip()
            if v:
                out[field] = v
                break
    return out


def read_tag_values(tag_reader, agents, ownership=None) -> dict:
    """{tagValue: agentId}. `tag_reader(arn)` returns the resource's tags dict, or raises.
    The first ARN carrying the tag wins; an agent with no tag cannot be attributed and is skipped.
    When `ownership` is a dict it is filled with {agentId: ownership_from_tags(...)} from the same
    reads (the first ARN that carries any ownership tag)."""
    out = {}
    for a in agents:
        for arn in agentcore_arns(a):
            try:
                tags = tag_reader(arn) or {}
            except Exception as e:  # noqa: BLE001
                print(f"finops-collector: tags unreadable for {arn}: {type(e).__name__}")
                tags = {}
            val = tags.get(COST_TAG_KEY)
            owned = ownership_from_tags(tags)
            if ownership is not None and owned and a["agentId"] not in ownership:
                ownership[a["agentId"]] = owned
            if val:
                # Two agents sharing one tag value cannot be told apart in Cost Explorer; the
                # first keeps the spend rather than double counting it.
                out.setdefault(str(val), a["agentId"])
                break
    return out


def parse_ce(pages) -> dict:
    """{(date, tagValue): {'total': Decimal, component: Decimal}} from GetCostAndUsage pages
    grouped by [TAG, SERVICE]. Untagged spend (empty tag value) is dropped."""
    out = {}
    for resp in pages:
        for period in resp.get("ResultsByTime", []):
            day = period["TimePeriod"]["Start"]
            for g in period.get("Groups", []):
                tag_key, service = (g.get("Keys") or ["", ""])[:2]
                val = tag_key.split("$", 1)[-1] if "$" in tag_key else tag_key
                if not val:
                    continue
                amount = Decimal(str(g["Metrics"]["UnblendedCost"]["Amount"]))
                cell = out.setdefault((day, val), {"total": Decimal("0")})
                cell["total"] += amount
                comp = component_of(service)
                if comp:
                    cell[comp] = cell.get(comp, Decimal("0")) + amount
    return out


def build_rows(agent_for_tag: dict, ce: dict, agents: dict, today, now_iso: str, owned=None) -> list:
    """COST# rows for every (day, tag) Cost Explorer returned that maps to a known agent."""
    owned = owned or {}
    rows = []
    q = lambda v: None if v is None else Decimal(v).quantize(Decimal("0.000001"))
    for (day, val), cell in sorted(ce.items()):
        aid = agent_for_tag.get(val)
        if not aid:
            continue
        agent = agents.get(aid) or {}
        final = datetime.strptime(day, "%Y-%m-%d").date() <= today - timedelta(days=FINAL_AFTER_DAYS)
        rows.append({
            "agentId": aid, "sk": "COST#" + day, "date": day,
            "status": "final" if final else "estimated", "source": "cost-explorer",
            "costTagValue": val,
            "totalCost": q(cell["total"]),
            "costByComponent": {k: q(cell.get(k)) for k in _COMPONENTS},
            "invocationCount": 0,
            "tags": {k: agent.get(k) or (owned.get(aid) or {}).get(k, "")
                     for k in ("agentClass", "businessUnit", "costCenter")},
            "updatedAt": now_iso,
        })
    return rows


# ── AWS calls ────────────────────────────────────────────────────────────────

def _session_for(account: str, own: str):
    if account == own:
        return boto3.session.Session()
    if not ORG_ROLE_NAME:
        return None
    try:
        c = boto3.client("sts").assume_role(RoleArn=f"arn:aws:iam::{account}:role/{ORG_ROLE_NAME}",
                                            RoleSessionName="flowamp-finops")["Credentials"]
    except ClientError as e:
        print(f"finops-collector: cannot assume {ORG_ROLE_NAME} in {account}: {e.response['Error'].get('Code')}")
        return None
    return boto3.session.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                                 aws_session_token=c["SessionToken"])


def _ce_pages(session, start: str, end: str) -> list:
    ce = session.client("ce", region_name="us-east-1")  # Cost Explorer is always us-east-1
    kw = {"TimePeriod": {"Start": start, "End": end}, "Granularity": "DAILY", "Metrics": ["UnblendedCost"],
          "Filter": {"Not": {"Tags": {"Key": COST_TAG_KEY, "MatchOptions": ["ABSENT"]}}},
          "GroupBy": [{"Type": "TAG", "Key": COST_TAG_KEY}, {"Type": "DIMENSION", "Key": "SERVICE"}]}
    pages = []
    while True:
        resp = ce.get_cost_and_usage(**kw)
        pages.append(resp)
        if not resp.get("NextPageToken"):
            return pages
        kw["NextPageToken"] = resp["NextPageToken"]


def _tag_reader(session):
    clients = {}

    def read(arn):
        region = arn.split(":")[3]
        c = clients.get(region) or clients.setdefault(region, session.client("bedrock-agentcore-control", region_name=region))
        return c.list_tags_for_resource(resourceArn=arn).get("tags") or {}
    return read


def _backfill_ownership(table, owned: dict, by_id: dict) -> None:
    """Copy ownership tags onto the agent record where nobody has set the field. A value an operator
    entered (or locked) is never replaced: the write is conditional on the field being empty."""
    for aid, fields in owned.items():
        info = by_id.get(aid) or {}
        locked = set(info.get("humanVerifiedFields") or [])
        for field, value in fields.items():
            if field in locked or str(info.get(field) or "").strip():
                continue
            try:
                table.update_item(
                    Key={"agentId": aid, "sk": "INFO"}, UpdateExpression="SET #f = :v",
                    ConditionExpression="attribute_exists(agentId) AND (attribute_not_exists(#f) OR #f = :e)",
                    ExpressionAttributeNames={"#f": field}, ExpressionAttributeValues={":v": value, ":e": ""})
                info[field] = value
            except ClientError as e:
                if e.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
                    print(f"finops-collector: {field} not backfilled for {aid}: {type(e).__name__}")


def _scan_info(table) -> list:
    items, start = [], None
    while True:
        kw = {"FilterExpression": Attr("sk").eq("INFO")}
        if start:
            kw["ExclusiveStartKey"] = start
        resp = table.scan(**kw)
        items.extend(resp.get("Items", []))
        start = resp.get("LastEvaluatedKey")
        if not start:
            return items


def _has_collected(table) -> bool:
    resp = table.scan(FilterExpression=Attr("sk").begins_with("COST#") & Attr("source").eq("cost-explorer"),
                      ProjectionExpression="agentId", Limit=500)
    return bool(resp.get("Items")) or bool(resp.get("LastEvaluatedKey"))


def handler(event, context):
    table = boto3.resource("dynamodb").Table(TABLE_NAME)
    event = event or {}
    now = datetime.now(timezone.utc)
    today = now.date()
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    days = int(event.get("days") or (REFRESH_DAYS if _has_collected(table) else FIRST_RUN_DAYS))
    start, end = (today - timedelta(days=days)).isoformat(), today.isoformat()
    own = boto3.client("sts").get_caller_identity()["Account"]

    info = _scan_info(table)
    by_id = {a["agentId"]: a for a in info if a.get("agentId")}
    summary = {"window": [start, end], "accounts": {}, "rowsWritten": 0}
    for account, agents in sorted(agents_by_account(info).items()):
        session = _session_for(account, own)
        if session is None:
            summary["accounts"][account] = "role not assumable"
            continue
        owned = {}
        agent_for_tag = read_tag_values(_tag_reader(session), agents, owned)
        _backfill_ownership(table, owned, by_id)
        try:
            ce = parse_ce(_ce_pages(session, start, end))
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "LimitExceededException":
                raise
            summary["accounts"][account] = f"Cost Explorer unreadable: {code}"
            continue
        written = 0
        for row in build_rows(agent_for_tag, ce, by_id, today, now_iso, owned):
            # A final row is settled; leave it.
            try:
                table.put_item(Item=row, ConditionExpression="attribute_not_exists(agentId) OR #s <> :f",
                               ExpressionAttributeNames={"#s": "status"}, ExpressionAttributeValues={":f": "final"})
                written += 1
            except ClientError as e:
                if e.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
                    raise
        summary["accounts"][account] = {"agents": len(agents), "tagged": len(agent_for_tag), "rows": written}
        summary["rowsWritten"] += written
    print(f"finops-collector: {summary}")
    # The outcome, for the Cost page (last collected, per-account result).
    unread = [a for a, v in summary['accounts'].items() if isinstance(v, str)]
    table.update_item(
        Key={'agentId': 'FLOWAMP_PLATFORMS', 'sk': 'PLATFORM#finops'},
        UpdateExpression='SET lastSyncAt = :t, lastSyncStatus = :s, lastSyncSummary = :m, platformId = :p',
        ExpressionAttributeValues={
            ':t': now_iso, ':s': 'partial' if unread else 'ok', ':p': 'finops',
            ':m': f"{summary['rowsWritten']} cost row(s) for {len(summary['accounts'])} account(s)"
                  + (f"; unreadable: {', '.join(unread)}" if unread else '')})
    return summary
