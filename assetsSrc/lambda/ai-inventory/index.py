# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""AI Inventory: every AI resource AWS Security Hub knows about, joined to FlowAMP's catalog.

Security Hub's AI inventory (GetResourcesV2, ResourceCategory = AI/ML) lists managed AI resources
recorded by AWS Config (Amazon Bedrock, Amazon SageMaker, Amazon Bedrock AgentCore), self-hosted AI
found by Amazon Inspector SBOM analysis (models, agents, inference endpoints on your compute), and
external AI API endpoints seen by Amazon GuardDuty. Read from the Security Hub delegated
administrator, it covers every member account where Security Hub runs, with no assume-role.

The question this page answers that the Agents page cannot: which AI is running that FlowAMP does
not govern. Agent-like resources are joined to the catalog by ARN; the rest are listed as context.

One function, two entry points, kept out of discovery-handler on purpose:
  - collect: EventBridge schedule, or POST /ai-inventory/refresh (admins). Reads Security Hub and
    stores a compact copy under FLOWAMP_AIINV in AgentTable.
  - read: GET /ai-inventory returns the stored copy, joined to the current catalog.
"""
import json
import os
from datetime import datetime, timezone
from decimal import Decimal

import boto3
from boto3.dynamodb.conditions import Attr, Key

TABLE_NAME = os.environ.get('AGENT_TABLE_NAME', '')
ADMIN_GROUP_NAME = os.environ.get('ADMIN_GROUP_NAME', 'flowamp-admins')
CORS_ALLOW_ORIGIN = os.environ.get('CORS_ALLOW_ORIGIN', '*')
SENTINEL_PK = 'FLOWAMP_AIINV'
CHUNK = 400            # items per stored row; keeps each row well under DynamoDB's 400 KB
MAX_ITEMS = 20000      # hard stop for one collection

CORS_HEADERS = {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': CORS_ALLOW_ORIGIN,
    'Access-Control-Allow-Headers': 'Content-Type,Authorization',
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
}

# Resource types that are an agent in their own right, and so should be in FlowAMP's catalog.
AGENT_TYPES = {'AWS::BedrockAgentCore::Runtime', 'AWS::Bedrock::Agent', 'SelfHosted::AI::Agent'}
# Display groups for the page, by type prefix or exact type.
_GROUPS = (
    ('SelfHosted::AI::ExternalEndpoint', 'External AI APIs'),
    ('SelfHosted::AI::', 'Self-hosted AI'),
    ('AWS::BedrockAgentCore::', 'Amazon Bedrock AgentCore'),
    ('AWS::Bedrock::', 'Amazon Bedrock'),
    ('AWS::SageMaker::', 'Amazon SageMaker'),
)


def group_of(resource_type: str) -> str:
    for prefix, label in _GROUPS:
        if str(resource_type or '').startswith(prefix):
            return label
    return 'Other'


def _findings(summary) -> dict:
    """Findings and the highest severity present, from a FindingsSummary list.

    Each finding is listed once per level of its finding-type hierarchy ("Software and
    Configuration Checks/Industry and Regulatory Standards" and the same path plus the standard),
    so summing TotalFindings double-counts; the largest entry is the count."""
    total, top = 0, ''
    order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL']
    for s in summary or ():
        total = max(total, int(s.get('TotalFindings') or 0))
        for sev in (s.get('Severities') or {}):
            if sev.upper() in order and (not top or order.index(sev.upper()) < order.index(top)):
                top = sev.upper()
    return {'findings': total, 'topSeverity': top}


def normalize(r: dict) -> dict:
    """The fields the page uses; ResourceConfig (the full Config item) is dropped."""
    ai = ((r.get('ResourceInfo') or {}).get('AIDetails')) or {}
    tags = {t.get('Key'): t.get('Value') for t in r.get('ResourceTags') or () if isinstance(t, dict)}
    return {
        # The ARN when there is one: for an AgentCore runtime ResourceId is the bare runtime id and
        # the ARN is in ResourceGuid, and the catalog join is by ARN.
        'id': next((v for v in (r.get('ResourceGuid'), r.get('ResourceId')) if str(v or '').startswith('arn:')),
                   r.get('ResourceId') or r.get('ResourceGuid') or ''),
        'name': r.get('ResourceName') or '',
        'type': r.get('ResourceType') or '',
        'group': group_of(r.get('ResourceType')),
        'subCategory': r.get('ResourceSubCategory') or '',
        'discovery': r.get('DiscoveryType') or '',
        'account': r.get('AccountId') or r.get('ResourceOwnerAccountId') or '',
        'accountName': r.get('AccountName') or '',
        'region': r.get('Region') or r.get('ResourceRegion') or '',
        'createdAt': str(r.get('ResourceCreationTimeDt') or ''),
        'seenAt': str(r.get('ResourceDetailCaptureTimeDt') or ''),
        'host': {'type': ai.get('HostResourceType') or '', 'id': ai.get('HostResourceGuid') or ''} if ai else None,
        'canonicalId': ai.get('CanonicalId') or '',
        'flowampAgentId': tags.get('flowamp:agentId') or '',
        'criticality': r.get('ResourceCriticality') or '',
        **_findings(r.get('FindingsSummary')),
    }


def _runtime_arn(arn: str) -> str:
    """A runtime endpoint's ARN is <runtime ARN>/runtime-endpoint/<name>; the runtime is the agent."""
    return str(arn or '').split('/runtime-endpoint/')[0]


def join_catalog(items: list, info_rows: list) -> list:
    """Mark each agent-like resource with the catalog agent it belongs to, or none.

    `catalog` is the agentId, '' when an agent-like resource is in no catalog row (ungoverned), and
    None for resources that are not agents (models, memory, policies...), which need no entry."""
    by_arn = {}
    for i in info_rows or ():
        for k in ('platformArn', 'backingRuntimeArn', 'runtimeId'):
            if i.get(k):
                by_arn.setdefault(str(i[k]), i.get('agentId'))
    out = []
    for it in items:
        it = dict(it)
        if it['type'] in AGENT_TYPES or it['type'] == 'AWS::BedrockAgentCore::RuntimeEndpoint':
            it['catalog'] = by_arn.get(it['id']) or by_arn.get(_runtime_arn(it['id'])) or ''
        else:
            it['catalog'] = None
        out.append(it)
    return out


def summarize(items: list) -> dict:
    agents = [i for i in items if i['type'] in AGENT_TYPES]
    count = lambda key: dict(sorted(_count(items, key).items(), key=lambda kv: -kv[1]))
    return {
        'total': len(items),
        'agents': len(agents),
        'agentsNotInCatalog': sum(1 for i in agents if i.get('catalog') == ''),
        'selfHosted': sum(1 for i in items if i['discovery'] == 'SelfHosted'),
        'externalEndpoints': sum(1 for i in items if i['type'] == 'SelfHosted::AI::ExternalEndpoint'),
        'withFindings': sum(1 for i in items if i['findings']),
        'byGroup': count('group'),
        'byAccount': count('account'),
        'bySubCategory': count('subCategory'),
    }


def _count(items, key) -> dict:
    out = {}
    for i in items:
        out[i.get(key) or 'Unknown'] = out.get(i.get(key) or 'Unknown', 0) + 1
    return out


# ── AWS ──────────────────────────────────────────────────────────────────────

_AI_FILTER = {'CompositeFilters': [{'StringFilters': [
    {'FieldName': 'ResourceCategory', 'Filter': {'Value': 'AI/ML', 'Comparison': 'EQUALS'}}]}]}


def read_security_hub(sh) -> list:
    out, token = [], None
    while len(out) < MAX_ITEMS:
        kw = {'Filters': _AI_FILTER, 'MaxResults': 100, **({'NextToken': token} if token else {})}
        resp = sh.get_resources_v2(**kw)
        out.extend(normalize(r) for r in resp.get('Resources') or [])
        token = resp.get('NextToken')
        if not token:
            break
    return out


# An account that never turned Security Hub on is the common case, not an error, and it must not
# read as one. GetResourcesV2 answers AccessDeniedException both for a caller missing the action
# and for an account that is not subscribed, and documents no separate not-subscribed error, so
# the failure alone cannot tell the two apart. DescribeSecurityHubV2 can: it answers
# ResourceNotFoundException for an account with no HubV2. Without the distinction the page
# reports the collector's own role as unauthorized, sending the reader after a permission
# problem that does not exist.
NOT_ENABLED = ('AWS Security Hub is not enabled in this account and Region, so there is no AI '
               'inventory to read. Turn on Security Hub, then choose Refresh.')


def security_hub_enabled(sh) -> bool | None:
    """True when subscribed, False when proven not subscribed, None when the answer is unavailable."""
    try:
        sh.describe_security_hub_v2()
        return True
    except Exception as exc:  # noqa: BLE001 - any other failure leaves the question open
        code = ((getattr(exc, 'response', None) or {}).get('Error') or {}).get('Code', '')
        return False if code in ('ResourceNotFoundException', 'InvalidAccessException') else None


def _table():
    return boto3.resource('dynamodb').Table(TABLE_NAME)


def collect() -> dict:
    now = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    table = _table()
    sh = boto3.client('securityhub')
    enabled: bool | None = True
    try:
        items = read_security_hub(sh)
        error = ''
    except Exception as e:  # noqa: BLE001 - recorded on the summary row and shown on the page
        items, enabled = None, security_hub_enabled(sh)
        error = NOT_ENABLED if enabled is False else f'{type(e).__name__}: {str(e)[:300]}'
    if items is None:
        # False only when Security Hub answered that it is not subscribed; an unavailable answer
        # stays True so an unrelated outage is never reported as "not enabled".
        table.update_item(Key={'agentId': SENTINEL_PK, 'sk': 'SUMMARY'},
                          UpdateExpression=('SET lastError = :e, lastAttemptAt = :t, '
                                            'securityHubEnabled = :se'),
                          ExpressionAttributeValues={':e': error, ':t': now,
                                                     ':se': enabled is not False})
        return {'ok': False, 'error': error, 'securityHubEnabled': enabled is not False}
    # Replace the stored copy: write the new chunks, then drop chunks beyond the new count.
    chunks = [items[i:i + CHUNK] for i in range(0, len(items), CHUNK)] or [[]]
    for n, chunk in enumerate(chunks):
        table.put_item(Item=json.loads(json.dumps({'agentId': SENTINEL_PK, 'sk': f'ITEMS#{n:04d}', 'items': chunk}),
                                       parse_float=Decimal))
    for row in _query(table):
        if row['sk'].startswith('ITEMS#') and int(row['sk'][6:]) >= len(chunks):
            table.delete_item(Key={'agentId': SENTINEL_PK, 'sk': row['sk']})
    # put_item replaces the row, so securityHubEnabled is restated here: a read that succeeded is
    # proof it is on, and leaving the key out would make a stale False outlive the enablement.
    table.put_item(Item={'agentId': SENTINEL_PK, 'sk': 'SUMMARY', 'collectedAt': now, 'count': len(items),
                         'lastError': '', 'lastAttemptAt': now, 'securityHubEnabled': True})
    return {'ok': True, 'count': len(items), 'collectedAt': now, 'securityHubEnabled': True}


def _query(table) -> list:
    rows, kw = [], {'KeyConditionExpression': Key('agentId').eq(SENTINEL_PK)}
    while True:
        page = table.query(**kw)
        rows.extend(page.get('Items', []))
        if not page.get('LastEvaluatedKey'):
            return rows
        kw['ExclusiveStartKey'] = page['LastEvaluatedKey']


def _info_rows(table) -> list:
    rows, kw = [], {'FilterExpression': Attr('sk').eq('INFO'),
                    'ProjectionExpression': 'agentId, platformArn, backingRuntimeArn, runtimeId'}
    while True:
        page = table.scan(**kw)
        rows.extend(page.get('Items', []))
        if not page.get('LastEvaluatedKey'):
            return rows
        kw['ExclusiveStartKey'] = page['LastEvaluatedKey']


def uncovered_accounts(items: list, info_rows: list) -> list:
    """AWS accounts where FlowAMP has agents but Security Hub returned no AI resource: Security Hub
    is not running there, or the account is not a member of the delegated administrator. Their AI
    is invisible to this page, so the page must say so rather than show a short list."""
    seen = {i['account'] for i in items}
    have = {}
    for r in info_rows or ():
        parts = str(r.get('platformArn') or '').split(':')
        if len(parts) > 5 and parts[0] == 'arn' and parts[2] in ('bedrock-agentcore', 'bedrock'):
            have[parts[4]] = have.get(parts[4], 0) + 1
    return [{'account': a, 'agents': n} for a, n in sorted(have.items()) if a not in seen]


def read() -> dict:
    table = _table()
    rows = _query(table)
    meta = next((r for r in rows if r['sk'] == 'SUMMARY'), {})
    items = [i for r in sorted(rows, key=lambda r: r['sk']) if r['sk'].startswith('ITEMS#') for i in r.get('items') or []]
    info = _info_rows(table)
    items = join_catalog(items, info)
    return {'collectedAt': meta.get('collectedAt', ''), 'lastError': meta.get('lastError', ''),
            # A row carrying no flag has not been told either way, and the safe reading is "on":
            # the page then explains the failure instead of claiming the service is off.
            'securityHubEnabled': meta.get('securityHubEnabled') is not False,
            'summary': summarize(items), 'uncovered': uncovered_accounts(items, info), 'items': items}


def _resp(status, body):
    return {'statusCode': status, 'headers': CORS_HEADERS, 'body': json.dumps(body, default=str)}


def _is_admin(event) -> bool:
    claims = ((event.get('requestContext') or {}).get('authorizer') or {}).get('claims') or {}
    raw = claims.get('cognito:groups') or ''
    groups = raw if isinstance(raw, list) else str(raw).strip('[]').replace(',', ' ').split()
    return ADMIN_GROUP_NAME in groups


def handler(event, context):
    event = event or {}
    if event.get('source') == 'aws.events' or event.get('collect'):
        return collect()
    method = event.get('httpMethod', '')
    path = event.get('resource') or event.get('path', '')
    if method == 'GET' and path.endswith('/ai-inventory'):
        return _resp(200, read())
    if method == 'POST' and path.endswith('/ai-inventory/refresh'):
        if not _is_admin(event):
            return _resp(403, {'error': 'Only FlowAMP administrators can refresh the AI inventory.'})
        out = collect()
        return _resp(200 if out.get('ok') else 502, out)
    return _resp(404, {'error': 'Not found'})
