# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Load an agent's status inputs, evaluate, store the result, and record transitions.

Every writer of an input (lifecycle and owner API, discovery commit, compliance evidence, RAI scorer,
and later the Registry, spend and enforcement consumers) calls `recompute` after its own write. The
result is stored on the INFO row rather than computed on read, because a fleet of thousands has to
be filtered, sorted and counted by status server-side, and a transition can only be detected
against a stored previous value.

The table handle is passed in (a boto3 DynamoDB Table), so this module imports no AWS SDK itself and
works in any bundle that already has one.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from . import evaluate

EVENT_TTL_DAYS = 90
# Rows that share the table with agents but are not agents.
NON_AGENT_PREFIXES = ('compliance:', 'aop:', 'access:', 'platform:', 'FLOWAMP_PLATFORMS', 'FLOWAMP_ENFORCEMENT')


def _query(table, agent_id, prefix, newest_first=False, limit=None):
    # A plain expression string, so this module needs no SDK import of its own.
    kw = {'KeyConditionExpression': 'agentId = :a AND begins_with(sk, :p)',
          'ExpressionAttributeValues': {':a': agent_id, ':p': prefix},
          'ScanIndexForward': not newest_first}
    if limit:
        kw['Limit'] = limit
    items, start = [], None
    while True:
        if start:
            kw['ExclusiveStartKey'] = start
        resp = table.query(**kw)
        items.extend(resp.get('Items', []))
        start = resp.get('LastEvaluatedKey')
        if not start or (limit and len(items) >= limit):
            return items[:limit] if limit else items


def _get(table, agent_id, sk):
    return table.get_item(Key={'agentId': agent_id, 'sk': sk}).get('Item')


def load_inputs(table, agent_id, now):
    """Everything evaluate() needs for one agent, read from its own partition."""
    info = _get(table, agent_id, 'INFO')
    if not info:
        return None
    compliance = compliance_input(_get(table, agent_id, 'EVIDENCE'),
                                  (_get(table, 'FLOWAMP_PLATFORMS', 'PLATFORM#compliance') or {}).get('blockingControls'))
    return {
        'agent': info,
        'listings': _query(table, agent_id, 'LISTING#'),
        'budget': _get(table, agent_id, 'BUDGET'),
        'spend': _get(table, agent_id, 'SPEND#' + now.strftime('%Y-%m')),
        'enforcement': _get(table, agent_id, 'ENFORCEMENT'),
        'compliance': compliance,
    }


FAILED = ('FAILED', 'NON_COMPLIANT')


def compliance_input(evidence, blocking_controls=()):
    """The engine's compliance input from an agent's evidence (Security Hub, Config packs, FlowAMP
    checks). A failing item blocks when Security Hub rates it CRITICAL or an operator put its id on
    the blocking list; other AWS-reported failures are counted for an Attention reason. FlowAMP's
    own checks only block when listed: their other failures already have reasons of their own
    (no owner, not listed, awaiting review).

    Items are grouped by the AWS Config rule behind them (`check`): Security Hub and a conformance
    pack evaluate the same rule, so one problem is one reason, named by its Security Hub control id
    when there is one. Listing either id (control or rule name) blocks on both."""
    if not evidence:
        return None
    listed = {str(x) for x in (blocking_controls or ()) if x}
    groups = {}
    for i in evidence.get('items') or []:
        key = str(i.get('check') or i.get('id') or '')
        if key:
            groups.setdefault(key, []).append(i)
    blocking, failing_aws = set(), set()
    for key, its in groups.items():
        failed = [i for i in its if str(i.get('status') or '') in FAILED]
        if not failed:
            continue
        sh = [i for i in its if i.get('source') == 'securityhub']
        label = str((sh[0] if sh else failed[0]).get('id') or key)
        ids = {key} | {str(i.get('id') or '') for i in its}
        if ids & listed or any(i.get('source') == 'securityhub' and str(i.get('severity') or '').upper() == 'CRITICAL'
                               for i in failed):
            blocking.add(label)
        elif any(i.get('source') in ('securityhub', 'config') for i in failed):
            failing_aws.add(label)
    return {'blocking': sorted(blocking), 'failingControls': sorted(failing_aws), 'at': evidence.get('checkedAt')}


def _same(info, result):
    return (info.get('operatingStatus') == result['status']
            and (info.get('operatingReasons') or []) == result['reasons']
            and bool(info.get('operatingUncertain')) == result['uncertain']
            and (info.get('listingStatus') or '') == result['listingStatus'])


def recompute(table, agent_id, *, now=None, actor='system'):
    """Re-evaluate one agent and store the result if it changed. Returns the result, or None.

    The write is conditional on the previous value, so two writers recomputing the same agent at
    once cannot overwrite a newer result with an older one; on a conflict it reloads and tries once
    more. A change of status (not only of reasons) appends one EVENT# row.
    """
    if not agent_id or str(agent_id).startswith(NON_AGENT_PREFIXES):
        return None
    now = now or datetime.now(timezone.utc)
    for _attempt in range(2):
        inputs = load_inputs(table, agent_id, now)
        if not inputs:
            return None
        info = inputs.pop('agent')
        result = evaluate(info, now=now, **inputs)
        if _same(info, result):
            return result
        prev = info.get('operatingStatus')
        kw = {
            'Key': {'agentId': agent_id, 'sk': 'INFO'},
            # listingStatus is stored here too, so the one evaluation owns every derived field and
            # the Registry writer only writes LISTING# rows.
            'UpdateExpression': 'SET operatingStatus = :s, operatingReasons = :r, '
                                'operatingUncertain = :u, operatingStatusAt = :t, '
                                'listingStatus = :l',
            'ExpressionAttributeValues': {':s': result['status'], ':r': result['reasons'],
                                          ':u': result['uncertain'], ':t': now.isoformat(),
                                          ':l': result['listingStatus']},
        }
        if prev is None:
            kw['ConditionExpression'] = 'attribute_not_exists(operatingStatus)'
        else:
            kw['ConditionExpression'] = 'operatingStatus = :p'
            kw['ExpressionAttributeValues'][':p'] = prev
        try:
            table.update_item(**kw)
        except Exception as exc:  # noqa: BLE001 - only the conditional failure is retried
            if 'ConditionalCheckFailed' in type(exc).__name__ or 'ConditionalCheckFailed' in str(exc):
                continue
            raise
        if prev != result['status']:
            ts = now.isoformat()
            event_id = str(uuid.uuid4())
            table.put_item(Item={
                'agentId': agent_id, 'sk': f'EVENT#{ts}#{event_id}', 'eventId': event_id,
                'eventType': 'operating-status-changed', 'timestamp': ts, 'actor': actor,
                'severity': 'warning' if result['status'] in ('violation', 'blocked') else 'info',
                'payload': {'from': prev or 'none', 'to': result['status'],
                            'reason': result['reasons'][0]['text'] if result['reasons'] else ''},
                'ttl': int((now + timedelta(days=EVENT_TTL_DAYS)).timestamp()),
            })
        return result
    return None
