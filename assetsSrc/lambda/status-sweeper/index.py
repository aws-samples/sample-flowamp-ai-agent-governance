# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Recompute every agent's operating status on a schedule.

Writers recompute an agent as soon as they change one of its inputs, so this is not the main path.
It exists for the reasons that change with time alone, with no write to trigger them: an input
going stale (a Down built on yesterday's platform reading must become uncertain), a budget period
resetting on the 1st, an agent that has been awaiting review for days. It also repairs any agent a
writer failed to recompute, since a writer never lets a recompute failure fail its own work.
"""
import os

import boto3

from flowamp_status.store import NON_AGENT_PREFIXES, recompute

table = boto3.resource('dynamodb').Table(os.environ['AGENT_TABLE_NAME'])


def _agent_ids():
    """Every agent's id, from its INFO row, across all scan pages."""
    kw = {'FilterExpression': 'sk = :info', 'ExpressionAttributeValues': {':info': 'INFO'},
          'ProjectionExpression': 'agentId'}
    start = None
    while True:
        if start:
            kw['ExclusiveStartKey'] = start
        resp = table.scan(**kw)
        for item in resp.get('Items', []):
            agent_id = item.get('agentId') or ''
            if agent_id and not agent_id.startswith(NON_AGENT_PREFIXES):
                yield agent_id
        start = resp.get('LastEvaluatedKey')
        if not start:
            return


def handler(event, context):
    checked = changed = failed = 0
    for agent_id in _agent_ids():
        checked += 1
        try:
            before = table.get_item(Key={'agentId': agent_id, 'sk': 'INFO'},
                                    ProjectionExpression='operatingStatus').get('Item', {})
            result = recompute(table, agent_id, actor='status-sweeper')
            if result and result['status'] != before.get('operatingStatus'):
                changed += 1
        except Exception as e:  # noqa: BLE001 - one bad row must not stop the sweep
            failed += 1
            print(f'status sweep: {agent_id} failed: {type(e).__name__}')
    print(f'status sweep: {checked} agents checked, {changed} changed, {failed} failed')
    return {'checked': checked, 'changed': changed, 'failed': failed}
