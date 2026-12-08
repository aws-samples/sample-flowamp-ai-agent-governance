# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Adopt a manually registered agent into the row discovery creates for the same platform agent.

A manual registration is keyed by a slug of its name; discovery keys the same agent by its
platform identity. Without a join the catalog holds two rows for one agent: the manual one, which
nothing ever updates, and the discovered one, without the owner, category and decision the human
gave it. Registration may carry the agent's platform ARN, and when discovery first creates the row
for that ARN, the new row takes over the human's fields and the manual row is removed.

Shared by both discovery implementations (the discovery-handler Lambda and the discovery-scanner
runtime), which cannot import from each other; vendored into each bundle with the status engine.
"""
import uuid
from datetime import datetime, timedelta, timezone

try:
    from boto3.dynamodb.conditions import Attr
except ImportError:  # pragma: no cover - boto3 is always present where this runs
    Attr = None

# What a human owns on a manual record and what the discovered row takes over. Identity and run
# state (system, platform, runtime, platformStatus) stay discovery's, as in data-handler's
# _LOCKED_ON_EDIT.
OPERATOR_FIELDS = ('name', 'description', 'category', 'owner', 'escalationGroup',
                   'costCenter', 'businessUnit', 'tags')
# The governance decision is carried unless it is still the entry state: a manual record that
# was approved, rejected or decommissioned keeps that decision; a pending one starts as
# discovery's pending-review anyway.
_ENTRY_STATUSES = {'', 'pending-review', 'discovered'}


def _present(v) -> bool:
    return v not in (None, '', [], {})


def manual_index(info_rows) -> dict:
    """{platformArn: manual INFO row} for manual records that name a platform ARN."""
    out = {}
    for r in info_rows or ():
        if r.get('source') == 'manual' and r.get('sk', 'INFO') == 'INFO':
            arn = str(r.get('platformArn') or '').strip()
            if arn:
                out.setdefault(arn, r)
    return out


def find_manual(index: dict, *arns):
    """The manual row registered for any of the discovered agent's ARNs (platform ARN, a
    harness's backing runtime, the runtime id), or None."""
    for a in arns:
        a = str(a or '').strip()
        if a and a in index:
            return index[a]
    return None


def adopted_fields(manual: dict) -> dict:
    """The fields the new discovered row takes from the manual record, and the locks that keep
    the next discovery pass from overwriting them. A human typed every one of them, so each is
    locked, plus whatever the manual row had already locked."""
    out = {f: manual[f] for f in OPERATOR_FIELDS if _present(manual.get(f))}
    status = str(manual.get('status') or '')
    if status not in _ENTRY_STATUSES:
        out['status'] = status
    locks = set(manual.get('humanVerifiedFields') or []) | {f for f in out if f != 'status'}
    if 'status' in out and 'status' in (manual.get('humanVerifiedFields') or []):
        locks.add('status')
    out['humanVerifiedFields'] = sorted(locks)
    out['adoptedFrom'] = manual['agentId']
    if manual.get('createdAt'):
        out['registeredAt'] = manual['createdAt']
    return out


def load_index(table) -> dict:
    """Read every manual record with a platform ARN (one paged Scan)."""
    # The filter only trims what crosses the wire; manual_index applies the same rule itself, so
    # an unusable condition builder (a stubbed boto3) falls back to an unfiltered Scan.
    try:
        kw = {'FilterExpression': Attr('sk').eq('INFO') & Attr('source').eq('manual')
              & Attr('platformArn').exists()}
    except Exception:  # noqa: BLE001
        kw = {}
    items = []
    while True:
        page = table.scan(**kw)
        items.extend(page.get('Items', []))
        if not page.get('LastEvaluatedKey'):
            return manual_index(items)
        kw['ExclusiveStartKey'] = page['LastEvaluatedKey']


def retire_manual(table, manual: dict, new_agent_id: str, actor: str = 'discovery') -> None:
    """Remove the manual INFO row once its fields live on the discovered row, and record the
    merge on the discovered agent. The manual row's own EVENT# rows stay (they expire by TTL)."""
    when = datetime.now(timezone.utc)
    now, event_id = when.strftime('%Y-%m-%dT%H:%M:%SZ'), str(uuid.uuid4())
    table.delete_item(Key={'agentId': manual['agentId'], 'sk': 'INFO'})
    # Same shape as data-handler's write_event, so the Activity feed renders it.
    table.put_item(Item={
        'agentId': new_agent_id, 'sk': f'EVENT#{now}#{event_id}', 'eventId': event_id,
        'eventType': 'agent_adopted', 'timestamp': now, 'actor': actor, 'severity': 'info',
        'ttl': int((when + timedelta(days=90)).timestamp()),
        'payload': {'manualAgentId': manual['agentId'], 'platformArn': manual.get('platformArn', ''),
                    'name': manual.get('name', '')},
    })
