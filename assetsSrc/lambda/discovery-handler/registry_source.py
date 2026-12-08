# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""AWS Agent Registry as a discovery source: which agents are listed, where, and in what state.

A registry record is a LISTING of an agent, not the agent. Discovery (the scanner, the org and
Foundry connectors) owns the INFO rows; this source writes one `LISTING#<registryArn>#<recordId>`
row into the partition of the agent a record describes, and the operating status engine reads
those rows as its Listing input. An agent listed in several registries has one row per record,
and the engine takes the best of them: a listing in ANY configured registry counts, so a team or stage catalog can satisfy the requirement as well as the org one.

Records are joined to agents on the platform ARN. Auto-detected records carry the resource ARN as
`provenance[].sourceId`; for a harness that is its backing `harness_<name>` runtime, which is why
discovery stores `backingRuntimeArn` next to `platformArn`. A record that matches no agent is
reported as "listed but not discovered": usually an account discovery cannot read.

Everything here is pure (no I/O, no clock): the handler passes the records it read, the rows it
holds and `now`, and writes what comes back. That keeps the removal rules, the part that can
delete data, unit-testable.
"""
from __future__ import annotations

import hashlib
import re

PLATFORM = 'agent-registry'
LISTING_PREFIX = 'LISTING#'

# arn:aws:agent-registry:<region>:<account>:registry/<id>. The id pattern is the service model's
# (12-16 alphanumerics). Partition is matched loosely so GovCloud and China ARNs parse too.
_REGISTRY_ARN = re.compile(
    r'^arn:(aws[a-z-]*):agent-registry:([a-z0-9-]+):(\d{12}):registry/([A-Za-z0-9]{12,16})$')

# Record types that describe an agent. GATEWAY, MCP and SKILL records are tools: they are
# counted, never joined to an agent and never reported as an undiscovered agent. CUSTOM records
# may describe anything, so they join when they can and are otherwise only counted.
AGENT_RECORD_TYPES = ('AGENT',)
JOINABLE_RECORD_TYPES = ('AGENT', 'CUSTOM')

# Cap on the "listed but not discovered" and tools lists kept on the connector row; counts are separate.
UNMATCHED_MAX = 200

# Source types FlowAMP's own discovery enumerates (a harness is detected as its backing runtime).
# An unmatched record from one of these is "listed but not discovered": the agent exists, but in
# an account or Region discovery did not read, and creating it here would hide that gap. A record
# from any OTHER source (a labeled EKS deployment, an Amazon Quick agent, a DevOps Agent space) or
# a manual record with no provenance describes an agent only the registry can see, so the registry
# is its discovery source and it becomes a catalog agent.
SCANNED_SOURCE_TYPES = ('AWS::BedrockAgentCore::Runtime',)
# (system, runtime) shown for a registry-only agent. Unknown source types still get an agent,
# labelled from the type itself, so a new auto-detected kind is never silently dropped.
SOURCE_LABELS = {
    'AWS::EKS::Deployment': ('Amazon EKS', 'EKS Deployment'),
    '': ('AWS Agent Registry', 'Registry record'),
}
_TRAILING_UID = re.compile(r'/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')


def parse_registry_arn(arn) -> dict | None:
    m = _REGISTRY_ARN.match(str(arn or '').strip())
    if not m:
        return None
    return {'arn': m.group(0), 'partition': m.group(1), 'region': m.group(2),
            'account': m.group(3), 'registryId': m.group(4)}


_RECORD_ARN = re.compile(r'^(arn:aws[a-z-]*:agent-registry:[a-z0-9-]+:\d{12}:registry/[A-Za-z0-9]{12,16})/record/([A-Za-z0-9]+)$')


def parse_record_arn(arn) -> dict | None:
    """{'registryArn', 'recordId'} from a record ARN, as EventBridge sends it in `resources`."""
    m = _RECORD_ARN.match(str(arn or '').strip())
    return {'registryArn': m.group(1), 'recordId': m.group(2)} if m else None


def normalize_record(record) -> dict:
    """GetRegistryRecord returns `provenance`; ListRegistryRecords returns
    `provenanceSummaryList`. Everything here reads the latter."""
    if record and 'provenanceSummaryList' not in record:
        record = {**record, 'provenanceSummaryList': record.get('provenance') or []}
    return record


def normalize_registries(entries) -> tuple[list, list]:
    """Validate an operator-supplied registry list. Returns (registries, errors).

    Duplicates collapse to the first entry. Only the ARN and the enabled flag come from the
    caller; provenance fields (`addedBy`, `addedAt`) are kept when the caller passes them back.
    """
    out, errors, seen = [], [], set()
    for e in entries or ():
        if isinstance(e, str):
            e = {'arn': e}
        if not isinstance(e, dict):
            errors.append(f'Not a registry entry: {e!r}'[:200])
            continue
        parsed = parse_registry_arn(e.get('arn'))
        if not parsed:
            errors.append(f"Not an AWS Agent Registry ARN: {str(e.get('arn') or '')[:200]}")
            continue
        if parsed['arn'] in seen:
            continue
        seen.add(parsed['arn'])
        item = {'arn': parsed['arn'], 'enabled': e.get('enabled', True) is not False}
        for k in ('addedBy', 'addedAt'):
            if e.get(k):
                item[k] = str(e[k])[:100]
        out.append(item)
    return out, errors


def join_index(info_rows) -> dict:
    """Map every platform identifier to the agent it belongs to.

    platformArn (runtime, harness, Classic), backingRuntimeArn (the runtime a registry detects a
    harness as) and platformResourceId (non-AWS platforms, for records FlowAMP publishes later).
    Inactive agents are kept: a retired agent that is still listed is a Violation, and that can
    only be seen if its listing still joins.
    """
    index = {}
    for row in info_rows or ():
        agent_id = row.get('agentId')
        if not agent_id:
            continue
        for field in ('platformArn', 'backingRuntimeArn', 'platformResourceId'):
            key = str(row.get(field) or '').strip()
            if key:
                index.setdefault(key, agent_id)
    return index


def record_join_keys(record) -> list:
    """Identifiers a record can be joined on: its provenance source ARNs, then the
    `customMetadata.flowampPlatformId` an operator (or FlowAMP, later) sets on a manual record for
    an agent auto-detection does not see, such as a Foundry or Bedrock Agents Classic agent."""
    keys = []
    for p in record.get('provenanceSummaryList') or record.get('provenance') or ():
        sid = str((p or {}).get('sourceId') or '').strip()
        if sid:
            keys.append(sid)
    pid = str(record.get('flowampPlatformId') or '').strip()
    if pid:
        keys.append(pid)
    # A registry-only agent created from a manual record carries the record ARN as its
    # platformResourceId, so the record joins back to it.
    arn = str(record.get('recordArn') or '').strip()
    if arn:
        keys.append(arn)
    return keys


def _slug(v) -> str:
    return re.sub(r'[^A-Za-z0-9_.-]+', '-', str(v or '')).strip('-')[:60] or 'agent'


def registry_only_agent(registry, record, now_iso: str = '') -> dict | None:
    """The catalog agent for a record only the registry can see, or None.

    The id is `registry:<account>:<region>:<name>-<6 hex>`, the digest taken over the source ARN
    without a trailing UID (an EKS deployment ARN ends in the deployment's UID, which changes on
    a redeploy) or over the record ARN for a manual record. Deterministic, so every sync updates
    the same row, and free of '/', since agent ids appear in API paths.
    """
    if str(record.get('recordType') or '').upper() not in AGENT_RECORD_TYPES:
        return None
    prov = (record.get('provenanceSummaryList') or record.get('provenance') or [{}])[0] or {}
    source_type = str(prov.get('sourceType') or '')
    source_id = str(prov.get('sourceId') or '')
    if source_type in SCANNED_SOURCE_TYPES:
        return None
    if not source_id and (record.get('createdByAutoDetection') or record.get('flowampPlatformId')):
        # Auto-detected without provenance should not happen; a manual record naming a FlowAMP
        # platform id points at an agent discovery should find, so it is not created here.
        return None
    parts = source_id.split(':')
    account = parts[4] if source_id and len(parts) > 5 else registry.get('account', '')
    region = parts[3] if source_id and len(parts) > 5 else registry.get('region', '')
    name = record.get('displayName') or record.get('name') or record.get('recordId')
    key = _TRAILING_UID.sub('', source_id) if source_id else str(record.get('recordArn') or '')
    digest = hashlib.sha256(key.encode()).hexdigest()[:6]
    system, runtime = SOURCE_LABELS.get(source_type) or (
        source_type.split('::')[1] if source_type.count('::') == 2 else source_type,
        source_type.rsplit('::', 1)[-1])
    return {
        'agentId': f"registry:{account}:{region}:{_slug(name.rsplit('/', 1)[-1])}-{digest}",
        'name': name,
        'platform': PLATFORM,
        'system': system,
        'runtime': runtime,
        'source': 'agent-registry',
        # Like every discovered agent, it enters review whatever the registry says about it.
        'status': 'pending-review',
        'platformArn': source_id,
        'platformResourceId': '' if source_id else str(record.get('recordArn') or ''),
        # Auto-detection keeps its records in step with the live resources it watches, so a
        # current auto-detected record is taken as running; stamped with this
        # sync's time, it goes stale like any other reading if the record stops being refreshed.
        # A manual record says nothing about run state, so it stays unknown.
        **({'platformStatus': 'running', 'platformStatusRaw': 'DETECTED', 'platformStatusAt': now_iso}
           if record.get('createdByAutoDetection') and now_iso else {'platformStatus': 'unknown'}),
        'owner': '',
        'accountId': account,
        'region': region,
        'description': record.get('description') or '',
        'platformMetadata': {
            'registryArn': registry['arn'], 'recordId': record.get('recordId') or '',
            'recordArn': record.get('recordArn') or '', 'sourceType': source_type,
            'sourceId': source_id, 'accountId': account, 'region': region,
        },
    }


def tool_entry(registry, record) -> dict:
    prov = (record.get('provenanceSummaryList') or [{}])[0] or {}
    sid = prov.get('sourceId') or ''
    return {
        'name': record.get('displayName') or record.get('name') or record.get('recordId') or '',
        'type': str(record.get('recordType') or '').upper(),
        'status': str(record.get('status') or '').upper(),
        'registry': registry.get('name') or registry['arn'],
        'sourceId': sid, 'account': _account_of(sid) or registry.get('account', ''),
    }


def needs_metadata(record, index) -> bool:
    """A manual record whose provenance (if any) joins nothing: only its customMetadata, which
    the list call does not return, can link it to an agent. Auto-detected records never need it."""
    if record.get('createdByAutoDetection'):
        return False
    if str(record.get('recordType') or '').upper() not in JOINABLE_RECORD_TYPES:
        return False
    return not any(k in index for k in record_join_keys(record))


def listing_row(agent_id, registry, record, now_iso) -> dict:
    """The LISTING# row the status engine reads. `status` is the record status verbatim
    (DRAFT / PENDING_APPROVAL / APPROVED / REJECTED / DEPRECATED, or a transitional value the
    engine treats as not listed)."""
    prov = (record.get('provenanceSummaryList') or [{}])[0] or {}
    return {
        'agentId': agent_id,
        'sk': f"{LISTING_PREFIX}{registry['arn']}#{record['recordId']}",
        'registryArn': registry['arn'],
        'registryName': registry.get('name') or '',
        'registryRegion': registry.get('region') or '',
        'registryAccount': registry.get('account') or '',
        'recordId': record['recordId'],
        'recordArn': record.get('recordArn') or '',
        'recordName': record.get('displayName') or record.get('name') or '',
        'recordType': record.get('recordType') or '',
        'status': str(record.get('status') or '').upper(),
        # QUARANTINING / QUARANTINED / UNQUARANTINING, absent when not quarantined. The status
        # engine reads QUARANTINED as Blocked. Requires a model from botocore 1.44.x; see
        # botocore_models/NOTICE.
        'quarantineStatus': str(record.get('quarantineStatus') or '').upper(),
        'recordVersion': str(record.get('recordVersion') or ''),
        'createdByAutoDetection': bool(record.get('createdByAutoDetection')),
        'sourceId': prov.get('sourceId') or '',
        'sourceType': prov.get('sourceType') or '',
        'recordUpdatedAt': _iso(record.get('updatedAt')),
        'syncedAt': now_iso,
    }


def _iso(v):
    return v.isoformat() if hasattr(v, 'isoformat') else str(v or '')


# Fields compared to decide whether a stored row needs rewriting. syncedAt is excluded, so an
# unchanged registry produces no writes and no recomputes.
_COMPARED = ('agentId', 'registryName', 'recordArn', 'recordName', 'recordType', 'status',
             'quarantineStatus',
             'recordVersion', 'createdByAutoDetection', 'sourceId', 'sourceType',
             'recordUpdatedAt')


def reconcile(registry, records, index, existing_rows, now_iso) -> dict:
    """Diff one registry's records against the LISTING# rows held for it.

    `records` must be the COMPLETE listing of the registry (every page read). The caller must
    not call this for a registry whose listing failed part-way: a missing record means the
    listing was removed, and a partial read would delete live listings.

    Returns {'put': [rows], 'delete': [keys], 'touched': {agentIds}, 'stats': {...},
    'unmatched': [...]}. A record that moves to another agent (its resource was re-keyed) is a
    delete in the old partition plus a put in the new one.
    """
    existing = {_record_id_of(r): r
                for r in existing_rows or () if r.get('registryArn') == registry['arn']}
    put, delete, touched, unmatched = [], [], set(), []
    stats = {'records': 0, 'matched': 0, 'unmatched': 0, 'tools': 0, 'byStatus': {}}
    seen = set()
    for rec in records or ():
        rid = rec.get('recordId')
        if not rid:
            continue
        stats['records'] += 1
        st = str(rec.get('status') or '').upper()
        stats['byStatus'][st] = stats['byStatus'].get(st, 0) + 1
        rtype = str(rec.get('recordType') or '').upper()
        agent_id = None
        if rtype in JOINABLE_RECORD_TYPES:
            agent_id = next((index[k] for k in record_join_keys(rec) if k in index), None)
        if not agent_id:
            if rtype in AGENT_RECORD_TYPES:
                stats['unmatched'] += 1
                if len(unmatched) < UNMATCHED_MAX:
                    keys = record_join_keys(rec)
                    unmatched.append({
                        'registry': registry.get('name') or registry['arn'],
                        'record': rec.get('displayName') or rec.get('name') or rid,
                        'status': st,
                        'sourceId': keys[0] if keys else '',
                        'account': _account_of(keys[0]) if keys else '',
                    })
            elif rtype not in JOINABLE_RECORD_TYPES:
                stats['tools'] += 1
            continue
        stats['matched'] += 1
        seen.add(rid)
        row = listing_row(agent_id, registry, rec, now_iso)
        old = existing.get(rid)
        if old and old.get('agentId') != agent_id:
            delete.append({'agentId': old['agentId'], 'sk': old['sk']})
            touched.add(old['agentId'])
            old = None
        if not old or any(old.get(k) != row.get(k) for k in _COMPARED):
            put.append(row)
            touched.add(agent_id)
    for rid, old in existing.items():
        if rid not in seen:
            delete.append({'agentId': old['agentId'], 'sk': old['sk']})
            touched.add(old['agentId'])
    return {'put': put, 'delete': delete, 'touched': touched, 'stats': stats,
            'unmatched': unmatched}


def _record_id_of(row) -> str:
    return str(row.get('recordId') or row.get('sk', '').rsplit('#', 1)[-1])


def _account_of(arn) -> str:
    parts = str(arn or '').split(':')
    return parts[4] if len(parts) > 5 else ''


def rows_to_drop(existing_rows, active_arns) -> list:
    """Keys of LISTING# rows whose registry is no longer configured, or is disabled.

    Removing or disabling a registry is an operator decision, so its listings stop counting at
    once. Rows of other registries are never touched."""
    active = set(active_arns or ())
    return [{'agentId': r['agentId'], 'sk': r['sk']} for r in existing_rows or ()
            if r.get('registryArn') and r['registryArn'] not in active]
