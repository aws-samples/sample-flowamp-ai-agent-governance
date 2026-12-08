# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Read-only MCP tools for the FlowAMP management agent, served through AgentCore Gateway.

The tools answer the questions an operator asks the chat, from the same rows the FlowAMP pages
read, so the agent and the UI never disagree:

  listAgents          the fleet, filtered, one compact row per agent
  getAgent            one agent in full: status and why, approval, listing, enforcement,
                      compliance summary, 30-day cost
  getFleetSummary     counts by operating status, approval, platform and account
  getCompliance       per framework: agents passing; blocked agents; top failing checks
  getAgentCompliance  one agent's compliance evidence, one row per check
  getEnforcement      the FlowAMP gate per gateway, and who it can identify
  getCosts            spend over the last N days, by agent, account or component
  listSources         discovery and evidence connectors and their last sync

Design rules (they shape every response):
  * Compact and bounded. Lists carry `total` and `truncated`, so a large fleet never floods the
    model's context; the detail is one targeted call away.
  * Human-readable. Names and labels, not internal keys; ISO timestamps; `asOf` where freshness
    matters.
  * Natural inputs. An agent can be named by its id or its display name; an ambiguous or unknown
    name returns an error that lists the candidates, so the model can recover or ask.
  * Read-only, and least exposure: no connector credentials, ids or secret references, and no
    internal sort keys leave this function.

The compliance grouping and gate rules mirror discovery-handler (compliance_evidence.group_checks,
enforcement_policy.decide); separate asset directories cannot import each other, and the tests
pin both copies to the same cases.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import boto3
from boto3.dynamodb.conditions import Attr, Key

ddb = boto3.resource('dynamodb')
table = ddb.Table(os.environ.get('AGENT_TABLE_NAME', 'AgentTable'))

NON_AGENT_PREFIXES = ('compliance:', 'aop:', 'access:', 'platform:', 'FLOWAMP')
STATUS_ORDER = ('violation', 'blocked', 'unapproved', 'stopped', 'attention', 'operating')
AUTHORIZATION = {'active': 'authorized', 'non-compliant': 'authorized', 'pending-review': 'awaiting review',
                 'pending': 'awaiting review', 'inactive': 'suspended', 'rejected': 'rejected',
                 'decommissioned': 'retired'}
LIST_LIMIT_DEFAULT, LIST_LIMIT_MAX = 50, 200
FAIL, PASS = ('FAILED', 'NON_COMPLIANT'), ('PASSED', 'COMPLIANT')
PACK_NAMES = {'NIST-AI-RMF': 'NIST AI RMF', 'EU-AI-ACT': 'EU AI Act'}
STANDARD_NAMES = {'aws-foundational-security-best-practices': 'AWS Foundational Security Best Practices',
                  'nist-800-53': 'NIST SP 800-53 Rev. 5', 'ai-security-best-practices': 'AI Security Best Practices',
                  'cis-aws-foundations-benchmark': 'CIS AWS Foundations Benchmark'}
COMPONENTS = ('modelInference', 'agentCompute', 'toolExecution', 'storage')
# Fields a connector row may expose to the model. Everything else (client ids, tenant ids, secret
# references, registry ARNs) stays out of the conversation.
SOURCE_FIELDS = ('lastSyncAt', 'lastSyncStatus', 'lastSyncSummary', 'lastError', 'enabled')


class ToolError(Exception):
    """An input the model can correct; returned as {"error": ...} rather than raised."""


class DecimalEncoder(json.JSONEncoder):
    def default(self, o):
        if isinstance(o, Decimal):
            return int(o) if o == o.to_integral_value() else float(o)
        return super().default(o)


def _scan_all(tbl, **kwargs) -> list:
    """Every item a Scan matches, across ALL pages.

    A Scan returns at most 1 MB per call, and AgentTable is single-table: INFO rows share it
    with EVENT#, EVIDENCE, REVIEW#, COST# and LISTING# rows, so it passes 1 MB within weeks.
    A single-page Scan then silently returned a subset, so agents went missing from lists with no
    error anywhere. Every Scan in this module goes through here.
    """
    items, start_key = [], None
    while True:
        page_kwargs = dict(kwargs)
        if start_key:
            page_kwargs['ExclusiveStartKey'] = start_key
        resp = tbl.scan(**page_kwargs)
        items.extend(resp.get('Items', []))
        start_key = resp.get('LastEvaluatedKey')
        if not start_key:
            return items


def _query_all(pk: str) -> list:
    items, start = [], None
    while True:
        kw = {'KeyConditionExpression': Key('agentId').eq(pk)}
        if start:
            kw['ExclusiveStartKey'] = start
        resp = table.query(**kw)
        items.extend(resp.get('Items', []))
        start = resp.get('LastEvaluatedKey')
        if not start:
            return items


# One chat turn calls several tools a few seconds apart, and each would otherwise scan the table
# again. A warm function reuses what it read for CACHE_SECONDS; the pages themselves refresh every
# 30 s, so the agent is never staler than the UI.
CACHE_SECONDS = 30
_cache: dict = {}


def _cached(key, loader):
    hit = _cache.get(key)
    now = datetime.now(timezone.utc).timestamp()
    if hit and now - hit[0] < CACHE_SECONDS:
        return hit[1]
    value = loader()
    _cache[key] = (now, value)
    return value


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


# ── Loading ───────────────────────────────────────────────────────────────────

def load_agents() -> list:
    rows = _cached('agents', lambda: [i for i in _scan_all(table, FilterExpression=Attr('sk').eq('INFO'))
                                      if not str(i.get('agentId', '')).startswith(NON_AGENT_PREFIXES)])
    return [dict(r) for r in rows]


def load_evidence() -> dict:
    return _cached('evidence', lambda: {r['agentId']: r for r in _scan_all(table, FilterExpression=Attr('sk').eq('EVIDENCE'))
                                        if r.get('agentId')})


def load_costs(days: int) -> list:
    cutoff = (datetime.now(timezone.utc).date() - timedelta(days=days)).isoformat()
    return _cached(f'costs:{days}', lambda: [r for r in _scan_all(table, FilterExpression=Attr('sk').begins_with('COST#') & Attr('sk').gte('COST#' + cutoff))
            if r.get('source') == 'cost-explorer'])


def platform_rows() -> dict:
    return _cached('platforms', lambda: {str(r.get('sk', '')).replace('PLATFORM#', ''): r
                                         for r in _query_all('FLOWAMP_PLATFORMS')})


# ── Shaping ───────────────────────────────────────────────────────────────────

def account_of(a: dict) -> str:
    parts = str(a.get('platformArn') or '').split(':')
    return parts[4] if len(parts) > 5 and parts[4] else str((a.get('platformMetadata') or {}).get('accountId') or '')


def reasons_of(a: dict) -> list:
    return [str(r.get('text')) for r in (a.get('operatingReasons') or []) if isinstance(r, dict) and r.get('text')]


def name_of(a: dict) -> str:
    return str(a.get('name') or a.get('displayName') or a.get('agentId') or '')


def compact(a: dict) -> dict:
    """One row of listAgents: enough to answer a fleet question, nothing that needs a drill-down."""
    reasons = reasons_of(a)
    row = {'agentId': a.get('agentId'), 'name': name_of(a), 'operatingStatus': a.get('operatingStatus') or 'unknown',
           'reason': reasons[0] if reasons else '', 'authorization': AUTHORIZATION.get(str(a.get('status') or ''), str(a.get('status') or '')),
           'platform': a.get('platform') or '', 'runtime': a.get('runtime') or '', 'account': account_of(a),
           'owner': a.get('owner') or ''}
    return {k: v for k, v in row.items() if v not in ('', None)}


def resolve_agent(agents: list, ref: str) -> dict:
    """An agent by id or display name. Raises ToolError with candidates when it cannot decide."""
    ref = str(ref or '').strip()
    if not ref:
        raise ToolError('Give an agent id or name (listAgents lists them).')
    by_id = [a for a in agents if a.get('agentId') == ref]
    if by_id:
        return by_id[0]
    low = ref.lower()
    exact = [a for a in agents if name_of(a).lower() == low]
    if len(exact) == 1:
        return exact[0]
    partial = exact or [a for a in agents if low in name_of(a).lower() or low in str(a.get('agentId', '')).lower()]
    if len(partial) == 1:
        return partial[0]
    if not partial:
        raise ToolError(f'No agent matches "{ref}". Use listAgents with query to search.')
    names = ', '.join(f'{name_of(a)} ({a.get("agentId")})' for a in partial[:6])
    raise ToolError(f'"{ref}" matches {len(partial)} agents: {names}{" ..." if len(partial) > 6 else ""}. '
                    f'Call again with the agentId.')


def _limit(v) -> int:
    try:
        return max(1, min(int(v), LIST_LIMIT_MAX))
    except (TypeError, ValueError):
        return LIST_LIMIT_DEFAULT


# ── Compliance (mirrors discovery-handler/compliance_evidence.group_checks) ──

def group_checks(items) -> list:
    groups = {}
    for i in items or ():
        k = str(i.get('check') or i.get('id') or '')
        if k:
            groups.setdefault(k, []).append(i)
    out = []
    for k, its in groups.items():
        sh = [i for i in its if i.get('source') == 'securityhub']
        failed = any(i.get('status') in FAIL for i in its)
        passed = any(i.get('status') in PASS for i in its)
        title = next((str(i.get('title')) for i in sh + its if i.get('title')), k)
        label = str((sh[0] if sh else its[0]).get('id') or k)
        if title.startswith(label + ' '):
            title = title[len(label) + 1:]
        out.append({'check': k, 'label': label, 'title': title,
                    'severity': str(next((i.get('severity') for i in sh + its if i.get('severity')), '')).upper(),
                    'status': 'FAILED' if failed else 'PASSED' if passed else str(its[0].get('status') or ''),
                    'sources': sorted({i.get('source') for i in its if i.get('source')}),
                    'ids': {str(i.get('id') or '') for i in its}, 'items': its})
    return out


def blocks(g: dict, listed: set) -> bool:
    if g['status'] != 'FAILED':
        return False
    if g['check'] in listed or g['ids'] & listed:
        return True
    return any(i.get('source') == 'securityhub' and i.get('status') in FAIL and str(i.get('severity')).upper() == 'CRITICAL'
               for i in g['items'])


def frameworks_of(item: dict) -> list:
    if item.get('source') == 'config':
        return [PACK_NAMES.get(item.get('pack'), item.get('pack'))] if item.get('pack') else []
    if item.get('source') == 'securityhub':
        out = []
        for s in item.get('standards') or []:
            key = str(s).split('/v/')[0]
            out.append(STANDARD_NAMES.get(key, key.replace('-', ' ')))
        return out
    return ['FlowAMP governance checks'] if item.get('source') == 'flowamp' else []


# ── Tools ─────────────────────────────────────────────────────────────────────

def tool_list_agents(p: dict) -> dict:
    agents = load_agents()
    status = str(p.get('operatingStatus') or '').lower()
    q = str(p.get('query') or '').lower()
    rows = [a for a in agents
            if (not status or (a.get('operatingStatus') or 'unknown') == status)
            and (not p.get('platform') or a.get('platform') == p.get('platform'))
            and (not p.get('account') or account_of(a) == str(p.get('account')))
            and (not p.get('owner') or str(p.get('owner')).lower() in str(a.get('owner') or '').lower())
            and (not q or q in name_of(a).lower() or q in str(a.get('description') or '').lower())]
    rank = {s: i for i, s in enumerate(STATUS_ORDER)}
    rows.sort(key=lambda a: (rank.get(a.get('operatingStatus'), 99), name_of(a).lower()))
    limit = _limit(p.get('limit'))
    return {'total': len(rows), 'returned': min(limit, len(rows)), 'truncated': len(rows) > limit,
            'agents': [compact(a) for a in rows[:limit]], 'asOf': _now()}


def tool_get_agent(p: dict) -> dict:
    a = resolve_agent(load_agents(), p.get('agent') or p.get('agentId'))
    cov = a.get('enforcementCoverage') or {}
    comp = a.get('complianceSummary') or {}
    costs = [r for r in load_costs(30) if r.get('agentId') == a.get('agentId')]
    out = {
        **compact(a),
        'description': str(a.get('description') or '')[:600],
        'reasons': reasons_of(a),
        'platformStatus': a.get('platformStatus') or 'unknown',
        'listingStatus': a.get('listingStatus') or 'not listed',
        'category': a.get('category') or '', 'riskTier': a.get('riskTier') or '',
        'suggestedOwner': a.get('suggestedOwner') or '',
        'platformArn': a.get('platformArn') or '',
        'lastDiscoveredAt': a.get('lastDiscoveredAt') or a.get('updatedAt') or '',
        'enforcement': {'coverage': cov.get('status') or 'not checked', 'identity': cov.get('identityType') or 'none',
                        'why': cov.get('reason') or '', 'gateways': len(cov.get('gateways') or [])} if cov else 'not checked',
        'compliance': {'failingChecks': comp.get('failing') or [], 'failed': comp.get('failed', 0),
                       'passed': comp.get('passed', 0), 'checkedAt': comp.get('checkedAt', '')} if comp else 'no evidence yet',
        'cost30d': {'total': round(sum(float(r.get('totalCost') or 0) for r in costs), 4), 'days': len(costs)},
        'responsibleAiScore': a.get('score') if a.get('raiScoreStatus') != 'not-scored' else 'not scored',
    }
    return {k: v for k, v in out.items() if v not in ('', None, [])}


def tool_fleet_summary(_p: dict) -> dict:
    agents = load_agents()
    count = lambda key: {k: v for k, v in sorted(_counts(agents, key).items(), key=lambda kv: -kv[1])}
    by_status = _counts(agents, lambda a: a.get('operatingStatus') or 'unknown')
    reasons = {}
    for a in agents:
        for t in reasons_of(a)[:1]:
            reasons[t] = reasons.get(t, 0) + 1
    return {'totalAgents': len(agents),
            'byOperatingStatus': {s: by_status[s] for s in STATUS_ORDER + ('unknown',) if by_status.get(s)},
            'byAuthorization': count(lambda a: AUTHORIZATION.get(str(a.get('status') or ''), str(a.get('status') or 'unknown'))),
            'byPlatform': count(lambda a: a.get('platform') or 'unknown'),
            'byAccount': count(lambda a: account_of(a) or 'not on AWS'),
            'topReasons': [{'reason': k, 'agents': v} for k, v in sorted(reasons.items(), key=lambda kv: -kv[1])[:8]],
            'asOf': _now()}


def _counts(rows, key) -> dict:
    out = {}
    for r in rows:
        k = key(r)
        out[k] = out.get(k, 0) + 1
    return out


def tool_compliance(p: dict) -> dict:
    agents = {a['agentId']: a for a in load_agents()}
    evidence = load_evidence()
    listed = set((platform_rows().get('compliance') or {}).get('blockingControls') or [])
    want = str(p.get('framework') or '').lower()
    fw, failing, blocked = {}, {}, []
    for aid, row in evidence.items():
        if aid not in agents:
            continue
        groups = group_checks(row.get('items'))
        agent_blocks = []
        for g in groups:
            for item in g['items']:
                for f in frameworks_of(item):
                    e = fw.setdefault(f, {'agents': set(), 'failing': set()})
                    e['agents'].add(aid)
                    if item.get('status') in FAIL:
                        e['failing'].add(aid)
            if g['status'] == 'FAILED':
                c = failing.setdefault(g['label'], {'check': g['label'], 'title': g['title'], 'severity': g['severity'], 'agents': 0})
                c['agents'] += 1
                if blocks(g, listed):
                    agent_blocks.append(g['label'])
        if agent_blocks:
            blocked.append({'agent': name_of(agents[aid]), 'agentId': aid, 'blockingChecks': agent_blocks})
    frameworks = [{'framework': f, 'agentsEvaluated': len(e['agents']), 'agentsPassing': len(e['agents'] - e['failing'])}
                  for f, e in sorted(fw.items()) if not want or want in f.lower()]
    if want and not frameworks:
        raise ToolError(f'No framework matches "{p.get("framework")}". Known: {", ".join(sorted(fw)) or "none yet"}.')
    with_aws = sum(1 for aid, r in evidence.items() if aid in agents and any(i.get('source') != 'flowamp' for i in r.get('items') or []))
    return {'frameworks': frameworks,
            'blockedAgents': blocked[:25], 'blockedTotal': len(blocked),
            'topFailingChecks': sorted(failing.values(), key=lambda c: -c['agents'])[:10],
            'blockingList': sorted(listed),
            'agentsWithAwsEvidence': with_aws, 'agentsTotal': len(agents),
            'note': 'Evidence comes from AWS Security Hub and AWS Config conformance packs on each agent\'s own '
                    'resources, plus FlowAMP governance checks. A failing Security Hub CRITICAL control, or a check '
                    'on the blocking list, blocks the agent.',
            'checkedAt': max((r.get('checkedAt') or '' for r in evidence.values()), default='')}


def tool_agent_compliance(p: dict) -> dict:
    a = resolve_agent(load_agents(), p.get('agent') or p.get('agentId'))
    row = table.get_item(Key={'agentId': a['agentId'], 'sk': 'EVIDENCE'}).get('Item') or {}
    listed = set((platform_rows().get('compliance') or {}).get('blockingControls') or [])
    groups = group_checks(row.get('items'))
    rank = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFORMATIONAL': 4}
    groups.sort(key=lambda g: (g['status'] != 'FAILED', rank.get(g['severity'], 5), g['label']))
    checks = []
    for g in groups:
        controls = sorted({f"{PACK_NAMES.get(i.get('pack'), i.get('pack'))}: {', '.join(i.get('controls') or [])}"
                           for i in g['items'] if i.get('source') == 'config' and i.get('controls')})
        checks.append({k: v for k, v in {
            'check': g['label'], 'title': g['title'], 'severity': g['severity'], 'result': g['status'],
            'blocks': blocks(g, listed) or None, 'sources': g['sources'],
            'frameworks': sorted({f for i in g['items'] for f in frameworks_of(i)}),
            'frameworkControls': controls,
            'detail': next((str(i.get('detail')) for i in g['items'] if i.get('detail')), ''),
        }.items() if v not in ('', None, [])})
    return {'agent': name_of(a), 'agentId': a['agentId'], 'checks': checks,
            'failing': sum(1 for c in checks if c['result'] == 'FAILED'), 'checkedAt': row.get('checkedAt') or 'never'}


def tool_enforcement(_p: dict) -> dict:
    rows = platform_rows()
    enf = rows.get('enforcement') or {}
    gateways = {r.get('gatewayArn'): r for r in _query_all('FLOWAMP_ENFORCEMENT') if str(r.get('sk', '')).startswith('GATEWAY#')}
    applied = enf.get('appliedGates') or {}
    gates = []
    for e in enf.get('enforcedGateways') or []:
        arn = e.get('gatewayArn')
        g, a = gateways.get(arn) or {}, applied.get(arn) or {}
        gates.append({k: v for k, v in {
            'gateway': g.get('name') or str(arn).rsplit('/', 1)[-1], 'account': g.get('account') or '',
            'mode': a.get('mode') or e.get('mode') or 'LOG_ONLY', 'enabled': e.get('enabled', True) is not False,
            'status': a.get('status') or 'not applied', 'agentsAllowed': a.get('allows'),
            'appliedAt': a.get('appliedAt') or '', 'error': a.get('error') or '',
        }.items() if v not in ('', None)})
    agents = load_agents()
    coverage = _counts(agents, lambda a: (a.get('enforcementCoverage') or {}).get('status') or 'not checked')
    return {'gates': gates, 'gatewaysDiscovered': len(gateways),
            'agentCoverage': coverage,
            # The gate's denials surface as the policy-denied reason (an ENFORCEMENT row from the gate).
            'agentsDeniedByPolicy': sum(1 for a in agents if any((r or {}).get('code') == 'policy-denied'
                                                                 for r in a.get('operatingReasons') or [])),
            'note': 'The gate is one Cedar forbid per enforced gateway: every call is denied unless the caller is an '
                    'authorized agent FlowAMP can identify (or an exempt caller). LOG_ONLY records decisions without '
                    'denying; ENFORCE denies.',
            'lastAppliedAt': enf.get('lastAppliedAt') or ''}


def tool_costs(p: dict) -> dict:
    try:
        days = max(1, min(int(p.get('days') or 30), 90))
    except (TypeError, ValueError):
        raise ToolError('days must be a number from 1 to 90.')
    by = str(p.get('groupBy') or 'agent')
    if by not in ('agent', 'account', 'component'):
        raise ToolError('groupBy must be agent, account or component.')
    agents = {a['agentId']: a for a in load_agents()}
    rows = load_costs(days)
    total = sum(float(r.get('totalCost') or 0) for r in rows)
    groups = {}
    for r in rows:
        amt = float(r.get('totalCost') or 0)
        if by == 'component':
            comp = r.get('costByComponent') or {}
            known = 0.0
            for k in COMPONENTS:
                v = float(comp.get(k) or 0)
                known += v
                groups[k] = groups.get(k, 0) + v
            groups['other'] = groups.get('other', 0) + max(0.0, amt - known)
            continue
        a = agents.get(r.get('agentId')) or {}
        k = (account_of(a) or 'unknown') if by == 'account' else (name_of(a) or r.get('agentId'))
        groups[k] = groups.get(k, 0) + amt
    limit = _limit(p.get('limit') or 10)
    items = sorted(((k, v) for k, v in groups.items() if v > 0), key=lambda kv: -kv[1])
    return {'days': days, 'total': round(total, 4), 'currency': 'USD', 'groupBy': by,
            'items': [{by: k, 'cost': round(v, 4), 'share': round(100 * v / total) if total else 0} for k, v in items[:limit]],
            'truncated': len(items) > limit,
            'agentsWithCost': len({r.get('agentId') for r in rows}), 'agentsTotal': len(agents),
            'latestDay': max((r.get('date') or '' for r in rows), default=''),
            'note': 'From AWS Cost Explorer, attributed by the flowamp:agentId cost-allocation tag. Model token cost is '
                    'usually not attributed (Bedrock bills tokens to the model, not the calling runtime); the two most '
                    'recent days are estimates.'}


def tool_sources(_p: dict) -> dict:
    names = {'native': 'This AWS account', 'aws-org': 'AWS Organizations', 'agent-registry': 'AWS Agent Registry',
             'microsoft': 'Microsoft Foundry', 'compliance-evidence': 'Compliance evidence (Security Hub, Config)',
             'enforcement': 'Enforcement coverage', 'okta': 'Okta (simulated)', 'mulesoft': 'MuleSoft (simulated)'}
    out = []
    for key, r in sorted(platform_rows().items()):
        if key in ('compliance',):
            continue   # a settings row (blocking list), not a source
        out.append({k: v for k, v in {'source': names.get(key, key), **{f: r.get(f) for f in SOURCE_FIELDS}}.items()
                    if v not in ('', None)})
    return {'sources': out}


TOOLS = {
    'listAgents': tool_list_agents, 'getAgent': tool_get_agent, 'getFleetSummary': tool_fleet_summary,
    'getCompliance': tool_compliance, 'getAgentCompliance': tool_agent_compliance,
    'getEnforcement': tool_enforcement, 'getCosts': tool_costs, 'listSources': tool_sources,
}

# The gateway prefixes the visible tool name with its target name, e.g.
# "agent-management___listAgents": THREE underscores.
TOOL_NAME_DELIMITER = '___'


def handler(event, context):
    """AgentCore Gateway Lambda target. The tool name arrives on the client context; the event IS
    the tool's arguments. The result is returned directly; the gateway wraps it as the MCP result."""
    custom = getattr(getattr(context, 'client_context', None), 'custom', None) or {}
    name = str(custom.get('bedrockAgentCoreToolName', '')).split(TOOL_NAME_DELIMITER)[-1]
    params = {k: v for k, v in (event or {}).items() if v not in (None, '')} if isinstance(event, dict) else {}
    fn = TOOLS.get(name)
    if not fn:
        return {'error': f'Unknown tool "{name}". Available: {", ".join(TOOLS)}.'}
    try:
        return json.loads(json.dumps(fn(params), cls=DecimalEncoder))
    except ToolError as e:
        return {'error': str(e)}
    except Exception as e:  # noqa: BLE001
        print(f'tool {name} failed: {type(e).__name__}: {e}')
        return {'error': f'{name} failed ({type(e).__name__}); the data may be temporarily unavailable. Try again, '
                         f'or ask the user to check the FlowAMP page directly.'}
