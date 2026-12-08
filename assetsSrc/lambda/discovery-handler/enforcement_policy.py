# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""The FlowAMP gate: one Cedar `forbid` per enforced gateway, generated from human decisions.

    forbid every call to this gateway UNLESS the caller is an authorized agent (or an exempt caller)

Policy in AgentCore is default-deny with forbid-wins, so this composes with the customer's own
`permit` policies instead of replacing them: their permits still decide who may use which tool or
model, and FlowAMP only vetoes. Removing FlowAMP's policy leaves theirs exactly as they were.

The allow list is the HUMAN decision (Authorization), never the operating status: a denied agent
reads Blocked, and if Blocked fed back into the list the gate would deny itself shut. Pure and
deterministic (sorted lists, no clock unless passed), so a preview can be diffed against the
policy last applied and an unchanged fleet produces an unchanged policy.

Docs: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-core-concepts.html
"""
from __future__ import annotations

import hashlib
import re

# Authorization values that may run. Everything else (awaiting review, suspended, rejected,
# retired) is denied by being absent from the list.
AUTHORIZED = ('active', 'non-compliant')
POLICY_NAME_PREFIX = 'flowamp_gate_'
# Cedar policy names: letters, digits and underscores.
_NAME_SAFE = re.compile(r'[^A-Za-z0-9_]')


def cedar_str(v) -> str:
    """A Cedar string literal. Identities come from AWS and Azure, but are still escaped: a quote
    in an id must never be able to close the literal and change the policy."""
    s = str(v).replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n').replace('\r', '\\r')
    return f'"{s}"'


def cedar_set(values) -> str:
    vals = sorted({str(v) for v in values if v})
    if not vals:
        return '[]'
    return '[\n      ' + ',\n      '.join(cedar_str(v) for v in vals) + '\n    ]'


def cedar_role_principal(arn: str) -> str:
    """An exempt caller given as a role ARN, in the form Cedar matches (assumed-role, no path)."""
    m = re.match(r'^arn:(aws[a-z-]*):iam::(\d{12}):role/(?:.*/)?([^/]+)$', str(arn or '').strip())
    return f'arn:{m.group(1)}:sts::{m.group(2)}:assumed-role/{m.group(3)}' if m else str(arn or '').strip()


def policy_name(gateway_arn: str) -> str:
    gid = str(gateway_arn).rsplit('/', 1)[-1]
    return (POLICY_NAME_PREFIX + _NAME_SAFE.sub('_', gid))[:48]


def _quarantined(agent: dict) -> bool:
    return any((r or {}).get('code') == 'quarantined' for r in agent.get('operatingReasons') or [])


def _budget_stopped(agent: dict) -> bool:
    return any((r or {}).get('code') == 'budget-stop' for r in agent.get('operatingReasons') or [])


def _compliance_blocked(agent: dict) -> bool:
    # A blocking control failing (Security Hub CRITICAL, or on the operator's blocking list).
    # Derived from evidence, not from enforcement, so it cannot feed back on the gate.
    return any((r or {}).get('code') == 'compliance-blocked' for r in agent.get('operatingReasons') or [])


def decide(agents) -> dict:
    """Split the fleet for the gate. Returns lists of agent summaries:
       allowed        authorized and identifiable: on the gate's list
       denied         identifiable but not authorized (or quarantined, or budget-stopped): blocked
       unenforceable  authorized but with no identity the gateway can match: NOT protected
    Agents with no coverage record yet are reported as unenforceable too: the gate cannot match
    what it has never identified."""
    allowed, denied, unenforceable = [], [], []
    for a in agents or ():
        cov = a.get('enforcementCoverage') or {}
        summary = {'agentId': a.get('agentId'), 'name': a.get('name') or a.get('agentId'),
                   'identityType': cov.get('identityType') or 'none', 'principalId': cov.get('principalId') or '',
                   'workloadSubject': cov.get('workloadSubject') or '', 'workloadIssuer': cov.get('workloadIssuer') or ''}
        authorized = str(a.get('status') or '') in AUTHORIZED
        stop = _quarantined(a) or _budget_stopped(a) or _compliance_blocked(a)
        has_id = bool(cov.get('enforceable') and (summary['principalId'] or summary['workloadSubject']))
        if authorized and not stop and has_id:
            allowed.append(summary)
        elif has_id:
            summary['why'] = ('quarantined' if _quarantined(a) else 'budget hard stop' if _budget_stopped(a)
                              else 'compliance block' if _compliance_blocked(a) else 'not authorized')
            denied.append(summary)
        elif authorized:
            summary['why'] = cov.get('reason') or 'not checked yet'
            unenforceable.append(summary)
    key = lambda x: str(x['name'])
    return {'allowed': sorted(allowed, key=key), 'denied': sorted(denied, key=key),
            'unenforceable': sorted(unenforceable, key=key)}


def gate_policy(gateway: dict, decision: dict, exempt=(), generated_at: str = '') -> dict:
    """The Cedar gate for one gateway, plus what it does, for the preview.

    An AWS_IAM gateway matches AWS agents by role or workload identity; a JWT gateway matches
    Microsoft Foundry agents by their Entra object id (`oid` claim). Each matches only the
    identity types it can see, so a Foundry agent is never listed on an IAM gateway's gate.
    """
    arn = gateway['gatewayArn']
    auth = gateway.get('authorizerType') or 'AWS_IAM'
    allowed = decision['allowed']
    lines = [f'// Managed by FlowAMP: do not edit, FlowAMP rewrites it.',
             f'// Denies every call to this gateway unless the caller is an agent FlowAMP has authorized.']
    if generated_at:
        lines.append(f'// Generated {generated_at}.')
    warnings = []
    if auth == 'AWS_IAM':
        roles = [a['principalId'] for a in allowed if a['identityType'] == 'role' and a['principalId']]
        workloads = {}
        for a in allowed:
            if a['identityType'] == 'workload' and a['workloadSubject'] and a['workloadIssuer']:
                workloads.setdefault(a['workloadIssuer'], []).append(a['workloadSubject'])
        exempt_ids = [cedar_role_principal(x) for x in exempt or () if x]
        branches = [f'{cedar_set(roles)}.contains(principal.id)']
        for issuer, subjects in sorted(workloads.items()):
            branches.append(
                '(principal has originIdentity &&\n'
                '     principal.originIdentity.subjectType == "workload" &&\n'
                f'     principal.originIdentity.issuer == {cedar_str(issuer)} &&\n'
                f'     {cedar_set(subjects)}.contains(principal.originIdentity.subject))')
        if exempt_ids:
            branches.append(f'{cedar_set(exempt_ids)}.contains(principal.id)')
        body = ('principal is AgentCore::IamEntity && (\n    '
                + ' ||\n    '.join(branches) + '\n  )')
        matched = len(roles) + sum(len(v) for v in workloads.values())
    elif auth == 'CUSTOM_JWT':
        oids = [a['principalId'] for a in allowed if a['identityType'] == 'entra' and a['principalId']]
        body = ('principal is AgentCore::OAuthUser && principal.hasTag("oid") &&\n  '
                f'{cedar_set(oids)}.contains(principal.getTag("oid"))')
        matched = len(oids)
        warnings.append('JWT gateway: matching on the Entra "oid" claim is not yet verified against a live gateway.')
    else:
        return {'gatewayArn': arn, 'policyName': policy_name(arn), 'cedar': '', 'supported': False,
                'warnings': [f'{auth or "Unknown"} gateways do not authenticate callers, so no agent can be '
                             f'identified and the gate cannot be applied.'], 'allows': 0}
    if matched == 0:
        warnings.append('No authorized agent can be identified on this gateway: the gate would deny EVERY call.')
    cedar = '\n'.join(lines) + '\n' + (
        'forbid (\n  principal,\n  action,\n'
        f'  resource == AgentCore::Gateway::{cedar_str(arn)}\n)\n'
        f'unless {{\n  {body}\n}};\n')
    return {'gatewayArn': arn, 'policyName': policy_name(arn), 'cedar': cedar, 'supported': True,
            'allows': matched, 'warnings': warnings,
            'fingerprint': hashlib.sha256(cedar.split('\n', 3)[-1].encode()).hexdigest()[:12]}


BASELINE_NAME_PREFIX = 'flowamp_baseline_'


def baseline_name(gateway_arn: str) -> str:
    gid = str(gateway_arn).rsplit('/', 1)[-1]
    return (BASELINE_NAME_PREFIX + _NAME_SAFE.sub('_', gid))[:48]


def baseline_policy(gateway_arn: str) -> str:
    """Attaching a policy engine makes a gateway default-deny: with only FlowAMP's forbid, nothing
    is permitted and every call fails. When FlowAMP attaches the engine itself (the gateway had
    none), this permit keeps the gateway's behaviour as it was, so the gate is the only new
    restriction. Not written when the customer attached the engine: their permits decide then."""
    return ('// Managed by FlowAMP: keeps this gateway open as it was before the policy engine was attached.\n'
            '// FlowAMP\'s gate (a forbid) still denies agents that are not authorized; forbid always wins.\n'
            f'permit (\n  principal,\n  action,\n  resource == AgentCore::Gateway::{cedar_str(gateway_arn)}\n);\n')


def preview(agents, config: dict, gateways: dict, generated_at: str = '') -> dict:
    """Everything the Enforcement page shows before anything is applied: one gate per enabled
    enforced gateway, and the fleet split it implies."""
    decision = decide(agents)
    policies = []
    for e in config.get('enforcedGateways') or []:
        if not e.get('enabled', True):
            continue
        gw = {**(gateways.get(e['gatewayArn']) or {}), 'gatewayArn': e['gatewayArn']}
        p = gate_policy(gw, decision, exempt=config.get('exemptPrincipals') or (), generated_at=generated_at)
        p.update({'mode': e.get('mode', 'LOG_ONLY'), 'policyEngineArn': e.get('policyEngineArn') or '',
                  'engine': e.get('engine', 'attached'), 'gatewayName': gw.get('name') or ''})
        policies.append(p)
    return {'policies': policies,
            'allowed': decision['allowed'], 'denied': decision['denied'],
            'unenforceable': decision['unenforceable'], 'generatedAt': generated_at}
