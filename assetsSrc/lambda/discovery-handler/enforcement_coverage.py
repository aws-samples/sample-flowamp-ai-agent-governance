# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Enforcement coverage: can FlowAMP's approve/deny be enforced on this agent, and how?

FlowAMP's enforcement design gates agents at AgentCore Gateway
with one Cedar `forbid` that lets through only authorized agents. That needs the gateway to know
WHICH agent is calling, whoever is behind it. This module decides, per agent, the identity the gate
would match on, or why there is none. It is read-only and pure: the handler passes what it read from
the AgentCore control plane and writes what comes back.

Identity, most specific first:
  workload  The runtime was created with an IAM workload identity template (preview), so its calls
            carry `originIdentity` and agents sharing a role can still be told apart. Only AgentCore
            Runtime supports this; a harness cannot carry a template.
  role      The agent's execution role is used by no other agent, so the role ARN identifies it.
            Cedar sees an assumed role as `arn:aws:sts::<account>:assumed-role/<name>` (path dropped).
  entra     Microsoft Foundry: the agent's Entra agent identity, on a JWT gateway trusting the tenant.
  none      Not identifiable, with the reason (a shared role, no identity reported).
Amazon EKS agents use `workload` too (IAM workload identity through EKS Pod Identity); Bedrock Agents
Classic is out of scope for now.
"""
from __future__ import annotations

import re
from collections import Counter

SENTINEL_PK = 'FLOWAMP_ENFORCEMENT'
GATEWAY_PREFIX = 'GATEWAY#'
ENGINE_PREFIX = 'ENGINE#'

_GATEWAY_ARN = re.compile(r'^arn:aws[a-z-]*:bedrock-agentcore:([a-z0-9-]+):(\d{12}):gateway/[A-Za-z0-9_-]+$')
_ENGINE_ARN = re.compile(r'^arn:aws[a-z-]*:bedrock-agentcore:([a-z0-9-]+):(\d{12}):policy-engine/[A-Za-z0-9_-]+$')
MODES = ('LOG_ONLY', 'ENFORCE')
# How the gate's policy engine is chosen for a gateway: the one already attached, an existing engine
# in the gateway's account and Region, or one FlowAMP creates (only once write access is enabled).
ENGINE_CHOICES = ('attached', 'existing', 'create')


def normalize_config(entries, gateways: dict) -> tuple[list, list]:
    """Validate the enforced-gateway list an operator saved. Returns (entries, errors).

    `gateways` maps gateway ARN -> its discovered row, so a choice can be checked against what the
    gateway actually has: a gateway takes at most ONE policy engine (one engine can serve many
    gateways), and an engine must be in the gateway's account and Region.
    """
    out, errors, seen = [], [], set()
    for e in entries or ():
        e = e if isinstance(e, dict) else {'gatewayArn': e}
        arn = str(e.get('gatewayArn') or '').strip()
        gm = _GATEWAY_ARN.match(arn)
        if not gm:
            errors.append(f'Not an AgentCore gateway ARN: {arn[:200]}')
            continue
        if arn in seen:
            continue
        seen.add(arn)
        mode = str(e.get('mode') or 'LOG_ONLY').upper()
        if mode not in MODES:
            errors.append(f'{arn}: mode must be LOG_ONLY or ENFORCE')
            continue
        choice = str(e.get('engine') or 'attached')
        if choice not in ENGINE_CHOICES:
            errors.append(f'{arn}: engine must be attached, existing or create')
            continue
        known = gateways.get(arn) or {}
        attached = known.get('policyEngineArn') or ''
        engine_arn = ''
        if choice == 'attached':
            if known and not attached:
                errors.append(f'{arn}: has no policy engine attached; choose an existing engine or create one')
                continue
            engine_arn = attached
        elif choice == 'existing':
            engine_arn = str(e.get('policyEngineArn') or '').strip()
            em = _ENGINE_ARN.match(engine_arn)
            if not em:
                errors.append(f'{arn}: not a policy engine ARN: {engine_arn[:200]}')
                continue
            if (em.group(1), em.group(2)) != (gm.group(1), gm.group(2)):
                errors.append(f'{arn}: the policy engine must be in the gateway\'s account and Region')
                continue
            if attached and attached != engine_arn:
                errors.append(f'{arn}: already uses policy engine {attached}; a gateway takes only one')
                continue
        out.append({'gatewayArn': arn, 'engine': choice, 'policyEngineArn': engine_arn, 'mode': mode,
                    'enabled': e.get('enabled', True) is not False,
                    **{k: str(e[k])[:100] for k in ('addedBy', 'addedAt') if e.get(k)}})
    return out, errors


def engine_row(pe: dict, account: str, region: str, now_iso: str) -> dict:
    arn = pe.get('policyEngineArn') or ''
    return {'agentId': SENTINEL_PK, 'sk': ENGINE_PREFIX + arn, 'policyEngineArn': arn,
            'policyEngineId': pe.get('policyEngineId') or '', 'name': pe.get('name') or '',
            'status': pe.get('status') or '', 'account': account, 'region': region, 'checkedAt': now_iso}

_ROLE_ARN = re.compile(r'^arn:(aws[a-z-]*):iam::(\d{12}):role/(?:.*/)?([^/]+)$')


def cedar_role_principal(role_arn: str) -> str:
    """The `principal.id` Cedar sees for calls made with this role, or '' if not a role ARN."""
    m = _ROLE_ARN.match(str(role_arn or ''))
    return f'arn:{m.group(1)}:sts::{m.group(2)}:assumed-role/{m.group(3)}' if m else ''


def role_counts(facts: dict) -> Counter:
    """How many agents use each execution role, across everything scanned. A role is only an
    identity when exactly one agent uses it."""
    return Counter(f['roleArn'] for f in facts.values() if f.get('roleArn'))


# Coverage status, per agent:
#   ready         the gate can identify it today
#   needs-setup   it can be identified once the listed step is done
#   unsupported   no identity the gateway can match, and no step that gives it one
#   out-of-scope  deliberately not covered yet (Bedrock Agents Classic)
# hardStop names the optional, opt-in kill switch beyond the gateway: an explicit IAM deny on the
# agent's dedicated role (stops direct AWS calls too), or disabling a Foundry agent's Entra identity.


def eks_key(source_id: str) -> str:
    """`<account>/<region>/<cluster>/<namespace>/<deployment>` from an EKS deployment ARN
    (arn:aws:eks:<region>:<account>:deployment/<cluster>/<namespace>/<name>/<uid>), or ''."""
    parts = str(source_id or '').split(':')
    if len(parts) < 6 or parts[2] != 'eks' or not parts[5].startswith('deployment/'):
        return ''
    path = parts[5].split('/')
    return f'{parts[4]}/{parts[3]}/{path[1]}/{path[2]}/{path[3]}' if len(path) >= 4 else ''


def eks_fact(agent: dict, associations: dict) -> dict | None:
    """The Pod Identity association for an EKS agent. `associations` maps
    `<account>/<region>/<cluster>/<namespace>/<serviceAccount>` -> association. Matched only on the
    service account named after the deployment (one service account per agent deployment): no
    guessing from other service accounts in the namespace, which may belong to unrelated pods."""
    key = eks_key((agent.get('platformMetadata') or {}).get('sourceId') or agent.get('platformArn'))
    return associations.get(key) if key else None


def classify(agent: dict, fact: dict | None, roles: Counter, now_iso: str) -> dict | None:
    """The `enforcementCoverage` map stored on the agent's INFO row, or None when this run learned
    nothing about the agent (an account or Region not read), so the stored value stays."""
    platform = str(agent.get('platform') or '')
    runtime_label = str(agent.get('runtime') or '')
    meta = agent.get('platformMetadata') or {}
    base = {'checkedAt': now_iso}

    if 'Classic' in runtime_label:
        return {**base, 'identityType': 'none', 'status': 'out-of-scope', 'enforceable': False, 'hardStop': '',
                'reason': 'Bedrock Agents Classic is not covered by enforcement yet'}

    if platform == 'microsoft':
        ident = str(meta.get('agentIdentity') or '')
        if ident:
            return {**base, 'identityType': 'entra', 'status': 'needs-setup', 'enforceable': False,
                    'principalId': ident, 'hardStop': 'entra-disable',
                    'reason': 'Identified by its Entra agent identity on a JWT gateway that trusts your Entra '
                              'tenant (attach it to the same policy engine). Gates its calls into AWS only; its '
                              'Azure model calls never reach AWS.'}
        return {**base, 'identityType': 'none', 'status': 'unsupported', 'enforceable': False, 'hardStop': '',
                'reason': 'Foundry reported no Entra agent identity for this agent'}

    if platform == 'agent-registry':
        if meta.get('sourceType') == 'AWS::EKS::Deployment':
            if fact is None:
                return {**base, 'identityType': 'none', 'status': 'needs-setup', 'enforceable': False,
                        'hardStop': '', 'kind': 'eks',
                        'reason': 'Amazon EKS: no Pod Identity association found for its service account '
                                  '(one service account per deployment, named after it, with its own role).'}
            # With its association it falls through to the role / workload identity rules below.
        else:
            return {**base, 'identityType': 'none', 'status': 'unsupported', 'enforceable': False, 'hardStop': '',
                    'reason': 'Found only in AWS Agent Registry, with no platform FlowAMP can read an identity from'}

    if fact is None:
        return None
    role = fact.get('roleArn') or ''
    out = {**base, 'kind': fact.get('kind', ''), 'roleArn': role,
           'platformVersion': fact.get('platformVersion') or '',
           'workloadIdentityTemplateArn': fact.get('templateArn') or '',
           'gateways': sorted(fact.get('gateways') or []),
           'modelParams': fact.get('modelParams') or {}}
    if fact.get('templateArn'):
        return {**out, 'identityType': 'workload', 'status': 'ready', 'enforceable': True,
                'hardStop': 'iam-deny' if roles.get(role, 0) == 1 else '',
                'reason': 'Calls carry an IAM workload identity (originIdentity)'}
    shared = roles.get(role, 0)
    if role and shared == 1:
        why = ('Harnesses cannot carry a workload identity; identified by its dedicated execution role'
               if fact.get('kind') == 'harness' else
               'Identified by its dedicated Pod Identity role' if fact.get('kind') == 'eks' else
               'No workload identity template; identified by its dedicated execution role')
        return {**out, 'identityType': 'role', 'status': 'ready', 'enforceable': True, 'hardStop': 'iam-deny',
                'principalId': cedar_role_principal(role), 'reason': why}
    if role:
        fix = ('give it a dedicated execution role' if fact.get('kind') == 'harness' else
               'give its service account a dedicated Pod Identity role' if fact.get('kind') == 'eks' else
               'give it a dedicated execution role, or re-create it with a workload identity template')
        return {**out, 'identityType': 'none', 'status': 'needs-setup', 'enforceable': False, 'hardStop': '',
                'sharedWith': shared - 1,
                'reason': f'Shares its execution role with {shared - 1} other agent'
                          f'{"s" if shared - 1 != 1 else ""}: {fix}'}
    return {**out, 'identityType': 'none', 'status': 'unsupported', 'enforceable': False, 'hardStop': '',
            'reason': 'No execution role reported'}


def gateway_row(gw: dict, account: str, region: str, now_iso: str) -> dict:
    """A gateway as an enforcement point: how it authenticates callers and whether a policy engine
    is attached, and in which mode."""
    pec = gw.get('policyEngineConfiguration') or {}
    auth = gw.get('authorizerType') or ''
    arn = gw.get('gatewayArn') or ''
    return {
        'agentId': SENTINEL_PK, 'sk': GATEWAY_PREFIX + arn,
        'gatewayArn': arn, 'name': gw.get('name') or '', 'gatewayId': gw.get('gatewayId') or '',
        'account': account, 'region': region, 'status': gw.get('status') or '',
        'authorizerType': auth,
        'policyEngineArn': pec.get('arn') or '', 'policyEngineMode': pec.get('mode') or '',
        # Only an AWS_IAM gateway sees the caller's role or workload identity, which is what the
        # FlowAMP gate matches on.
        'identifiesAgents': auth == 'AWS_IAM',
        'checkedAt': now_iso,
    }


def harness_gateways(harness: dict) -> list:
    """Gateway ARNs a harness is configured to call (its `agentcore_gateway` tools)."""
    out = []
    for t in harness.get('tools') or []:
        cfg = (t or {}).get('config') or (t or {}).get('configuration') or {}
        gw = (cfg.get('agentCoreGateway') or cfg.get('agentcoreGateway') or {}) if isinstance(cfg, dict) else {}
        arn = gw.get('gatewayArn') or (t or {}).get('gatewayArn')
        if arn:
            out.append(arn)
    return out
