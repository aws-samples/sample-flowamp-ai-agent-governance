# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Compliance evidence from AWS Security Hub CSPM and AWS Config conformance packs, per agent.

FlowAMP does not evaluate infrastructure controls itself any more: AWS does, and this module only
joins what AWS reports to the agents FlowAMP knows (it replaced an LLM compliance scanner). Two sources, both running on the same AWS Config rules:

  Security Hub CSPM  one finding per control per resource, with a severity, the standards the
                     control belongs to (AI Security Best Practices, Foundational Security Best
                     Practices, ...) and the resource ARN.
  Config packs       one evaluation per rule per resource for each conformance pack (NIST-AI-RMF,
                     EU-AI-ACT, ...), sent by AWS Config to Security Hub as findings; the framework
                     controls each rule maps to come from the packs in FlowAMP's account.

Agent resources join on the ARNs discovery stores: platformArn and, for a harness, the
backingRuntimeArn of its `harness_<name>` runtime (Config records that runtime; it does not
record harnesses). Config names a runtime by its id, which is the ARN suffix after `runtime/`.
Results about the account rather than one agent (most rules: CloudTrail, S3, IAM, KMS) are kept
per account and shown as context; they never block an agent.

Pure: the handler passes what it read and writes what comes back.
"""
from __future__ import annotations

import re

SENTINEL_PK = 'FLOWAMP_COMPLIANCE'
EVIDENCE_SK = 'EVIDENCE'

# Security Hub resource types and Config resource types that belong to an agent.
SH_AGENT_TYPES = ('AwsBedrockAgentCoreRuntime', 'AwsBedrockAgentCoreGateway', 'AwsBedrockAgentCoreMemory')
CONFIG_AGENT_TYPES = ('AWS::BedrockAgentCore::Runtime', 'AWS::BedrockAgentCore::Gateway',
                      'AWS::BedrockAgentCore::Memory')
_PACK_SUFFIX = re.compile(r'-conformance-pack-[a-z0-9]+$')
# Security Hub names the Config rule behind a control `securityhub-<rule>-<8 hex>`.
_SH_RULE = re.compile(r'^securityhub-(.+)-[0-9a-f]{8}$')
FAIL = ('FAILED', 'NON_COMPLIANT')
PASS = ('PASSED', 'COMPLIANT')


def rule_name(config_rule: str) -> str:
    """A conformance pack rule without the pack's random suffix."""
    return _PACK_SUFFIX.sub('', str(config_rule or ''))


def check_key(item: dict) -> str:
    """The underlying check an item reports on, the same for both AWS sources.

    Security Hub and a conformance pack evaluate the same AWS Config rule (BedrockAgentCore.1 IS
    bedrockagentcore-runtime-private-network-required), so counting both would report one problem
    twice. A Security Hub item carries its rule as `check`; a Config item's id is the rule."""
    return str(item.get('check') or item.get('id') or '')


def _sh_rule(finding: dict) -> str:
    pf = finding.get('ProductFields') or {}
    for k, v in pf.items():
        if k.startswith('RelatedAWSResources:') and k.endswith('/name'):
            m = _SH_RULE.match(str(v or ''))
            if m:
                return m.group(1)
    return ''


def group_checks(items) -> list:
    """Items grouped by underlying check, one entry per check:
    {check, label, title, severity, status, sources, ids, items}. `label` prefers the Security Hub
    control id (what operators search for); `status` is FAILED if any source fails it."""
    groups = {}
    for i in items or ():
        k = check_key(i)
        if k:
            groups.setdefault(k, []).append(i)
    out = []
    for k, its in groups.items():
        sh = [i for i in its if i.get('source') == 'securityhub']
        failed = any(i.get('status') in FAIL for i in its)
        passed = any(i.get('status') in PASS for i in its)
        out.append({
            'check': k, 'label': (sh[0].get('id') if sh else its[0].get('id')) or k,
            'title': next((i.get('title') for i in its if i.get('title')), ''),
            'severity': next((i.get('severity') for i in sh + its if i.get('severity')), ''),
            'status': 'FAILED' if failed else 'PASSED' if passed else (its[0].get('status') or ''),
            'sources': sorted({i.get('source') for i in its if i.get('source')}),
            'ids': sorted({str(i.get('id')) for i in its if i.get('id')}),
            'items': its,
        })
    return sorted(out, key=lambda g: g['label'])


def index_resources(info_rows) -> dict:
    """Resource ARN (and runtime/gateway id) -> agentId, for the agents FlowAMP knows.

    A harness gets both its own ARN and its backing runtime; an agent also gets the gateways its
    tools go through (from enforcement coverage), so a gateway finding shows on the agents that
    use that gateway."""
    idx = {}
    for row in info_rows or ():
        aid = row.get('agentId')
        if not aid:
            continue
        arns = [row.get('platformArn'), row.get('backingRuntimeArn')]
        arns += list(((row.get('enforcementCoverage') or {}).get('gateways')) or [])
        for arn in arns:
            arn = str(arn or '').strip()
            if not arn:
                continue
            idx.setdefault(arn, set()).add(aid)
            tail = arn.rsplit('/', 1)[-1]
            if ':runtime/' in arn or ':gateway/' in arn:
                idx.setdefault(tail, set()).add(aid)   # Config names a resource by its id
    return idx


def pack_rule_map(packs: dict) -> dict:
    """{rule (no suffix): {pack: [controls]}} from the conformance packs read in FlowAMP's account.

    `packs` maps pack name -> that pack's DescribeConformancePackCompliance rule list. The AWS-managed
    packs (NIST-AI-RMF, EU-AI-ACT) are the same template in every account, so this copy says which
    packs a member account's rule belongs to and which framework controls it maps to."""
    out = {}
    for pack, rules in (packs or {}).items():
        for r in rules or ():
            out.setdefault(rule_name(r.get('ConfigRuleName')), {})[pack] = sorted(r.get('Controls') or [])
    return out


_CONFIG_STATUS = {'FAILED': 'NON_COMPLIANT', 'PASSED': 'COMPLIANT', 'WARNING': 'NON_COMPLIANT',
                  'NOT_AVAILABLE': 'NOT_APPLICABLE'}


def from_config_findings(findings, idx, rule_packs: dict) -> dict:
    """Per-agent items from AWS Config rule evaluations that Config sent to Security Hub.

    This is how conformance pack results reach FlowAMP from every account: the Security Hub
    administrator sees every member's findings, so no per-account Config read is needed. A finding
    names its rule (`<rule>-conformance-pack-<pack id>`) and the resource ARN, but not the pack, so
    the pack and its framework controls come from `rule_packs` (pack_rule_map). A rule in two packs
    yields one item per pack, as a local pack read would. A rule in no known pack is kept with no
    pack: still evidence, just not attributed to a framework."""
    per_agent = {}
    for f in findings or ():
        pf = f.get('ProductFields') or {}
        raw = pf.get('aws/config/ConfigRuleName') or f.get('Title') or ''
        if '-conformance-pack-' not in raw:
            continue   # a standalone Config rule, not part of a pack
        res = (f.get('Resources') or [{}])[0] or {}
        agents = idx.get(res.get('Id') or '')
        if not agents:
            continue
        rule = rule_name(raw)
        status = pf.get('aws/config/ConfigComplianceType') or _CONFIG_STATUS.get(
            str((f.get('Compliance') or {}).get('Status') or ''), '')
        base = {'source': 'config', 'id': rule, 'status': status, 'resource': res.get('Id') or '',
                'resourceType': res.get('Type') or '', 'account': f.get('AwsAccountId') or '',
                'region': f.get('Region') or '', 'updatedAt': f.get('UpdatedAt') or ''}
        for pack, controls in sorted((rule_packs.get(rule) or {'': []}).items()):
            item = {**base, 'pack': pack, 'controls': controls}
            for a in agents:
                per_agent.setdefault(a, []).append(item)
    # One finding per rule per resource per pack copy: collapse exact repeats.
    for a, items in per_agent.items():
        seen, uniq = set(), []
        for i in items:
            k = (i['pack'], i['id'], i['resource'])
            if k not in seen:
                seen.add(k)
                uniq.append(i)
        per_agent[a] = uniq
    return per_agent


def keep_standard(standard_id: str, known) -> bool:
    """Whether a standard a finding names is still enabled where the finding lives.

    A finding keeps listing a standard after the standard is disabled, until the control is next
    evaluated (days, for a periodic control), so a framework would linger on the Compliance page.
    `known` is None when the account's standards could not be read: keep everything. Otherwise
    {'ids': set, 'exact': bool}: `exact` means read from the account itself (GetEnabledStandards);
    not exact means taken from the organization's central configuration policy, which never lists
    service-managed standards (AWS Control Tower's is enabled by Control Tower, not by the policy),
    so those are kept."""
    if not known:
        return True
    return standard_id in known['ids'] or (not known.get('exact') and standard_id.startswith('service-managed-'))


def from_securityhub(findings, idx, enabled_standards=None) -> tuple[dict, dict]:
    """Split Security Hub findings into (per agent, per account).

    Returns ({agentId: [item]}, {"<account>/<region>": [item]}). Archived or suppressed findings
    are expected to be filtered by the caller (RecordState ACTIVE, Workflow not SUPPRESSED).
    `enabled_standards` maps (account, region) to what keep_standard() takes; a scope missing
    from it keeps every standard its findings name."""
    enabled_standards = enabled_standards or {}
    per_agent, per_account = {}, {}
    for f in findings or ():
        comp = f.get('Compliance') or {}
        status = str(comp.get('Status') or '')
        res = (f.get('Resources') or [{}])[0] or {}
        item = {
            'source': 'securityhub', 'id': comp.get('SecurityControlId') or f.get('GeneratorId') or '',
            'title': f.get('Title') or '', 'severity': str((f.get('Severity') or {}).get('Label') or ''),
            'status': status,
            'standards': sorted(sid for sid in {s.get('StandardsId', '').replace('standards/', '')
                                                for s in comp.get('AssociatedStandards') or [] if s.get('StandardsId')}
                                if keep_standard(sid, enabled_standards.get((f.get('AwsAccountId') or '', f.get('Region') or '')))),
            'resource': res.get('Id') or '', 'resourceType': res.get('Type') or '',
            'account': f.get('AwsAccountId') or '', 'region': f.get('Region') or '',
            'updatedAt': f.get('UpdatedAt') or '',
        }
        rule = _sh_rule(f)
        if rule:
            item['check'] = rule
        agents = idx.get(item['resource']) if res.get('Type') in SH_AGENT_TYPES else None
        if agents:
            for a in agents:
                per_agent.setdefault(a, []).append(item)
        else:
            per_account.setdefault(f"{item['account']}/{item['region']}", []).append(item)
    return per_agent, per_account


def stale_account_rows(rows, refreshed_sks, prefixes) -> list:
    """Account-level rows (SH#, PACK#) a sync did not rewrite: an account or Region that stopped
    reporting, or a pack that was deleted. Without this they stay on the Compliance page forever.
    Only rows under `prefixes` are returned, so a source that failed this run keeps its rows."""
    return [r for r in rows or ()
            if str(r.get('sk', '')).startswith(tuple(prefixes)) and r.get('sk') not in refreshed_sks]


def pack_summary(pack: str, rules, account: str, region: str, now_iso: str) -> dict:
    """The account-level view of one conformance pack: counts, and the failing rules with the
    framework controls they map to. Context on the Compliance page; never blocks an agent."""
    counts = {'COMPLIANT': 0, 'NON_COMPLIANT': 0, 'INSUFFICIENT_DATA': 0}
    failing = []
    for r in rules or ():
        ct = r.get('ComplianceType') or 'INSUFFICIENT_DATA'
        counts[ct] = counts.get(ct, 0) + 1
        if ct == 'NON_COMPLIANT':
            failing.append({'rule': rule_name(r.get('ConfigRuleName')), 'controls': sorted(r.get('Controls') or [])})
    return {'agentId': SENTINEL_PK, 'sk': f'PACK#{account}#{region}#{pack}', 'pack': pack,
            'account': account, 'region': region, 'counts': counts,
            'failing': sorted(failing, key=lambda x: x['rule'])[:300], 'checkedAt': now_iso}


def summarize(items) -> dict:
    """What the agent table needs from an agent's evidence, counted per underlying check, so a
    rule reported by both Security Hub and a conformance pack counts once."""
    groups = group_checks(items)
    failed = [g for g in groups if g['status'] == 'FAILED']
    sev = {}
    for g in failed:
        if g['severity']:   # Config rules carry no severity; only Security Hub rates them
            sev[g['severity']] = sev.get(g['severity'], 0) + 1
    return {
        'failed': len(failed), 'passed': sum(1 for g in groups if g['status'] == 'PASSED'),
        'bySeverity': sev,
        'failing': [g['label'] for g in failed][:20],
        'sources': sorted({i.get('source') for i in items if i.get('source')}),
    }


def _iso(v):
    return v.isoformat() if hasattr(v, 'isoformat') else str(v or '')


# ── FlowAMP native checks (deterministic; what AWS Config and Security Hub cannot see) ──
# Severity is fixed here, in code, never by a model: none is CRITICAL, so none blocks an agent by
# itself; an operator can still put any of them on the blocking list.
NATIVE_CHECKS = {
    'flowamp-owner-assigned': ('An accountable owner is assigned', 'HIGH'),
    'flowamp-authorized': ('A person authorized the agent to run', 'MEDIUM'),
    'flowamp-registry-listed': ('Listed (approved) in AWS Agent Registry', 'LOW'),
    'flowamp-guardrail': ('A Bedrock guardrail applies to its model calls', 'HIGH'),
    'flowamp-rai-score': ('Responsible AI score at or above 80', 'MEDIUM'),
}
RAI_PASS = 80


def _guardrail_of(info: dict) -> str:
    """A guardrail configured on the agent itself (a harness's model additionalParams)."""
    params = (((info.get('enforcementCoverage') or {}).get('modelParams')) or
              ((info.get('platformMetadata') or {}).get('modelParams')) or {})
    g = params.get('guardrailConfig') or params.get('guardrail') or {}
    return str((g.get('guardrailIdentifier') or g.get('guardrailId') or '') if isinstance(g, dict) else g)


def native_checks(info: dict, enforced_guardrail_accounts: set, now_iso: str) -> list:
    """FlowAMP's own checks for one agent, as evidence items (source 'flowamp')."""
    def item(cid, status, detail=''):
        title, sev = NATIVE_CHECKS[cid]
        return {'source': 'flowamp', 'id': cid, 'title': title, 'severity': sev, 'status': status,
                'detail': detail, 'updatedAt': now_iso}
    out = []
    owner = str(info.get('owner') or '').strip()
    out.append(item('flowamp-owner-assigned', 'PASSED' if owner else 'FAILED', owner or 'No owner'))
    st = str(info.get('status') or '')
    out.append(item('flowamp-authorized', 'PASSED' if st in ('active', 'non-compliant') else 'FAILED', st or 'unknown'))
    ls = str(info.get('listingStatus') or '').upper()
    out.append(item('flowamp-registry-listed', 'PASSED' if ls == 'APPROVED' else 'FAILED', ls or 'not listed'))
    acct = str(info.get('platformArn') or '').split(':')[4] if str(info.get('platformArn') or '').count(':') >= 5 else ''
    own_g = _guardrail_of(info)
    platform = str(info.get('platform') or '')
    if own_g:
        out.append(item('flowamp-guardrail', 'PASSED', f'guardrail {own_g} on the agent'))
    elif acct and acct in enforced_guardrail_accounts:
        out.append(item('flowamp-guardrail', 'PASSED', 'account-level enforced guardrail'))
    elif platform in ('native', 'aws-org') and 'Harness' in str(info.get('runtime') or ''):
        out.append(item('flowamp-guardrail', 'FAILED', 'no guardrail on the harness model and none enforced in the account'))
    else:
        # A runtime or EKS agent applies guardrails in its own code, which FlowAMP cannot inspect.
        out.append(item('flowamp-guardrail', 'NOT_AVAILABLE', 'set in the agent\'s own code; not inspectable'))
    score = info.get('score')
    try:
        score = float(score) if score not in (None, '') else None
    except (TypeError, ValueError):
        score = None
    if score and score > 0:
        out.append(item('flowamp-rai-score', 'PASSED' if score >= RAI_PASS else 'FAILED', f'score {round(score)}'))
    else:
        out.append(item('flowamp-rai-score', 'NOT_AVAILABLE', 'not scored yet'))
    return out
