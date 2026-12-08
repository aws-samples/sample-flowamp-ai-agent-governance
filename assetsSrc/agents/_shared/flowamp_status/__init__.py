# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Operating status: one value that says what an agent is doing right now, and why.

This is the ONLY place the rules live. Every writer of an input calls `evaluate` (through its
recompute helper) and stores the result; readers and the UI only display it. The platform status map
was duplicated across the two discovery implementations and had to be kept in step by hand; this
package is vendored into every bundle that needs it instead, so there is one copy of the logic.

Inputs are separate dimensions with separate owners:
  * Authorization (FlowAMP decision): may the agent run in this estate?
  * Listing (AWS Agent Registry): may others find and reuse it? Never a prerequisite to run.
  * Platform run state (the platform), enforcement (Gateway limits, quarantine, policy engine),
    budget and spend, compliance, owner. These are facts or conditions, not decisions.

`evaluate` is pure: no I/O, no clock reads (the caller passes `now`), so every rule is unit-testable.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

# Most severe first. The status is the most severe state any rule produces; every reason is kept.
# Stopped covers every agent that is not running, expected (retired, awaiting review) or not
# (authorized but failed): one state, with the platform's own reading in the reason. Telling an
# outage apart is left to observability. It ranks above the serving-time
# states, since a warning such as "No owner" says nothing about an agent that is not serving.
# No separate Restricted state: a throttled agent is still serving, so it is an
# Attention reason rather than a state of its own.
STATES = ('violation', 'blocked', 'unapproved', 'stopped', 'attention', 'operating')
SEVERITY = {s: i for i, s in enumerate(STATES)}

STATE_LABELS = {
    'violation': 'Violation', 'blocked': 'Blocked', 'unapproved': 'Unapproved', 'stopped': 'Stopped',
    'attention': 'Attention', 'operating': 'Operating',
}

# Plain-language labels. The stored API values do not change; only what people read does.
AUTHORIZATION_LABELS = {
    'pending-review': 'Awaiting review', 'pending': 'Awaiting review', 'active': 'Authorized',
    'inactive': 'Suspended', 'rejected': 'Rejected', 'decommissioned': 'Retired',
    'non-compliant': 'Authorized',
}
LISTING_LABELS = {
    None: 'Not listed', '': 'Not listed', 'DRAFT': 'Draft', 'PENDING_APPROVAL': 'In review',
    'APPROVED': 'Listed', 'REJECTED': 'Listing declined', 'DEPRECATED': 'Delisted',
}

# An input older than this counts as unknown, so stale data can never claim an agent is Stopped or
# over budget. Roughly twice each source's expected refresh interval.
STALE_AFTER = {
    'platform': timedelta(hours=13),   # discovery sweeps every 6 h
    'spend': timedelta(minutes=15),    # gateway usage is near real time
    'compliance': timedelta(days=8),   # evidence refreshes with every 6 h sync; a week covers outages
}

_GOVERNANCE = {
    'pending-review': 'awaiting', 'pending': 'awaiting', 'active': 'authorized',
    'non-compliant': 'authorized', 'inactive': 'suspended', 'rejected': 'rejected',
    'decommissioned': 'retired',
}
_NOT_ALLOWED_TO_RUN = ('suspended', 'rejected', 'retired')
_BLOCKING_ENFORCEMENT = ('hard-stopped', 'quarantined', 'policy-denied')


def _parse(ts):
    if not ts:
        return None
    if isinstance(ts, datetime):
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    try:
        return datetime.fromisoformat(str(ts).replace('Z', '+00:00'))
    except ValueError:
        return None


def _fresh(ts, kind, now):
    t = _parse(ts)
    return t is not None and now - t <= STALE_AFTER[kind]


def _money(v):
    return '$' + format(round(float(v)), ',')


def _best_listing(listings):
    order = ('APPROVED', 'PENDING_APPROVAL', 'DRAFT', 'REJECTED', 'DEPRECATED')
    best = None
    for l in listings or ():
        st = str(l.get('status') or '').upper()
        if st in order and (best is None or order.index(st) < order.index(best)):
            best = st
    return best


def unlinked_manual(agent) -> bool:
    """A manually registered agent linked to no platform agent: no discovery reads it, so it has no
    run state, cost or AWS evidence by construction (see flowamp_status.adopt)."""
    return agent.get('source') == 'manual' and not str(agent.get('platformArn') or '').strip()


def evaluate(agent: dict, *, listings=(), budget=None, spend=None, enforcement=None,
             compliance=None, now: datetime | None = None) -> dict:
    """Return {'status', 'label', 'reasons', 'uncertain', 'authorization', 'listing',
    'listingStatus'}.

    Operating means every requirement is met, and being listed in AWS Agent Registry is one of them
    for EVERY authorized agent: the registry is how people find and consume agents, and any agent
    can be listed there (auto-detected, or by a manual or FlowAMP-published record), so no agent may
    be unlisted and still count as Operating.

    `reasons` is ordered most severe first; each is {'state', 'code', 'text'}. `uncertain` is True
    when an input that could change the answer was unknown or stale (shown as "?").
    """
    now = now or datetime.now(timezone.utc)
    reasons = []
    uncertain = False

    def add(state, code, text):
        reasons.append({'state': state, 'code': code, 'text': text})

    raw_status = str(agent.get('status') or '').strip().lower()
    gov = _GOVERNANCE.get(raw_status, 'awaiting')

    platform = str(agent.get('platformStatus') or 'unknown').strip().lower()
    if platform != 'unknown' and not _fresh(agent.get('platformStatusAt'), 'platform', now):
        platform = 'unknown'
    if platform == 'unknown' and not unlinked_manual(agent):
        # Unknown is never treated as running or failed: it would raise Violation or Stopped readings on
        # missing data. The answer is computed without it and flagged instead. A manual record with no
        # platform ARN has no platform to read at all, so there is nothing to be uncertain about.
        uncertain = True
    running = platform == 'running'

    enf = (enforcement or {}).get('state') or 'none'
    quarantined = enf == 'quarantined' or any(
        str(l.get('quarantineStatus') or '').upper() == 'QUARANTINED' for l in listings or ())

    # 1 Violation: running although no human allows it to.
    if running and gov in _NOT_ALLOWED_TO_RUN:
        word = {'suspended': 'suspended', 'rejected': 'rejected', 'retired': 'retired'}[gov]
        add('violation', 'running-not-allowed', f'Running although {word}')

    # 2 Blocked: an enforcement point is stopping it right now.
    if quarantined:
        add('blocked', 'quarantined', 'Quarantined')
    elif enf in _BLOCKING_ENFORCEMENT:
        detail = (enforcement or {}).get('reason')
        add('blocked', enf, ('Blocked: ' + detail) if detail else
            {'hard-stopped': 'Hard-stopped', 'policy-denied': 'Denied by policy'}[enf])

    # Budget: only from fresh spend, against an owner-approved budget.
    if budget and budget.get('limit'):
        if spend is not None and _fresh(spend.get('at'), 'spend', now):
            limit = float(budget['limit'])
            pct = 100.0 * float(spend.get('amount') or 0) / limit if limit else 0.0
            level = budget.get('enforcement') or 'notify'
            warn = float(budget.get('warnPct', 80))
            throttle = float(budget.get('throttlePct', 95))
            stop = float(budget.get('stopPct', 100))
            of = f'{round(pct)}% of {_money(limit)}'
            if pct >= stop and level == 'stop':
                add('blocked', 'budget-stop', f'Budget exceeded ({of})')
            elif pct >= throttle and level in ('throttle', 'stop'):
                add('attention', 'budget-throttle', f'Throttled ({of})')
            elif pct >= stop:
                add('attention', 'budget-over', f'Over budget ({of})')
            elif pct >= warn:
                add('attention', 'budget-near', f'Near budget ({of})')
        else:
            uncertain = True
            add('attention', 'spend-unknown', 'Spend data not current')

    # Stopped (authorized): allowed to run, but the platform is not running it.
    if gov == 'authorized' and platform in ('stopped', 'failed'):
        raw = agent.get('platformStatusRaw')
        add('stopped', 'platform-' + platform, 'Platform: ' + (raw or platform))

    # 4 Unapproved: running with no decision yet (shadow AI).
    if gov == 'awaiting' and running:
        add('unapproved', 'running-unreviewed', 'Running, awaiting review')

    # Throttled: serving, but limited.
    if enf == 'throttled':
        add('attention', 'throttled', 'Throttled')

    # 6 Attention: serving normally, but something needs a person.
    if gov in ('authorized', 'awaiting') and not str(agent.get('owner') or '').strip():
        add('attention', 'no-owner', 'No owner')
    if compliance and 'blocking' in compliance:
        # Evidence from AWS Security Hub / Config packs / FlowAMP checks (see store.compliance_input).
        if _fresh(compliance.get('at'), 'compliance', now):
            block = [str(x) for x in compliance.get('blocking') or []]
            if block:
                add('blocked', 'compliance-blocked', 'Blocked by compliance: ' + ', '.join(block[:3])
                    + (f' (+{len(block) - 3} more)' if len(block) > 3 else ''))
            other = [str(x) for x in compliance.get('failingControls') or []]
            if other:
                add('attention', 'compliance-failing', f'{len(other)} control{"s" if len(other) != 1 else ""} failing: '
                    + ', '.join(other[:2]) + (f' (+{len(other) - 2} more)' if len(other) > 2 else ''))
        else:
            # Stale evidence never blocks; the reading is flagged instead.
            uncertain = True
    if raw_status == 'non-compliant':
        add('attention', 'marked-non-compliant', 'Marked non-compliant')
    best_listing = _best_listing(listings)
    if best_listing == 'APPROVED' and gov != 'authorized':
        # Discoverable for reuse while FlowAMP has not authorized it: others can wire it in before
        # anyone approved it to run, so this ranks with running without permission.
        add('violation', 'listed-not-authorized',
            'Still listed though retired' if gov == 'retired' else 'Listed but not authorized')
    if gov == 'authorized':
        missing = {None: ('not-listed', 'Not listed in catalog'),
                   'DRAFT': ('listing-in-review', 'Listing in review'),
                   'PENDING_APPROVAL': ('listing-in-review', 'Listing in review'),
                   'REJECTED': ('listing-declined', 'Listing declined'),
                   'DEPRECATED': ('delisted', 'Delisted from catalog')}.get(best_listing)
        if missing:
            add('attention', *missing)

    reasons.sort(key=lambda r: SEVERITY[r['state']])
    # Not authorized and not running (or not known to be running): stopped on purpose. Authorized
    # and stopped/failed was added above with the platform's reading.
    if gov != 'authorized' and not running:
        add('stopped', 'stopped-' + gov, {
            'awaiting': 'Awaiting review', 'suspended': 'Suspended', 'rejected': 'Rejected',
            'retired': 'Retired'}[gov])

    reasons.sort(key=lambda r: SEVERITY[r['state']])
    # No reason at all leaves only one possibility: authorized and running (or not known to be
    # stopped) with every requirement met.
    status = reasons[0]['state'] if reasons else 'operating'

    return {
        'status': status,
        'label': STATE_LABELS[status],
        'reasons': reasons,
        'uncertain': uncertain,
        'authorization': AUTHORIZATION_LABELS.get(raw_status, 'Awaiting review'),
        'listing': LISTING_LABELS.get(best_listing, 'Not listed'),
        'listingStatus': best_listing or '',
    }
