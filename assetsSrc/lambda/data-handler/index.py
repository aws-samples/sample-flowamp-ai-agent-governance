# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Data Handler - REST backend for the UI (API Gateway proxy integration).

The single REST surface the single-page UI calls directly, behind the same Cognito authorizer
as /chat. Separate from `agent-handler`, which is read-only and speaks the agent tool response
shape.

Read routes: GET /agents, /compliance, /aops, /access, /events, /costs. Write routes:
POST /agents (register), PATCH /agents/{agentId} (field update),
POST /agents/{agentId}/lifecycle (state transition). Each write also appends an
append-only audit row (sk='EVENT#...') via write_event; GET /events reads them back.

Table is keyed agentId (PK) + sk (SK). Entity rows use sk='INFO'; cost rows use
sk='COST#<date>' and audit events use sk='EVENT#<ts>#<id>'. Read routes filter to
sk='INFO' so ledger/event rows never leak into entity listings.
"""
import json
import logging
import os
import re
import time
import uuid
from datetime import datetime, timezone, timedelta
from decimal import Decimal

import boto3
from boto3.dynamodb.conditions import Attr, Key
from botocore.exceptions import ClientError

# The UI's origin (the CloudFront distribution), as the API's CORS preflight allows; '*' only on
# an API-only deployment without the UI, where the preflight allows any origin too.
CORS_ALLOW_ORIGIN = os.environ.get('CORS_ALLOW_ORIGIN', '*')

logger = logging.getLogger()
logger.setLevel(logging.INFO)

ddb = boto3.resource('dynamodb')
table = ddb.Table(os.environ['AGENT_TABLE_NAME'])

# AgentCore Evaluations results live in CloudWatch, not DynamoDB: structured JSON log events in
# a per-config results log group, plus per-evaluator EMF metrics. These clients back the
# /evaluations read path.
logs = boto3.client('logs')
cw = boto3.client('cloudwatch')
xray = boto3.client('xray')

PREFIXES = ('compliance:', 'aop:', 'access:')

# Audit events get a 90-day TTL (DynamoDB TTL on the 'ttl' attribute, once enabled on the table).
EVENT_TTL_DAYS = 90

# Five-state agent lifecycle. pending-review is the entry state for manually registered agents;
# rejected is terminal.
AGENT_LIFECYCLE_TRANSITIONS = {
    'pending-review': {'active', 'rejected', 'decommissioned'},
    'active':         {'inactive', 'decommissioned'},
    'inactive':       {'active', 'decommissioned'},
    'decommissioned': {'pending-review'},
    'rejected':       set(),
}

_VALID_LIFECYCLE_STATUSES = set(AGENT_LIFECYCLE_TRANSITIONS.keys())

# Allowlisted scalar fields a PATCH (or register) may write on the INFO row. The FinOps-derived
# fields (monthlyCost/costPerInvocation) are not writable here; they are derived at read time.
_UPDATABLE_FIELDS = {
    'name', 'description', 'category', 'owner', 'system', 'platform',
    'platformAgentId', 'runtime', 'costCenter', 'businessUnit', 'tags',
}
# The subset a human edit LOCKS by adding it to humanVerifiedFields, which both discovery
# implementations honour (the Lambda's upsert, the scanner's enrichment). Without this
# write those guards would never engage. Identity and
# run-state facts (system, platform, platformAgentId, runtime) are deliberately excluded:
# they are discovery's to report, and pinning one would let a manual edit fight the
# platform forever. Status is never locked here either, see update_lifecycle.
_LOCKED_ON_EDIT = {'name', 'description', 'category', 'owner', 'costCenter',
                   'businessUnit', 'tags'}


def _with_locks(existing_item, fields):
    """The row's humanVerifiedFields plus `fields`, order-stable and without duplicates."""
    current = list((existing_item or {}).get('humanVerifiedFields') or [])
    return current + sorted(f for f in set(fields) if f not in current)

CORS_HEADERS = {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': CORS_ALLOW_ORIGIN,
    'Access-Control-Allow-Headers': 'Content-Type,Authorization',
    'Access-Control-Allow-Methods': 'GET,POST,PATCH,OPTIONS',
}


class DecimalEncoder(json.JSONEncoder):
    def default(self, o):
        if isinstance(o, Decimal):
            return float(o)
        return super().default(o)


# Explicit field allowlists per record type. Responses are projected to these fields so the
# internal 'sk' key and any unexpected attributes are never exposed through the API. A field
# missing from an allowlist is still written to the table but is silently filtered out before it
# reaches the UI, so add a field here whenever the UI needs it.
_AGENT_FIELDS = {
    'agentId', 'name', 'description', 'category', 'owner', 'system', 'platform',
    'platformAgentId', 'runtime', 'status', 'source', 'createdAt', 'updatedAt',
    'lastSyncedAt', 'lastSynced', 'monthlyCost', 'costPerInvocation', 'requests',
    'errors', 'avgResponseMs', 'utilization', 'score', 'fairness', 'transparency',
    'accountability', 'ethics', 'costCenter', 'businessUnit', 'tags',
    # Enrichment produced by the AgentCore discovery-scanner (LLM classification).
    # lastDiscoveredAt comes from discovery.
    'displayName', 'riskTier', 'capabilities', 'suggestedOwner', 'lifecycleStatus',
    'aiInferred', 'humanVerifiedFields', 'lastDiscoveredAt', 'runtimeId',
    'platformId',
    # Written by the rai-scorer when an agent's platform carries no RAI signals it can read (a
    # third-party connector, or another AWS account) and the score fields are left as-is instead
    # of zeroed. The only way a reader can tell a missing score from a score of zero.
    'raiScoreStatus', 'raiScoreReason',
    # Provenance written by the external connectors: which Azure subscription, Foundry account and
    # project an agent lives in, plus its model, version and platform state. A Foundry agentId is
    # not self-describing, so this is the only record of where the agent lives.
    'platformMetadata',
    # The platform's own run state, normalized to running/stopped/failed/unknown, plus the raw
    # platform string and when it was sampled. The registry shows this next to the governance
    # `status` and flags pairs that disagree, e.g. an agent still serving traffic while sitting in
    # pending-review. `platformStatusAt` is needed because discovery samples on a 6-hour schedule
    # and the UI greys out a reading too old to act on.
    'platformStatus', 'platformStatusRaw', 'platformStatusAt',
    # Platform identifiers for joining AWS Agent Registry records, whose provenance sourceId is
    # the source resource's ARN. `platformArn` is that ARN for every AWS surface (runtime, harness,
    # Classic); `backingRuntimeArn` is a harness's `harness_<name>` runtime, which is what the
    # registry detects a harness as; `platformResourceId` is the non-AWS equivalent (Foundry).
    'platformArn', 'backingRuntimeArn', 'platformResourceId',
    # A discovered row that took over a manual registration (flowamp_status.adopt): which record,
    # and when the human first registered the agent.
    'adoptedFrom', 'registeredAt',
    # Whether FlowAMP's approve/deny can be enforced at AgentCore Gateway, on what identity
    # (written by the discovery handler's enforcement coverage pass).
    'enforcementCoverage',
    # Security Hub / Config conformance pack results for the agent (compliance evidence pass).
    'complianceSummary',
    # The derived operating status (flowamp_status), stored by whichever writer last changed one of
    # its inputs. Readers only read it; the rules live in one place.
    'operatingStatus', 'operatingReasons', 'operatingUncertain', 'operatingStatusAt',
    'listingStatus',
}
_COMPLIANCE_FIELDS = {'agentId', 'name', 'complianceScore', 'status', 'lastAudit', 'controls'}
_AOP_FIELDS = {'agentId', 'aopId', 'name', 'status', 'agents', 'executions',
               'successRate', 'owner', 'entry'}
_ACCESS_FIELDS = {'agentId', 'userName', 'role', 'accessLevel', 'operations',
                  'assetMgmt', 'finance', 'security', 'customer'}
# AgentCore Evaluations rows are read from CloudWatch (not the table), so no 'sk'. Fleet rows are
# the per-evaluator EMF-metric summary; per-agent rows are parsed from the results log group's
# structured JSON events.
_EVAL_FLEET_FIELDS = {'serviceName', 'evaluatorName', 'score', 'label', 'sampleCount',
                      'lastUpdated'}
_EVAL_RESULT_FIELDS = {'agentId', 'serviceName', 'evaluatorName', 'score', 'label',
                       'explanation', 'sessionId', 'traceId', 'timestamp'}


def _project(items, allowed):
    """Return each item reduced to the allowed field set (drops 'sk' and anything
    not explicitly listed)."""
    return [{k: v for k, v in item.items() if k in allowed} for item in items]


def _resp(status, body):
    return {
        'statusCode': status,
        'headers': CORS_HEADERS,
        'body': json.dumps(body, cls=DecimalEncoder),
    }


def _scan_all(tbl, **kwargs) -> list:
    """Every item a Scan matches, across ALL pages.

    A Scan returns at most 1 MB per call, and AgentTable is single-table: INFO rows share it
    with EVENT#, EVIDENCE, REVIEW#, COST# and LISTING# rows, so it passes 1 MB within weeks.
    A single-page Scan then silently returned a subset, so agents went missing from lists,
    scoring and inactivation with no error anywhere. Every Scan in this module goes through here.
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


def scan_info():
    """All canonical entity rows (sk='INFO'). Excludes COST#/EVENT# rows."""
    return _scan_all(table, FilterExpression=Attr('sk').eq('INFO'))


def get_agents(platform=None, operating_status=None):
    """Agents, optionally narrowed by platform and by stored operating status.

    `operating_status` is a comma-separated list (e.g. 'violation,blocked'), so the Overview and the
    Agents filters can ask for one state or a group without fetching the whole fleet.
    """
    items = [i for i in scan_info() if not i['agentId'].startswith(PREFIXES)]
    if platform:
        items = [i for i in items if i.get('platform', 'native') == platform]
    if operating_status:
        wanted = {s.strip() for s in str(operating_status).split(',') if s.strip()}
        items = [i for i in items if i.get('operatingStatus') in wanted]
    return items


def get_by_prefix(prefix):
    return [i for i in scan_info() if i['agentId'].startswith(prefix)]


def get_costs(days=30):
    """Raw COST# ledger rows for the last N days (sk='COST#<YYYY-MM-DD>').

    begins_with('COST#') keeps this off INFO/EVENT rows; the gte floor bounds the window (sk dates
    sort lexically). Returns raw rows; the UI aggregates the spend trend client-side.
    """
    try:
        days = max(1, int(days))
    except (TypeError, ValueError):
        days = 30
    cutoff = (datetime.now(timezone.utc).date() - timedelta(days=days - 1)).strftime('%Y-%m-%d')
    flt = Attr('sk').begins_with('COST#') & Attr('sk').gte('COST#' + cutoff)
    return _scan_all(table, FilterExpression=flt)


# ── AgentCore Evaluations read path (CloudWatch, not DynamoDB) ──
#
# Online evaluations write results to CloudWatch: structured JSON log events in a per-config results
# log group (<prefix><config-id>) following OTEL GenAI eval semantic conventions, plus per-evaluator
# EMF metrics under EVAL_METRIC_NAMESPACE. Everything here degrades to [] or a readiness dict on a
# cold account, so the UI gets a 200 with explanatory notes instead of a 500.
#
# JSON field names follow OTEL GenAI conventions (gen_ai.evaluation.score,
# gen_ai.evaluation.name/label, session.id, trace.id) but the exact keys vary by evaluator and
# release, so every parse tries several likely names.

# Candidate keys tried in order when pulling a field out of an eval result event or metric
# dimension; the first present key wins.
_EVAL_SCORE_KEYS = ('gen_ai.evaluation.score', 'gen_ai.evaluation.score.value',
                    'evaluation.score', 'score', 'value')
_EVAL_LABEL_KEYS = ('gen_ai.evaluation.label', 'gen_ai.evaluation.result.label',
                    'evaluation.label', 'label', 'result')
_EVAL_NAME_KEYS = ('gen_ai.evaluation.name', 'evaluation.name', 'evaluator',
                   'evaluatorName', 'name')
_EVAL_EXPLANATION_KEYS = ('gen_ai.evaluation.explanation', 'evaluation.explanation',
                          'explanation', 'reasoning', 'rationale')
_EVAL_SESSION_KEYS = ('session.id', 'gen_ai.session.id', 'sessionId', 'session_id')
_EVAL_TRACE_KEYS = ('trace.id', 'gen_ai.trace.id', 'traceId', 'trace_id')
_EVAL_SERVICE_KEYS = ('service.name', 'serviceName', 'service_name')
_EVAL_TIMESTAMP_KEYS = ('timestamp', 'time', 'gen_ai.evaluation.timestamp')

_RUNTIME_LOG_GROUP_PREFIX = '/aws/bedrock-agentcore/runtimes/'


def _eval_env():
    """Parse the CDK-supplied env-var contract for the evaluations read path.

    Returns {prefix, namespace, services: [..]} with safe defaults so a missing var never raises.
    `services` are the OTEL service.name values (the agent runtime names) used to scope per-agent
    queries and match metric dimensions. Whether evaluations are on is not an env flag: it is read
    at request time by listing the online eval configs, created on demand via POST
    /evaluations/enable.
    """
    services = [s.strip() for s in (os.environ.get('EVAL_SERVICE_NAMES') or '').split(',')
                if s.strip()]
    return {
        'prefix': os.environ.get('EVAL_RESULTS_LOG_GROUP_PREFIX')
                  or '/aws/bedrock-agentcore/evaluations/results/',
        'namespace': os.environ.get('EVAL_METRIC_NAMESPACE') or 'Bedrock-AgentCore/Evaluations',
        'services': services,
    }


def list_eval_configs():
    """Existing online-eval configs (summaries), or [] on any failure. A config existing
    is the 'evaluations are enabled' signal, since they are provisioned on demand."""
    try:
        client = boto3.client('bedrock-agentcore-control')
        out, token = [], None
        while True:
            kwargs = {'nextToken': token} if token else {}
            resp = client.list_online_evaluation_configs(**kwargs)
            out.extend(resp.get('onlineEvaluationConfigs',
                                resp.get('onlineEvaluationConfigSummaries', resp.get('items', []))))
            token = resp.get('nextToken')
            if not token:
                break
        return out
    except Exception:  # noqa: BLE001 — API absent/no perms/none created → treat as none
        return []


def _first(d, keys, default=None):
    """First present, non-None value among `keys` in dict `d`."""
    if not isinstance(d, dict):
        return default
    for k in keys:
        if k in d and d[k] is not None:
            return d[k]
    return default


def _as_float(val):
    """Coerce a score to float in a JSON-safe way, or None (labels like 'YES' -> None)."""
    if val is None or isinstance(val, bool):
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def check_eval_readiness():
    """Account-level preflight explaining why the Evaluations page is empty.

    A cold account has none of this wired up, so each check is wrapped independently and degrades to
    an 'unknown'/False signal rather than throwing. `notes` carries human-readable blockers the UI
    renders verbatim. Signals:
      transactionSearch      xray.get_trace_segment_destination(): 'active' only when
                             Destination=='CloudWatchLogs' and Status=='ACTIVE'. Anything else means
                             spans are not indexed, so evals get no sessions.
      configPresent          >=1 online-eval config exists (created on demand, not a deploy flag).
      resultsLogGroupPresent >=1 log group under EVAL_RESULTS_LOG_GROUP_PREFIX.
      trafficPresent         >=1 runtime trace log group under /aws/bedrock-agentcore/runtimes/,
                             i.e. the agents have run at all.
      spansPresent           the aws/spans log group has data. Evaluations score OTEL spans, not
                             application logs, so without OTEL-instrumented agents no scores can be
                             produced regardless of traffic.
    """
    env = _eval_env()
    out = {
        'transactionSearch': 'unknown',
        'configPresent': len(list_eval_configs()) >= 1,
        'resultsLogGroupPresent': False,
        'trafficPresent': False,
        'spansPresent': False,
        'notes': [],
    }

    try:
        dest = xray.get_trace_segment_destination()
        active = dest.get('Destination') == 'CloudWatchLogs' and dest.get('Status') == 'ACTIVE'
        out['transactionSearch'] = 'active' if active else 'inactive'
    except Exception:
        out['transactionSearch'] = 'unknown'

    try:
        groups = logs.describe_log_groups(logGroupNamePrefix=env['prefix']).get('logGroups', [])
        out['resultsLogGroupPresent'] = len(groups) >= 1
    except Exception:
        out['resultsLogGroupPresent'] = False

    rt = []
    try:
        rt = logs.describe_log_groups(
            logGroupNamePrefix=_RUNTIME_LOG_GROUP_PREFIX).get('logGroups', [])
        out['trafficPresent'] = len(rt) >= 1
    except Exception:
        out['trafficPresent'] = False

    # aws/spans holds the OTEL spans the evaluator scores. Probe for recent events rather than
    # storedBytes, which lags by hours and can read 0 while spans are actively landing.
    # Spans land in one of two places. Agents created since July 2026 use the unified span
    # destination: a `spans` stream in the agent's own runtime log group. Older agents (and any that
    # opt out) use the shared aws/spans group. Checking only aws/spans reported "no spans" for every
    # current agent while its evaluation config, which reads the agent's own group, had data.
    start_ms = int((datetime.now(timezone.utc) - timedelta(hours=6)).timestamp() * 1000)
    try:
        groups = logs.describe_log_groups(logGroupNamePrefix='aws/spans').get('logGroups', [])
        if any(g.get('logGroupName') == 'aws/spans' for g in groups):
            evs = logs.filter_log_events(
                logGroupName='aws/spans', startTime=start_ms, limit=1).get('events', [])
            out['spansPresent'] = len(evs) >= 1
    except Exception:
        pass
    if not out['spansPresent'] and env['services']:
        try:
            own = [g.get('logGroupName') for g in rt
                   if any(str(g.get('logGroupName', '')).startswith(_RUNTIME_LOG_GROUP_PREFIX + svc + '-')
                          for svc in env['services'])]
            for name in own[:10]:
                evs = logs.filter_log_events(logGroupName=name, logStreamNamePrefix='spans',
                                             startTime=start_ms, limit=1).get('events', [])
                if evs:
                    out['spansPresent'] = True
                    break
        except Exception:
            pass

    if out['transactionSearch'] != 'active':
        out['notes'].append(
            'Transaction Search is not enabled — AgentCore spans are not indexed, so no '
            'sessions can be evaluated. Enable it once per account (CloudWatch → '
            'Transaction Search).')
    if not out['trafficPresent']:
        out['notes'].append(
            'No agent traffic yet — evaluations run against completed sessions, so nothing '
            'is produced until the agents receive traffic (invoke an agent, e.g. run a scan).')
    elif not out['spansPresent']:
        out['notes'].append(
            'Agents are running but not emitting OpenTelemetry spans — aws/spans is empty, '
            'so AgentCore has no traces to evaluate. The agents must be OTEL-instrumented '
            '(aws-opentelemetry-distro + StrandsTelemetry); redeploy the instrumented agents '
            'and re-run them.')
    elif not out['configPresent']:
        out['notes'].append(
            'Evaluations are not enabled yet — click "Enable evaluations" to start scoring '
            'these agents\' sessions with AgentCore\'s built-in evaluators.')
    elif not out['resultsLogGroupPresent']:
        out['notes'].append(
            'No evaluation results yet — the online eval samples completed sessions; '
            'results appear a few minutes after the agents produce spans.')
    return out


def get_fleet_evaluations():
    """Latest average score per (serviceName, evaluatorName) from the EMF metrics.

    Per-evaluator scores are CloudWatch EMF metrics under EVAL_METRIC_NAMESPACE, dimensioned by
    evaluator name and the online-evaluation-config id (and usually service.name). ListMetrics
    enumerates the dimension combinations, then a GetMetricData batch pulls the last ~24h average
    and sample count per metric. Dimension names vary by release, so service/evaluator are probed
    across several likely keys. Returns [] when the namespace has no metrics or on any failure.
    """
    env = _eval_env()
    try:
        metrics, token = [], None
        while True:
            kwargs = {'Namespace': env['namespace']}
            if token:
                kwargs['NextToken'] = token
            resp = cw.list_metrics(**kwargs)
            metrics.extend(resp.get('Metrics', []))
            token = resp.get('NextToken')
            if not token or len(metrics) >= 500:
                break
    except Exception:
        return []

    if not metrics:
        return []

    # Build one GetMetricData query per metric (bounded to CloudWatch's 500/call limit).
    queries, meta = [], {}
    for idx, m in enumerate(metrics[:500]):
        dims = {d.get('Name'): d.get('Value') for d in m.get('Dimensions', [])}
        service = _first(dims, _EVAL_SERVICE_KEYS)
        evaluator = _first(dims, _EVAL_NAME_KEYS) or m.get('MetricName')
        qid = 'm%d' % idx
        meta[qid] = {'serviceName': service, 'evaluatorName': evaluator}
        queries.append({
            'Id': qid,
            'MetricStat': {
                'Metric': {'Namespace': m.get('Namespace'), 'MetricName': m.get('MetricName'),
                           'Dimensions': m.get('Dimensions', [])},
                'Period': 86400,
                'Stat': 'Average',
            },
            'ReturnData': True,
        })

    now = datetime.now(timezone.utc)
    rows = []
    try:
        for chunk_start in range(0, len(queries), 500):
            chunk = queries[chunk_start:chunk_start + 500]
            resp = cw.get_metric_data(
                MetricDataQueries=chunk,
                StartTime=now - timedelta(days=1),
                EndTime=now,
                ScanBy='TimestampDescending',
            )
            for res in resp.get('MetricDataResults', []):
                info = meta.get(res.get('Id'), {})
                vals = res.get('Values') or []
                stamps = res.get('Timestamps') or []
                if not vals:
                    continue
                last_ts = stamps[0].strftime('%Y-%m-%dT%H:%M:%SZ') if stamps else None
                rows.append({
                    'serviceName': info.get('serviceName'),
                    'evaluatorName': info.get('evaluatorName'),
                    'score': _as_float(vals[0]),
                    'label': None,
                    'sampleCount': len(vals),
                    'lastUpdated': last_ts,
                })
    except Exception:
        return rows
    return rows


def get_evaluation_scopes():
    """The per account and Region evaluation inventory written by discovery, newest data as stored.
    [] when discovery has not run the evaluations sync yet."""
    try:
        items, kw = [], {'KeyConditionExpression': Key('agentId').eq('FLOWAMP_EVALS')}
        while True:
            page = table.query(**kw)
            items.extend(page.get('Items', []))
            if not page.get('LastEvaluatedKey'):
                break
            kw['ExclusiveStartKey'] = page['LastEvaluatedKey']
    except Exception:  # noqa: BLE001
        return []
    keep = ('account', 'region', 'configs', 'batches', 'scores', 'errors', 'checkedAt')
    return [{k: i.get(k) for k in keep} for i in items if str(i.get('sk', '')).startswith('EVALS#')]


def get_agent_evaluations(service_name, limit=20):
    """Per-agent evaluation results (newest-first) from the CloudWatch results log group.

    Discovers the per-config results log group(s) via describe_log_groups(prefix), then runs a Logs
    Insights query scoped to the given service (matched against the OTEL service.name keys). Polls
    start_query/get_query_results on a bounded ~10s loop, since API Gateway caps the request at 29s.
    `limit` is clamped to 1..50. serviceName doubles as agentId: they are the same runtime names.
    Returns [] on any failure.
    """
    if not service_name:
        return []
    try:
        limit = max(1, min(int(limit), 50))
    except (TypeError, ValueError):
        limit = 20

    env = _eval_env()
    try:
        groups = [g.get('logGroupName') for g
                  in logs.describe_log_groups(logGroupNamePrefix=env['prefix']).get('logGroups', [])
                  if g.get('logGroupName')]
    except Exception:
        return []
    if not groups:
        return []

    try:
        start = logs.start_query(
            logGroupNames=groups[:20],  # StartQuery caps at 20 log groups per call
            startTime=int((datetime.now(timezone.utc) - timedelta(days=30)).timestamp()),
            endTime=int(datetime.now(timezone.utc).timestamp()),
            queryString='fields @timestamp, @message | sort @timestamp desc | limit %d' % limit,
        )
        query_id = start.get('queryId')
    except Exception:
        return []
    if not query_id:
        return []

    # Bounded poll, well under the 29s API Gateway ceiling; gives up on timeout.
    result = None
    for _ in range(20):
        try:
            result = logs.get_query_results(queryId=query_id)
        except Exception:
            return []
        if result.get('status') in ('Complete', 'Failed', 'Cancelled', 'Timeout'):
            break
        time.sleep(0.5)  # nosemgrep: arbitrary-sleep - poll interval for async CloudWatch Logs Insights GetQueryResults; loop is iteration-bounded (<10s, under API GW's 29s) and exits on terminal status
    if not result or result.get('status') != 'Complete':
        return []

    rows = []
    for fields in result.get('results', []):
        try:
            cols = {f.get('field'): f.get('value') for f in fields}
            ts = cols.get('@timestamp')
            body = cols.get('@message')
            parsed = {}
            if body:
                try:
                    parsed = json.loads(body)
                except (ValueError, TypeError):
                    parsed = {}
            svc = _first(parsed, _EVAL_SERVICE_KEYS) or service_name
            # Scope to the requested service when the event carries one, but keep unlabeled rows:
            # some evaluators omit service.name, and dropping them loses data.
            if svc and service_name and svc != service_name and _first(parsed, _EVAL_SERVICE_KEYS):
                continue
            rows.append({
                'agentId': svc or service_name,
                'serviceName': svc or service_name,
                'evaluatorName': _first(parsed, _EVAL_NAME_KEYS),
                'score': _as_float(_first(parsed, _EVAL_SCORE_KEYS)),
                'label': _first(parsed, _EVAL_LABEL_KEYS),
                'explanation': _first(parsed, _EVAL_EXPLANATION_KEYS),
                'sessionId': _first(parsed, _EVAL_SESSION_KEYS),
                'traceId': _first(parsed, _EVAL_TRACE_KEYS),
                'timestamp': _first(parsed, _EVAL_TIMESTAMP_KEYS) or ts,
            })
        except Exception:
            continue
    return rows[:limit]


def _now_iso():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _ttl_epoch():
    return int((datetime.now(timezone.utc) + timedelta(days=EVENT_TTL_DAYS)).timestamp())


def write_event(agent_id, event_type, payload, actor='system', severity='info'):
    """Append one EVENT# row to the table (inline audit write, no Streams or Pipes).

    The 'EVENT#' sk prefix keeps audit rows from colliding with INFO entity rows or COST# ledger
    rows; the final sk is 'EVENT#<ISO-ts>#<eventId>'.
    """
    event_id = str(uuid.uuid4())
    ts = _now_iso()
    item = {
        'agentId': agent_id or 'system',
        'sk': 'EVENT#' + ts + '#' + event_id,
        'eventId': event_id,
        'eventType': event_type,
        'timestamp': ts,
        'payload': payload or {},
        'ttl': _ttl_epoch(),
        'actor': actor,
        'severity': severity,
    }
    table.put_item(Item=item)
    return event_id


def get_events(event_type=None, agent_id=None, severity=None, limit=200):
    """Scan EVENT# rows, apply optional filters, return newest-first (capped).

    A single-table substitute for an eventType-timestamp GSI query.
    """
    items = _scan_all(table, FilterExpression=Attr('sk').begins_with('EVENT#'))
    if event_type:
        items = [i for i in items if i.get('eventType') == event_type]
    if agent_id:
        items = [i for i in items if i.get('agentId') == agent_id]
    if severity:
        items = [i for i in items if i.get('severity') == severity]
    items.sort(key=lambda i: i.get('timestamp', ''), reverse=True)
    return items[:limit]


def _actor(event):
    """Cognito username from the authorizer claims, or 'system' when absent."""
    try:
        return event['requestContext']['authorizer']['claims']['cognito:username'] or 'system'
    except (KeyError, TypeError):
        return 'system'


def _slugify(name):
    """lowercase, non-alnum -> '-', collapse/strip dashes."""
    s = re.sub(r'[^a-z0-9]+', '-', (name or '').lower())
    return s.strip('-')


def _body(event):
    return json.loads(event.get('body') or '{}')


# ── Write routes ──

# The operating status engine is vendored into this bundle at synth (cdk/lib/agent-bundle.ts,
# assembleLambdaCode). Offline tests load this file without the bundle, hence the guarded import.
try:
    from flowamp_status.store import recompute as _recompute
except ImportError:  # pragma: no cover - only outside a built bundle
    _recompute = None


def _recompute_status(agent_id, actor):
    """Recompute and store the agent's operating status after a write here changed an input.

    Never fails the request: the human's change is already committed, and the 15-minute sweep
    recomputes anything missed. Returns the stored fields to merge into the response, or {}.
    """
    if _recompute is None:
        return {}
    try:
        r = _recompute(table, agent_id, actor=actor)
    except Exception as e:  # noqa: BLE001
        print(f'operating status recompute failed for {agent_id}: {type(e).__name__}')
        return {}
    if not r:
        return {}
    return {'operatingStatus': r['status'], 'operatingReasons': r['reasons'],
            'operatingUncertain': r['uncertain']}


# The AWS agent a manual registration can be linked to: an AgentCore runtime or harness, or a
# Bedrock Agents Classic agent. Discovery adopts a manual record whose platformArn matches the
# agent it finds (flowamp_status.adopt), so the catalog keeps one row with the human's fields.
_PLATFORM_ARN_RE = re.compile(
    r'^arn:aws(?:-[a-z]+)*:(?:bedrock-agentcore:[a-z0-9-]+:\d{12}:(?:runtime|harness)'
    r'|bedrock:[a-z0-9-]+:\d{12}:agent)/[A-Za-z0-9_-]{1,100}$')


def _check_platform_arn(arn, agent_id=''):
    """Validate a platform ARN for a manual record. Returns (arn, error response or None)."""
    arn = str(arn or '').strip()
    if not arn:
        return '', None
    if not _PLATFORM_ARN_RE.match(arn):
        return arn, _resp(400, {'error': 'platformArn must be an AgentCore runtime or harness ARN, '
                                         'or a Bedrock Agents Classic agent ARN'})
    # Already in the catalog (discovered, or another manual record): linking would make two rows
    # claim one agent. The operator edits that row instead.
    for i in scan_info():
        if i.get('agentId') != agent_id and arn in (i.get('platformArn'), i.get('backingRuntimeArn'),
                                                    i.get('runtimeId')):
            return arn, _resp(409, {'error': 'This agent is already in the catalog', 'agentId': i['agentId']})
    return arn, None


def create_agent(body, actor='system'):
    name = (body.get('name') or '').strip()
    if not name:
        return _resp(400, {'error': 'name is required'})
    platform_arn, err = _check_platform_arn(body.get('platformArn'))
    if err:
        return err

    agent_id = body.get('agentId') or _slugify(name) or str(uuid.uuid4())
    now = _now_iso()
    item = {
        'agentId': agent_id,
        'sk': 'INFO',
        'name': name,
        'platform': body.get('platform', 'native'),
        'category': body.get('category', ''),
        'system': body.get('system', ''),
        'owner': body.get('owner', ''),
        'runtime': body.get('runtime', ''),
        'status': 'pending-review',
        'source': 'manual',
        'createdAt': now,
        'updatedAt': now,
    }
    for field in _UPDATABLE_FIELDS:
        if field in body:
            item[field] = body[field]
    if platform_arn:
        item['platformArn'] = platform_arn

    try:
        table.put_item(
            Item=item,
            ConditionExpression='attribute_not_exists(agentId)',
        )
    except ClientError as e:
        if e.response['Error']['Code'] == 'ConditionalCheckFailedException':
            return _resp(409, {'error': 'Agent already exists', 'agentId': agent_id})
        raise
    write_event(agent_id, 'agent_registered',
                {'name': name, 'platform': item['platform'], 'category': item.get('category', '')},
                actor=actor, severity='info')
    item.update(_recompute_status(agent_id, actor))
    return _resp(201, {k: v for k, v in item.items() if k in _AGENT_FIELDS})


def update_agent(agent_id, body, actor='system'):
    allowed = {k: v for k, v in body.items() if k in _UPDATABLE_FIELDS}
    if 'platformArn' in body:
        # Only a manual record can be linked: a discovered row's ARN is discovery's to report.
        current = table.get_item(Key={'agentId': agent_id, 'sk': 'INFO'}).get('Item')
        if not current:
            return _resp(404, {'error': 'Agent not found'})
        if current.get('source') != 'manual':
            return _resp(400, {'error': 'Only a manually registered agent can be linked to a platform ARN'})
        arn, err = _check_platform_arn(body.get('platformArn'), agent_id)
        if err:
            return err
        allowed['platformArn'] = arn
    if not allowed:
        return _resp(400, {'error': 'No updatable fields'})

    now = _now_iso()
    names = {'#updatedAt': 'updatedAt'}
    values = {':u': now}
    parts = ['#updatedAt = :u']
    for idx, (key, val) in enumerate(allowed.items()):
        names['#a%d' % idx] = key
        values[':v%d' % idx] = val
        parts.append('#a%d = :v%d' % (idx, idx))
    # Record the human edit as verified, so the next discovery sync and the scanner's
    # enrichment keep it. Read first to merge with the existing locks; the write below is
    # still conditional on the row existing.
    to_lock = set(allowed) & _LOCKED_ON_EDIT
    if to_lock:
        existing_item = table.get_item(Key={'agentId': agent_id, 'sk': 'INFO'}).get('Item')
        names['#hv'] = 'humanVerifiedFields'
        values[':hv'] = _with_locks(existing_item, to_lock)
        parts.append('#hv = :hv')

    try:
        resp = table.update_item(
            Key={'agentId': agent_id, 'sk': 'INFO'},
            UpdateExpression='SET ' + ', '.join(parts),
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
            ConditionExpression='attribute_exists(agentId)',
            ReturnValues='ALL_NEW',
        )
    except ClientError as e:
        if e.response['Error']['Code'] == 'ConditionalCheckFailedException':
            return _resp(404, {'error': 'Agent not found'})
        raise
    write_event(agent_id, 'agent_updated', {'changes': sorted(allowed.keys())},
                actor=actor, severity='info')
    attrs = dict(resp['Attributes'])
    # An owner edit can clear or raise the "No owner" reason.
    attrs.update(_recompute_status(agent_id, actor))
    return _resp(200, {k: v for k, v in attrs.items() if k in _AGENT_FIELDS})


# Normalized platform-status buckets: a subset of the map in the discovery handler and the
# discovery-scanner, carrying only the raw values a live re-read here can produce. Discovery owns
# the full map.
_PLATFORM_STATUS_BY_RAW = {
    'READY': 'running', 'PREPARED': 'running',
    'NOT_PREPARED': 'stopped', 'DELETING': 'stopped',
    'CREATE_FAILED': 'failed', 'UPDATE_FAILED': 'failed',
    'DELETE_FAILED': 'failed', 'FAILED': 'failed',
}


def _live_platform_status(item):
    """Re-read one agent's run state from its platform, right now.

    Called at activation only. Discovery samples platform status on a 6-hour schedule, and "is this
    thing already serving traffic?" is the question the approver is answering, so an approval should
    not be granted against a reading hours old.

    Returns the three platformStatus* fields, or None when the platform cannot be read from here.
    Only same-account native agents qualify: aws-org agents sit behind an assume-role this handler
    does not hold, and Foundry agents behind a tenant credential in Secrets Manager. For those the
    reviewer gets the stored sample and its age, which the UI labels as such.
    """
    if item.get('platform') != 'native':
        return None
    arn = str(item.get('runtimeId') or '')
    # Every native ARN ends in `<type>/<id>` (runtime/, harness/, agent/) and each API wants the bare
    # id: passing the ARN to GetAgentRuntime fails with AccessDenied, not a not-found error.
    resource_id = arn.rsplit('/', 1)[-1] if '/' in arn else ''
    if not resource_id:
        return None

    runtime_label = item.get('runtime') or ''
    try:
        if runtime_label == 'Bedrock Agent Classic':
            agent = boto3.client('bedrock-agent').get_agent(agentId=resource_id)
            raw = (agent.get('agent') or {}).get('agentStatus') or ''
        elif runtime_label == 'AgentCore Harness':
            resp = boto3.client('bedrock-agentcore-control').get_harness(harnessId=resource_id)
            raw = (resp.get('harness') or {}).get('status') or ''
        else:
            resp = boto3.client('bedrock-agentcore-control').get_agent_runtime(
                agentRuntimeId=resource_id)
            raw = resp.get('status') or ''
    except Exception as exc:
        # Never blocks the activation: a control-plane error, throttle or missing permission must not
        # stop a governance decision a human has already made. The stored sample stays in place and
        # the UI keeps showing its age.
        logger.info('Live platform re-check skipped for %s: %s: %s',
                    item.get('agentId'), type(exc).__name__, exc)
        return None

    if not raw:
        return None
    return {
        'platformStatus': _PLATFORM_STATUS_BY_RAW.get(raw.strip().upper(), 'unknown'),
        'platformStatusRaw': raw,
        'platformStatusAt': _now_iso(),
    }


def update_lifecycle(agent_id, body, actor='system'):
    new_state = body.get('newState')
    if not new_state:
        return _resp(400, {'error': 'newState is required'})
    if new_state not in _VALID_LIFECYCLE_STATUSES:
        return _resp(400, {'error': 'Invalid lifecycleStatus value'})

    item = table.get_item(Key={'agentId': agent_id, 'sk': 'INFO'}).get('Item')
    if not item:
        return _resp(404, {'error': 'Agent not found'})

    current = item.get('status')
    allowed = AGENT_LIFECYCLE_TRANSITIONS.get(current, set())
    if new_state not in allowed:
        return _resp(409, {
            'error': "Transition from '%s' to '%s' is not allowed" % (current, new_state),
            'currentState': current,
            'allowedTransitions': sorted(allowed),
        })

    # ── An agent cannot become active without a named owner ──
    #
    # Enforced server-side, not only in the UI: the API is directly reachable, so a rule the browser
    # alone applies can be skipped with curl. It is also what gives the `flowamp-owner-assigned` compliance
    # check meaning, since discovery does not invent an owner.
    #
    # `owner` may be supplied in this same request, letting the UI prompt for one and approve in a
    # single action. It is persisted below alongside the status change, so a rejected activation
    # cannot leave a half-applied owner behind.
    supplied_owner = str(body.get('owner') or '').strip()
    if new_state == 'active' and not (supplied_owner or str(item.get('owner') or '').strip()):
        return _resp(422, {
            'error': 'An owner is required before an agent can be activated.',
            'agentId': agent_id,
            'field': 'owner',
            'hint': 'Set the owner on the agent, or include "owner" in this request.',
        })

    now = _now_iso()
    # One conditional write covers the status and any owner supplied with it, so a concurrent status
    # change fails the whole update rather than recording an owner against an activation that never
    # happened.
    update_expr = 'SET #status = :new, #updatedAt = :now'
    expr_names = {'#status': 'status', '#updatedAt': 'updatedAt'}
    expr_values = {':new': new_state, ':current': current, ':now': now}
    if supplied_owner:
        update_expr += ', #owner = :owner'
        expr_names['#owner'] = 'owner'
        expr_values[':owner'] = supplied_owner
        # A human named this owner, so discovery must never replace it. Status itself is
        # deliberately NOT locked: that would stop discovery retiring an approved agent that
        # was genuinely deleted, and approved agents are the ones that matter most.
        update_expr += ', #hv = :hv'
        expr_names['#hv'] = 'humanVerifiedFields'
        expr_values[':hv'] = _with_locks(item, {'owner'})
    # Refresh the platform's run state as part of the activation write, so the row the UI gets back
    # reflects the platform now rather than the last scheduled scan. Folded into the same conditional
    # write, so a concurrent status change discards it instead of leaving a fresh platform reading on
    # a rejected activation.
    if new_state == 'active':
        live = _live_platform_status(item)
        if live:
            update_expr += (', platformStatus = :pstatus, platformStatusRaw = :praw'
                            ', platformStatusAt = :pat')
            expr_values[':pstatus'] = live['platformStatus']
            expr_values[':praw'] = live['platformStatusRaw']
            expr_values[':pat'] = live['platformStatusAt']
    try:
        resp = table.update_item(
            Key={'agentId': agent_id, 'sk': 'INFO'},
            UpdateExpression=update_expr,
            ConditionExpression='#status = :current',
            ExpressionAttributeNames=expr_names,
            ExpressionAttributeValues=expr_values,
            ReturnValues='ALL_NEW',
        )
    except ClientError as e:
        if e.response['Error']['Code'] == 'ConditionalCheckFailedException':
            return _resp(409, {'error': 'Agent status changed concurrently', 'agentId': agent_id})
        raise
    write_event(agent_id, 'lifecycle_change',
                {'from': current, 'to': new_state, 'reason': body.get('reason', '')},
                actor=actor,
                severity='warning' if new_state in ('inactive', 'rejected', 'decommissioned') else 'info')
    attrs = dict(resp['Attributes'])
    # Authorization is the main input to the operating status, so this is the most common
    # transition: approving a running agent turns Unapproved into Operating.
    attrs.update(_recompute_status(agent_id, actor))
    # Every approve / reject / deactivate / decommission / restore changes who the FlowAMP gate
    # lets through, so it asks the discovery handler to re-apply the gate.
    _request_gate_apply(f'{actor}: {current} -> {new_state} on {agent_id}')
    return _resp(200, {k: v for k, v in attrs.items() if k in _AGENT_FIELDS})


ENFORCEMENT_WRITE_ENABLED = os.environ.get('ENFORCEMENT_WRITE_ENABLED', 'false') == 'true'
DISCOVERY_FN_NAME = os.environ.get('DISCOVERY_FN_NAME', '')


def _request_gate_apply(trigger):
    """Fire-and-forget: the decision is already committed and must not wait on a policy write
    (which settles in tens of seconds). A failed request is logged; the 6-hourly sync re-applies."""
    if not (ENFORCEMENT_WRITE_ENABLED and DISCOVERY_FN_NAME):
        return
    try:
        boto3.client('lambda').invoke(FunctionName=DISCOVERY_FN_NAME, InvocationType='Event',
                                      Payload=json.dumps({'enforcement_apply': True, 'trigger': trigger[:200]}).encode())
    except Exception as e:  # noqa: BLE001
        print(f'gate re-apply request failed: {type(e).__name__}')


def handler(event, context):
    method = event.get('httpMethod', 'GET')
    path = event.get('resource') or event.get('path', '')
    qs = event.get('queryStringParameters') or {}

    if method == 'OPTIONS':
        return {'statusCode': 200, 'headers': CORS_HEADERS, 'body': ''}

    # ── Read routes ──
    if method == 'GET':
        if path.endswith('/agents/{agentId}/evidence'):
            agent_id = (event.get('pathParameters') or {}).get('agentId', '')
            row = table.get_item(Key={'agentId': agent_id, 'sk': 'EVIDENCE'}).get('Item') or {}
            return _resp(200, {'items': row.get('items') or [], 'checkedAt': row.get('checkedAt', '')})
        if path.endswith('/enforcement'):
            # Gateways found as enforcement points, and the last coverage pass's outcome.
            rows = table.query(KeyConditionExpression=Key('agentId').eq('FLOWAMP_ENFORCEMENT')).get('Items', [])
            last = table.get_item(Key={'agentId': 'FLOWAMP_PLATFORMS', 'sk': 'PLATFORM#enforcement'}).get('Item') or {}
            return _resp(200, {
                'gateways': [r for r in rows if str(r.get('sk', '')).startswith('GATEWAY#')],
                'policyEngines': [r for r in rows if str(r.get('sk', '')).startswith('ENGINE#')],
                # What the operator chose to enforce (intent only until write access exists).
                'enforcedGateways': last.get('enforcedGateways') or [],
                'exemptPrincipals': last.get('exemptPrincipals') or [],
                'appliedGates': last.get('appliedGates') or {},
                'lastAppliedAt': last.get('lastAppliedAt', ''),
                'writeEnabled': ENFORCEMENT_WRITE_ENABLED,
                'lastSyncAt': last.get('lastSyncAt', ''), 'lastSyncStatus': last.get('lastSyncStatus', ''),
                'lastSyncSummary': last.get('lastSyncSummary', ''), 'lastError': last.get('lastError', ''),
            })
        if path.endswith('/agents'):
            return _resp(200, _project(get_agents(qs.get('platform'), qs.get('operatingStatus')), _AGENT_FIELDS))
        if path.endswith('/compliance') and qs.get('view') == 'agents':
            # Every agent's evidence (one EVIDENCE row each), for the Compliance page's framework
            # and agent views. A scan: the corpus is one row per agent.
            rows = _scan_all(table, FilterExpression=Attr('sk').eq('EVIDENCE'))
            return _resp(200, [{'agentId': r.get('agentId'), 'items': r.get('items') or [],
                                'checkedAt': r.get('checkedAt', '')} for r in rows if r.get('agentId')])
        if path.endswith('/compliance') and qs.get('view') == 'evidence':
            # Account-level evidence: one row per conformance pack and per account's Security Hub
            # AI controls, written by the discovery handler's compliance evidence pass.
            rows = table.query(KeyConditionExpression=Key('agentId').eq('FLOWAMP_COMPLIANCE')).get('Items', [])
            blocking = (table.get_item(Key={'agentId': 'FLOWAMP_PLATFORMS', 'sk': 'PLATFORM#compliance'})
                        .get('Item') or {}).get('blockingControls') or []
            return _resp(200, {'packs': [r for r in rows if str(r.get('sk', '')).startswith('PACK#')],
                               'securityHub': [r for r in rows if str(r.get('sk', '')).startswith('SH#')],
                               'blockingControls': blocking})
        if path.endswith('/compliance'):
            return _resp(200, _project(get_by_prefix('compliance:'), _COMPLIANCE_FIELDS))
        if path.endswith('/aops'):
            return _resp(200, _project(get_by_prefix('aop:'), _AOP_FIELDS))
        if path.endswith('/access'):
            return _resp(200, _project(get_by_prefix('access:'), _ACCESS_FIELDS))
        if path.endswith('/events'):
            return _resp(200, get_events(qs.get('eventType'), qs.get('agentId'), qs.get('severity')))
        if path.endswith('/costs'):
            return _resp(200, get_costs(qs.get('days', 30)))
        # AgentCore Evaluations (CloudWatch-backed). The specific eval paths must be matched before
        # the generic '/evaluations', or it shadows the readiness and per-agent routes.
        if path.endswith('/evaluations/readiness'):
            return _resp(200, check_eval_readiness())
        if path.endswith('/agents/{agentId}/evaluations'):
            agent_id = (event.get('pathParameters') or {}).get('agentId', '')
            return _resp(200, _project(get_agent_evaluations(agent_id, qs.get('limit', 20)),
                                       _EVAL_RESULT_FIELDS))
        if path.endswith('/evaluations'):
            # One-call bundle for the Evaluations page: account readiness plus the fleet per-evaluator
            # score summary. `enabled` mirrors configPresent, since a config existing is what
            # "evaluations are on" means.
            readiness = check_eval_readiness()
            return _resp(200, {
                'enabled': bool(readiness.get('configPresent')),
                'readiness': readiness,
                'fleet': _project(get_fleet_evaluations(), _EVAL_FLEET_FIELDS),
                # Every account and Region discovery read (discovery-handler sync_evaluations):
                # online configs, batch runs and scores, member accounts included.
                'accounts': get_evaluation_scopes(),
            })

    # ── Write routes (each appends an audit EVENT# row via write_event) ──
    actor = _actor(event)
    if method == 'POST' and path.endswith('/agents'):
        return create_agent(_body(event), actor)
    if method == 'PATCH' and path.endswith('/agents/{agentId}'):
        return update_agent((event.get('pathParameters') or {}).get('agentId', ''), _body(event), actor)
    if method == 'POST' and path.endswith('/agents/{agentId}/lifecycle'):
        return update_lifecycle((event.get('pathParameters') or {}).get('agentId', ''), _body(event), actor)

    return _resp(404, {'error': 'Not found', 'path': path, 'method': method})
