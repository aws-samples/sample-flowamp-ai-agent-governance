# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""AgentCore Evaluations across the organization: what is configured, what ran, what it scored.

Online evaluation configs, batch evaluation runs and the per-evaluator scores they publish are all
per account and Region, so FlowAMP's own account sees only its own. Discovery reads every member
account through the org discovery role and stores one row per account and Region; the Quality page
renders them next to FlowAMP's own scores. Read-only: nothing here creates or changes an evaluation.

Pure functions only (parsing and shaping); the AWS calls live in index.py.
"""

SENTINEL_PK = 'FLOWAMP_EVALS'
METRIC_NAMESPACE = 'Bedrock-AgentCore/Evaluations'

# Metric dimension names vary by release; probe the likely keys, as data-handler does.
_SERVICE_KEYS = ('service.name', 'serviceName', 'service_name')
_EVALUATOR_KEYS = ('gen_ai.evaluation.name', 'evaluation.name', 'evaluator', 'EvaluatorName',
                   'evaluatorName', 'evaluator.name')
_CONFIG_KEYS = ('onlineEvaluationConfigId', 'OnlineEvaluationConfigId', 'evaluationConfigId',
                'config.id', 'aws.bedrock_agentcore.online_evaluation_config.id')


def _first(d: dict, keys) -> str:
    for k in keys:
        v = (d or {}).get(k)
        if v:
            return str(v)
    return ''


def _cw_source(cfg: dict) -> dict:
    return ((cfg.get('dataSourceConfig') or {}).get('cloudWatchLogs')) or {}


def _evaluators(items) -> list:
    return [str(e.get('evaluatorId') or e.get('evaluatorArn') or '') for e in items or () if isinstance(e, dict)]


def summarize_online(cfg: dict) -> dict:
    """One online evaluation config (a GetOnlineEvaluationConfig response, or a list summary)."""
    src = _cw_source(cfg)
    rule = cfg.get('rule') or {}
    return {
        'kind': 'online',
        'id': cfg.get('onlineEvaluationConfigId') or '',
        'name': cfg.get('onlineEvaluationConfigName') or '',
        'status': cfg.get('status') or '',
        'executionStatus': cfg.get('executionStatus') or '',
        'services': list(src.get('serviceNames') or []),
        'evaluators': _evaluators(cfg.get('evaluators')),
        'samplingPercentage': (rule.get('samplingConfig') or {}).get('samplingPercentage'),
        'failureReason': cfg.get('failureReason') or '',
        'updatedAt': str(cfg.get('updatedAt') or cfg.get('createdAt') or ''),
    }


def summarize_batch(run: dict) -> dict:
    """One batch evaluation run (a GetBatchEvaluation response, or a list summary)."""
    res = run.get('evaluationResults') or {}
    return {
        'kind': 'batch',
        'id': run.get('batchEvaluationId') or '',
        'name': run.get('batchEvaluationName') or '',
        'status': run.get('status') or '',
        'services': list(_cw_source(run).get('serviceNames') or []),
        'evaluators': _evaluators(run.get('evaluators')),
        'sessionsCompleted': int(res.get('numberOfSessionsCompleted') or 0),
        'sessionsTotal': int(res.get('totalNumberOfSessions') or 0),
        'sessionsFailed': int(res.get('numberOfSessionsFailed') or 0),
        'createdAt': str(run.get('createdAt') or ''),
    }


def metric_queries(metrics: list, limit: int = 500) -> tuple[list, dict]:
    """GetMetricData queries (24h average and sample count) for each evaluation metric, plus the
    service / evaluator / config each query id belongs to."""
    queries, meta = [], {}
    for i, m in enumerate((metrics or [])[:limit // 2]):
        dims = {d.get('Name'): d.get('Value') for d in m.get('Dimensions', [])}
        info = {'serviceName': _first(dims, _SERVICE_KEYS),
                'evaluatorName': _first(dims, _EVALUATOR_KEYS) or m.get('MetricName') or '',
                'configId': _first(dims, _CONFIG_KEYS)}
        for stat, tag in (('Average', 'a'), ('SampleCount', 'n')):
            qid = f'{tag}{i}'
            meta[qid] = dict(info, stat=stat)
            queries.append({'Id': qid, 'ReturnData': True, 'MetricStat': {
                'Metric': {'Namespace': m.get('Namespace') or METRIC_NAMESPACE,
                           'MetricName': m.get('MetricName'), 'Dimensions': m.get('Dimensions', [])},
                'Period': 86400, 'Stat': stat}})
    return queries, meta


def scores_from(results: list, meta: dict) -> list:
    """One score per (service, evaluator, config): the latest 24h average and its sample count.
    Metrics with no datapoint in the window are dropped."""
    by_key: dict = {}
    for r in results or ():
        info = meta.get(r.get('Id'))
        vals = r.get('Values') or []
        if not info or not vals:
            continue
        key = (info['serviceName'], info['evaluatorName'], info['configId'])
        row = by_key.setdefault(key, {'serviceName': info['serviceName'], 'evaluatorName': info['evaluatorName'],
                                      'configId': info['configId'], 'score': None, 'sampleCount': None,
                                      'lastUpdated': ''})
        ts = (r.get('Timestamps') or [''])[0]
        if info['stat'] == 'Average':
            row['score'] = round(float(vals[0]), 4)
            row['lastUpdated'] = str(ts.isoformat() if hasattr(ts, 'isoformat') else ts)
        else:
            row['sampleCount'] = int(vals[0])
    return [r for r in by_key.values() if r['score'] is not None]


def scope_row(account: str, region: str, configs: list, batches: list, scores: list, now_iso: str) -> dict:
    return {'agentId': SENTINEL_PK, 'sk': f'EVALS#{account}#{region}', 'account': account, 'region': region,
            'configs': configs[:100], 'batches': sorted(batches, key=lambda b: b['createdAt'], reverse=True)[:50],
            'scores': scores[:300], 'checkedAt': now_iso}
