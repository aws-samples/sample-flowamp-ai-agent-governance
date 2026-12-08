# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import hashlib
import json
import os
import re
import time
import uuid
from datetime import datetime, timezone

import boto3

# The UI's origin (the CloudFront distribution), as the API's CORS preflight allows; '*' only on
# an API-only deployment without the UI, where the preflight allows any origin too.
CORS_ALLOW_ORIGIN = os.environ.get('CORS_ALLOW_ORIGIN', '*')

# InvokeHarness needs a recent botocore, and the Lambda-bundled SDK version is not pinned by AWS
# and can vary by region. If /chat fails with "object has no attribute 'invoke_harness'", bundle a
# newer botocore into this function's asset directory (or just its
# bedrock-agentcore/<api-version>/service-2.json model, pointed at by AWS_DATA_PATH).
agentcore = boto3.client('bedrock-agentcore')
HARNESS_ARN = os.environ['HARNESS_ARN']

lambda_client = boto3.client('lambda')
ddb = boto3.resource('dynamodb')
table = ddb.Table(os.environ['AGENT_TABLE_NAME'])

# Longest client session id accepted. The client value is only an input to the derived harness
# session id below, never used as the session id itself.
MAX_CLIENT_SESSION_ID_LEN = 100

# A chat turn is a job: POST queues it and returns at once, an asynchronous invocation of this
# function runs it, and the browser polls GET /chat?jobId=. A turn that calls tools routinely takes
# longer than API Gateway's 29 s integration limit, and a synchronous call that overran it reached
# the browser as a CORS-less 504 ("Failed to fetch") while the answer was thrown away.
JOB_PK = 'FLOWAMP_CHAT'
# Chat history lives in one partition per user, keyed by the authorizer-verified Cognito `sub`
# (FLOWAMP_CHAT#<sub>): CONV#<sessionId> rows list a user's conversations and JOB#<jobId> rows hold
# each turn. Every read builds the key from the caller's own `sub`, so one user's history cannot
# even be addressed by another. Kept as long as the harness memory keeps its events (30 days).
JOB_TTL_SECONDS = 30 * 24 * 3600
MAX_PROMPT_STORED = 4000
_SESSION_ID = re.compile(r'^[A-Za-z0-9_-]{1,100}$')
# How often a running job saves its partial answer for the browser's poll.
PROGRESS_SECONDS = 0.8
_JOB_ID_CHARS = set('0123456789abcdef')


def _caller_sub(event):
    """The Cognito `sub` of the caller, as verified by the API Gateway user pool authorizer."""
    claims = ((event.get('requestContext') or {}).get('authorizer') or {}).get('claims') or {}
    sub = claims.get('sub')
    return sub if isinstance(sub, str) and sub else None


def _harness_session_id(sub, client_session_id):
    """Derive the harness session id from the caller's identity and the browser's session id.

    The session id used to be taken from the request body as-is. It is predictable
    ('session-<epoch>'), and harness memory is on, so any signed-in user could join, or read the
    context of, another user's conversation by sending that user's id. Binding the hash to the
    authorizer-verified `sub` means a client can only ever reach its own sessions; the browser's id
    still separates one user's conversations. Deterministic, so a conversation keeps its context
    across turns, and 'fs-' + 64 hex characters satisfies AgentCore's 33-character minimum.
    """
    digest = hashlib.sha256(f'{sub}\x00{client_session_id}'.encode()).hexdigest()
    return 'fs-' + digest


def _parse_harness_stream(stream, on_progress=None):
    """Assemble the answer, token usage and tool calls from an InvokeHarness stream.

    Returns (answer, tool_calls, rationales, usage). The harness streams the managed agent loop back
    as discrete events, carrying the token counts and the tools the agent called as well as the
    answer text. `on_progress(answer_so_far, tool_calls_so_far)` is called after every event, so a
    caller can show the answer while it is still being written.
    """
    answer = ''
    tool_calls = []
    rationales = []
    usage = {'input': 0, 'output': 0, 'total': 0}

    # Which content-block indices in the current message are tool blocks, so a toolUse block's
    # streamed input deltas are not mistaken for answer text. contentBlockIndex restarts at 0 on
    # every message, so the final answer usually arrives at an index an earlier toolUse block used:
    # this map must be cleared at each messageStart, or every answer following a tool call is
    # silently swallowed.
    tool_blocks = {}

    for event in stream:
        try:
            if 'messageStart' in event:
                tool_blocks = {}
            elif 'contentBlockStart' in event:
                start = event['contentBlockStart'].get('start', {})
                idx = event['contentBlockStart'].get('contentBlockIndex')
                # Test for the key, not its truthiness: an empty toolUse/toolResult marker is a
                # legitimate event, and treating it as absent leaves the block unmarked so its
                # payload leaks into the answer text.
                if 'toolUse' in start:
                    name = (start.get('toolUse') or {}).get('name', '')
                    tool_blocks[idx] = name or 'toolUse'
                    if name:
                        tool_calls.append(name)
                elif 'toolResult' in start:
                    # Tool results stream back as a `user` message; mark the block so its payload
                    # never lands in the answer.
                    tool_blocks[idx] = 'toolResult'
            elif 'contentBlockDelta' in event:
                block = event['contentBlockDelta']
                delta = block.get('delta', {})
                # Only plain `text` deltas are the answer; toolUse/toolResult deltas are the loop's
                # internals, and reasoning goes to the trace log.
                if 'text' in delta and block.get('contentBlockIndex') not in tool_blocks:
                    answer += delta['text']
                reasoning = delta.get('reasoningContent', {}).get('text')
                if reasoning:
                    rationales.append(reasoning.strip().replace('\n', ' ')[:160])
            elif 'metadata' in event:
                # The harness reports usage once, on the terminal metadata event.
                u = event['metadata'].get('usage', {})
                usage['input'] = int(u.get('inputTokens', 0) or 0)
                usage['output'] = int(u.get('outputTokens', 0) or 0)
                usage['total'] = int(u.get('totalTokens', 0) or 0)
            elif ('validationException' in event or 'internalServerException' in event
                    or 'runtimeClientError' in event):
                # Surface a harness-side failure instead of returning an empty answer.
                err = (event.get('validationException') or event.get('internalServerException')
                       or event.get('runtimeClientError') or {})
                print('harness stream error: ' + json.dumps(err, default=str))
        except Exception as exc:
            # A malformed event must not lose the text already assembled.
            print(f'harness stream event skipped: {type(exc).__name__}: {exc}')
        if on_progress:
            try:
                on_progress(answer, tool_calls)
            except Exception as exc:  # noqa: BLE001
                # Progress is a nicety; it must never cost the answer.
                print(f'chat progress update failed: {type(exc).__name__}: {exc}')

    usage['total'] = usage['total'] or (usage['input'] + usage['output'])
    return answer, tool_calls, rationales, usage


def _now_iso():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _user_pk(sub):
    return f'{JOB_PK}#{sub}'


def _job_key(sub, job_id):
    return {'agentId': _user_pk(sub), 'sk': 'JOB#' + job_id}


def _query_user(sub, prefix):
    """All of one user's rows whose sort key starts with `prefix`, across pages."""
    items, start = [], None
    while True:
        kw = {'KeyConditionExpression': 'agentId = :a AND begins_with(sk, :p)',
              'ExpressionAttributeValues': {':a': _user_pk(sub), ':p': prefix}}
        if start:
            kw['ExclusiveStartKey'] = start
        resp = table.query(**kw)
        items.extend(resp.get('Items', []))
        start = resp.get('LastEvaluatedKey')
        if not start:
            return items


def _turn(job):
    out = {'jobId': str(job.get('sk', '')).replace('JOB#', ''), 'prompt': job.get('prompt', ''),
           'status': job.get('status', 'running'), 'createdAt': job.get('createdAt', '')}
    if job.get('status') == 'done':
        out.update(json.loads(job.get('result') or '{}'))
    elif job.get('status') == 'error':
        out['error'] = job.get('error') or 'The agent failed to answer'
    return out


def _run_turn(sub, session_id, prompt, on_progress=None):
    """One harness turn. Returns the JSON body the browser renders."""
    response = agentcore.invoke_harness(
        harnessArn=HARNESS_ARN,
        runtimeSessionId=_harness_session_id(sub, session_id),
        # Memory is keyed by actor as well as session; without this every user shares the
        # harness-configured actor and its long-term memory records.
        actorId=sub,
        messages=[{'role': 'user', 'content': [{'text': prompt}]}],
    )
    result, tool_calls, rationales, usage = _parse_harness_stream(response.get('stream', []), on_progress)

    # Readable per-chat reasoning + token record in CloudWatch Logs.
    print('=== FlowAMP chat trace ===')
    print('prompt: ' + prompt[:200])
    if rationales:
        print('reasoning: ' + ' | '.join(rationales[:3]))
    print('tool calls: ' + (', '.join(tool_calls) if tool_calls else '(none)'))
    print('tokens: in=%d out=%d total=%d' % (usage['input'], usage['output'], usage['total']))
    print('==========================')

    # Per-chat trace, so the UI can show which registry tools the agent called and what the turn
    # cost in tokens.
    return {'response': result, 'sessionId': session_id, 'trace': {'toolCalls': tool_calls, 'tokens': usage}}


def _run_job(event):
    """The asynchronous half: run the turn and record the outcome on the job row."""
    job_id, sub, started = event['chat_job'], event['sub'], time.time()
    last = {'at': 0.0, 'len': 0, 'tools': 0}

    def progress(answer, tool_calls):
        # The partial answer and the tools used so far, at most every PROGRESS_SECONDS, so the
        # browser can show the reply as it is written instead of all at once at the end.
        now = time.time()
        if now - last['at'] < PROGRESS_SECONDS or (len(answer) == last['len'] and len(tool_calls) == last['tools']):
            return
        last.update(at=now, len=len(answer), tools=len(tool_calls))
        table.update_item(Key=_job_key(sub, job_id), UpdateExpression='SET #p = :p, #t = :t',
                          ConditionExpression='#s = :r',
                          ExpressionAttributeNames={'#p': 'partial', '#t': 'toolCalls', '#s': 'status'},
                          ExpressionAttributeValues={':p': answer[-20000:], ':t': list(tool_calls), ':r': 'running'})

    try:
        body = _run_turn(sub, event['sessionId'], event['prompt'], progress)
        status, extra = 'done', {'result': json.dumps(body)}
    except Exception as e:  # noqa: BLE001
        print(f'chat job {job_id} failed: {type(e).__name__}: {e}')
        status, extra = 'error', {'error': f'{type(e).__name__}: {str(e)[:300]}'}
    # Every attribute is aliased: status, result and error are DynamoDB reserved words.
    fields = {'status': status, 'finishedAt': _now_iso(), 'durationMs': int((time.time() - started) * 1000), **extra}
    names = {f'#{k}': k for k in fields}
    values = {f':{k}': v for k, v in fields.items()}
    expr = 'SET ' + ', '.join(f'#{k} = :{k}' for k in fields)
    table.update_item(Key=_job_key(sub, job_id), UpdateExpression=expr,
                      ExpressionAttributeNames=names, ExpressionAttributeValues=values)
    return {'jobId': job_id, 'status': status}


def handler(event, context):
    if isinstance(event, dict) and event.get('chat_job'):
        return _run_job(event)

    headers = {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': CORS_ALLOW_ORIGIN,
        'Access-Control-Allow-Headers': 'Content-Type',
        'Access-Control-Allow-Methods': 'GET,POST,DELETE,OPTIONS',
    }

    if event.get('httpMethod') == 'OPTIONS':
        return {'statusCode': 200, 'headers': headers, 'body': ''}

    sub = _caller_sub(event)
    if not sub:
        # The route is Cognito-authorized, so this only happens if that wiring is removed. Fail
        # closed rather than fall back to an unscoped, shared session.
        return {'statusCode': 401, 'headers': headers, 'body': json.dumps({'error': 'Unauthorized'})}

    qs = event.get('queryStringParameters') or {}
    reply = lambda code, body: {'statusCode': code, 'headers': headers, 'body': json.dumps(body, default=str)}
    conv = str(qs.get('conversation') or '')
    if conv and not _SESSION_ID.match(conv):
        return reply(400, {'error': 'Invalid conversation id'})

    if event.get('httpMethod') == 'GET' and qs.get('view') == 'conversations':
        rows = sorted(_query_user(sub, 'CONV#'), key=lambda r: r.get('updatedAt', ''), reverse=True)[:50]
        return reply(200, {'conversations': [{'sessionId': str(r['sk'])[5:], 'title': r.get('title', ''),
                                              'updatedAt': r.get('updatedAt', ''), 'turns': r.get('turns', 0)} for r in rows]})

    if event.get('httpMethod') == 'GET' and conv:
        jobs = sorted((j for j in _query_user(sub, 'JOB#') if j.get('sessionId') == conv), key=lambda j: j.get('createdAt', ''))
        return reply(200, {'sessionId': conv, 'turns': [_turn(j) for j in jobs]})

    if event.get('httpMethod') == 'DELETE' and conv:
        # Removes the conversation from the history list and its stored turns. The harness's own
        # memory of it (events, summary, facts) follows that memory's 30-day expiry.
        for j in _query_user(sub, 'JOB#'):
            if j.get('sessionId') == conv:
                table.delete_item(Key={'agentId': j['agentId'], 'sk': j['sk']})
        table.delete_item(Key={'agentId': _user_pk(sub), 'sk': 'CONV#' + conv})
        return reply(200, {'deleted': conv})

    if event.get('httpMethod') == 'GET':
        # Poll. The key is built from the caller's own `sub`, so another user's job id resolves to
        # nothing: the same 404 as a job that does not exist.
        job_id = str(qs.get('jobId') or '')
        if not (16 <= len(job_id) <= 64 and set(job_id) <= _JOB_ID_CHARS):
            return reply(400, {'error': 'Invalid jobId'})
        job = table.get_item(Key=_job_key(sub, job_id)).get('Item')
        if not job or job.get('sub') != sub:
            return reply(404, {'error': 'No such chat job'})
        out = {'jobId': job_id, 'status': job.get('status', 'running'), 'startedAt': job.get('createdAt', '')}
        if job.get('status', 'running') == 'running':
            out.update({'partial': job.get('partial') or '', 'toolCalls': list(job.get('toolCalls') or [])})
        if job.get('status') == 'done':
            out.update(json.loads(job.get('result') or '{}'))
        elif job.get('status') == 'error':
            out['error'] = job.get('error') or 'The agent failed to answer'
        return reply(200, out)

    body = json.loads(event.get('body') or '{}')
    prompt = body.get('prompt', '')
    session_id = body.get('sessionId')
    if not isinstance(session_id, str) or not session_id:
        session_id = context.aws_request_id
    session_id = session_id[:MAX_CLIENT_SESSION_ID_LEN]
    if not _SESSION_ID.match(session_id):
        session_id = re.sub(r'[^A-Za-z0-9_-]', '-', session_id) or context.aws_request_id

    if not prompt:
        return {'statusCode': 400, 'headers': headers, 'body': json.dumps({'error': 'No prompt'})}

    job_id, now_iso, ttl = uuid.uuid4().hex, _now_iso(), int(time.time()) + JOB_TTL_SECONDS
    table.put_item(Item={**_job_key(sub, job_id), 'sub': sub, 'sessionId': session_id, 'status': 'running',
                         'createdAt': now_iso, 'prompt': prompt[:MAX_PROMPT_STORED], 'ttl': ttl})
    # The conversation's history entry: titled by its first question, touched by every turn.
    table.update_item(Key={'agentId': _user_pk(sub), 'sk': 'CONV#' + session_id},
                      UpdateExpression='SET #ti = if_not_exists(#ti, :ti), #c = if_not_exists(#c, :n), '
                                       '#u = :n, #ttl = :ttl ADD #turns :one',
                      ExpressionAttributeNames={'#ti': 'title', '#c': 'createdAt', '#u': 'updatedAt', '#ttl': 'ttl', '#turns': 'turns'},
                      ExpressionAttributeValues={':ti': prompt.strip()[:80], ':n': now_iso, ':ttl': ttl, ':one': 1})
    lambda_client.invoke(FunctionName=context.function_name, InvocationType='Event',
                         Payload=json.dumps({'chat_job': job_id, 'sub': sub, 'sessionId': session_id,
                                             'prompt': prompt}).encode())
    return {'statusCode': 202, 'headers': headers,
            'body': json.dumps({'jobId': job_id, 'status': 'running', 'sessionId': session_id})}
