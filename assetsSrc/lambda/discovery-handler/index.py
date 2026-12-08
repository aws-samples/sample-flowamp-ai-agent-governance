import os
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Discovery Agent - discovers agents, native and external, and upserts normalized records.

Connectors:
  - `aws-org`   Real cross-account scan (Bedrock Agents + AgentCore) via assume-role.
  - `native`    Real single-account scan. `discover_native` is inactive unless
                NATIVE_DISCOVERY_ENABLED is true, which happens only with
                `-c deployGovernanceAgents=false`; otherwise the AgentCore
                `discovery-scanner` runtime owns native discovery (same control-plane calls
                plus LLM enrichment) and this pass is skipped, so the two never double-write
                one agent under different keys or statuses. The skipped pass refreshes only
                the tile's `details`; the scanner owns native's sync status.
  - `microsoft` Real Microsoft Foundry Agent Service scan (Entra client-credentials plus
                the Foundry data-plane API). Reports 'skipped' until an operator configures
                credentials in the UI, rather than failing.
  - `okta` / `mulesoft`
                Demo only: hardcoded agent lists with no API call behind them, gated by
                SEED_SAMPLE_DATA so they never write to a real catalog.

This handler also serves the connector-configuration API (`/discovery/connectors`).
Non-secret settings live on the AgentTable platform sentinel row; the credential lives in
Secrets Manager and no read path returns it.

Each connector returns a list of normalized dicts matching the AgentRecord schema. Runs on
an EventBridge schedule or on demand via API Gateway. Native rows are keyed by a clean
agentId (see _clean_native_id) and enter at status 'pending-review', matching the scanner's
convention and a valid entry state in the data-handler lifecycle state machine.
"""
import hashlib, json, os, time, logging, re, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import boto3

import compliance_evidence
import enforcement_coverage
import enforcement_policy
import evaluations_source
import registry_source

# The UI's origin (the CloudFront distribution), as the API's CORS preflight allows; '*' only on
# an API-only deployment without the UI, where the preflight allows any origin too.
CORS_ALLOW_ORIGIN = os.environ.get('CORS_ALLOW_ORIGIN', '*')

logger = logging.getLogger()
logger.setLevel(logging.INFO)

ddb = boto3.resource('dynamodb')
table = ddb.Table(os.environ['AGENT_TABLE_NAME'])
secrets = boto3.client('secretsmanager')

# When false, the AgentCore discovery-scanner owns native discovery and this
# Lambda serves only the simulated external connectors. Set by the CDK stack.
NATIVE_DISCOVERY_ENABLED = os.environ.get('NATIVE_DISCOVERY_ENABLED', 'true') == 'true'

# Demo data gate. The okta/mulesoft connectors return hardcoded agents with no API call
# behind them, so they run only under the flag that gates the rest of the sample data.
# Default off, so a real deploy never puts invented agents in a customer's registry.
SEED_SAMPLE_DATA = os.environ.get('SEED_SAMPLE_DATA', 'false') == 'true'

# Connectors with no real backend, see SEED_SAMPLE_DATA. 'aws-org' and 'microsoft' are
# excluded: both call real APIs. 'aws-org' falls back to simulated data only when explicitly
# disabled, and 'microsoft' is gated on being configured rather than on demo data.
SIMULATED_CONNECTORS = frozenset({'okta', 'mulesoft'})

# Connectors that require operator-supplied credentials before they can run. An
# unconfigured one reports 'skipped' rather than erroring, so a default deploy is quiet.
CONFIGURABLE_CONNECTORS = frozenset({'microsoft'})

# Sentinel partition holding platform rows, so connector config and platform registration
# live in one place.
PLATFORM_SENTINEL_PK = 'FLOWAMP_PLATFORMS'

# Secrets Manager name prefix for connector credentials. One secret per connector; the
# value is a JSON object so a connector can carry more than one field later.
#
# A constant rather than an env var: CDK grants this Lambda Secrets Manager access scoped to
# `secret:flowamp/connectors/*`, so an override would move the secrets outside the IAM scope
# and every call would fail with AccessDenied at runtime while synth and deploy stayed green.
# Changing it means also changing the discoveryFn secretsmanager PolicyStatement in
# team-stack.ts.
CONNECTOR_SECRET_PREFIX = 'flowamp/connectors'

# Entra (Microsoft identity platform) client-credentials endpoint. Raw HTTP rather than
# azure-identity: this Lambda is packaged with Code.fromAsset and vendors no dependencies,
# and a form POST is the entire grant.
ENTRA_TOKEN_URL = 'https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token'
# Two token audiences from one app registration and one secret: the data plane reads agents,
# ARM enumerates what to read (subscriptions -> Foundry accounts -> projects).
FOUNDRY_SCOPE = 'https://ai.azure.com/.default'
ARM_SCOPE = 'https://management.azure.com/.default'
ARM_BASE = 'https://management.azure.com'
# 2024-10-01 rejects `accounts/projects` with InvalidResourceType; 2025-06-01 answers both
# calls. Pinned in one place so the two cannot drift apart.
ARM_SUBSCRIPTIONS_API_VERSION = '2020-01-01'
ARM_COGNITIVE_API_VERSION = '2025-06-01'
# The Foundry account resource advertises its own data-plane base URL under this key, so
# discovery never has to construct it or ask the operator to paste it.
FOUNDRY_ENDPOINT_KEY = 'AI Foundry API'
# Only this Cognitive Services kind hosts Foundry projects/agents; the same subscription
# may hold Speech, Vision or OpenAI accounts, which have no agents to enumerate.
FOUNDRY_ACCOUNT_KIND = 'AIServices'
# Foundry's agents API is versioned `v1`, not a date string. See the REST tab of
# learn.microsoft.com/azure/foundry/agents/quickstarts/prompt-agent.
FOUNDRY_API_VERSION = os.environ.get('FOUNDRY_API_VERSION', 'v1')
# The two persisted agent kinds. AgentDetails carries no `kind` field, so the kind comes from
# which filtered list call returned the agent: two paged calls, not a GetVersion per agent.
FOUNDRY_AGENT_KINDS = (
    ('prompt', 'Foundry Prompt Agent'),
    ('hosted', 'Foundry Hosted Agent'),
)
_HTTP_TIMEOUT = 20

# ── Normalized platform status ────────────────────────────────────────────────
# Every platform reports run state in its own vocabulary, and the registry shows it next to
# one governance lifecycle. The raw value is stored verbatim (`platformStatusRaw`) and mapped
# onto these four buckets for display and drift detection. Transitional values (CREATING /
# UPDATING / PREPARING / VERSIONING) map to 'unknown': they are neither running nor stopped,
# and forcing them into either bucket would make the drift matrix fire on every ordinary
# deploy.
#
# This map is duplicated in assetsSrc/agents/discovery-scanner/main.py, which owns native
# discovery on the default deploy path. The two asset directories are packaged separately
# and cannot import from each other, so a change here needs the same change there.
PLATFORM_STATUS_RUNNING = 'running'
PLATFORM_STATUS_STOPPED = 'stopped'
PLATFORM_STATUS_FAILED = 'failed'
PLATFORM_STATUS_UNKNOWN = 'unknown'

_PLATFORM_STATUS_BY_RAW = {
    # AgentCore Runtime `status`: CREATING, CREATE_FAILED, UPDATING, UPDATE_FAILED, READY,
    # DELETING. Harness `status` is the same set plus DELETE_FAILED.
    'READY': PLATFORM_STATUS_RUNNING,
    'CREATE_FAILED': PLATFORM_STATUS_FAILED,
    'UPDATE_FAILED': PLATFORM_STATUS_FAILED,
    'DELETE_FAILED': PLATFORM_STATUS_FAILED,
    'DELETING': PLATFORM_STATUS_STOPPED,
    # Bedrock Agents Classic `agentStatus`: CREATING, PREPARING, PREPARED, NOT_PREPARED,
    # FAILED, UPDATING, DELETING. NOT_PREPARED is a stopped state, not a transitional one:
    # the agent exists but no version has been prepared, so it cannot serve traffic.
    'PREPARED': PLATFORM_STATUS_RUNNING,
    'NOT_PREPARED': PLATFORM_STATUS_STOPPED,
    'FAILED': PLATFORM_STATUS_FAILED,
    # Microsoft Foundry (`state` on AgentDetails), for both prompt and hosted agents.
    'ENABLED': PLATFORM_STATUS_RUNNING,
    'DISABLED': PLATFORM_STATUS_STOPPED,
}


def normalize_platform_status(raw: str) -> str:
    """Map one platform's own run-state string onto a FlowAMP platform-status bucket.

    Anything unrecognized, including '', returns 'unknown'. The drift matrix treats 'unknown'
    as "no signal" rather than a finding, so a platform state newly added by AWS or Azure
    degrades to silence instead of a false alarm.
    """
    return _PLATFORM_STATUS_BY_RAW.get(str(raw or '').strip().upper(),
                                       PLATFORM_STATUS_UNKNOWN)


def platform_status_fields(raw: str, bucket: str | None = None) -> dict:
    """The three fields every discovered agent carries to describe its platform state.

    `bucket` overrides the mapping for platforms whose run state needs more than one field to
    determine (Foundry, where a failed version outranks an enabled agent).

    `platformStatusAt` marks this as a point-in-time sample, not a live read: discovery runs
    on a 6-hour schedule, so the UI needs the value's age to grey out a stale reading. It must
    be a point-in-time read, which is why it calls `_now()` rather than reusing a value
    captured earlier in the run.
    """
    return {
        'platformStatus': bucket or normalize_platform_status(raw),
        'platformStatusRaw': str(raw or ''),
        'platformStatusAt': _now(),
    }
# Cached Entra tokens keyed by (tenant, client_id, scope) -> (token, expires_at_epoch), at
# module scope so a warm container reuses a token instead of re-minting one per run.
_token_cache: dict = {}
# Coverage from the most recent Foundry sweep: {project_key: 'ok'|'denied'|'throttled'}.
# Module-level because the CONNECTORS dispatch table types every connector as
# `config -> list`, and run_discovery needs the coverage to scope inactivation. Cleared and
# repopulated by each sweep, so a stale map cannot authorize inactivation in a project this
# run never read.
_FOUNDRY_COVERAGE: dict = {}
# `<accountId>/<region>` scopes the last org sweep actually read in full. Same purpose as
# _FOUNDRY_COVERAGE: an account that could not be assumed into, or a region whose listing
# failed, contributes no agents, so without this its agents would look deleted and be
# inactivated wholesale. Per account AND region, because failures are: authority per account
# let a transient failure in one region retire every agent the account had there.
_ORG_SCOPES_READ: set = set()
# Native surfaces the last discover_native run listed in full, keyed by the
# `platformMetadata.source` each row carries ('bedrock-agents',
# 'bedrock-agentcore-harness', 'bedrock-agentcore'). Same purpose again, per surface: a
# failed or unavailable listing protects only that surface's rows, so one surface the SDK
# lacks (an old bundled boto3 without ListHarnesses) cannot freeze inactivation for the rest.
_NATIVE_SURFACES_READ: set = set()
# Backing runtimes of the harnesses this stack itself deploys (FLOWAMP_HARNESS_NAMES, set by
# team-stack.ts). Recognised exactly when ListHarnesses is unavailable, so they are never
# mistaken for an ambiguous `harness_*` runtime, which would switch off runtime inactivation.
_OWN_HARNESS_BACKINGS = frozenset(
    f'harness_{n.strip()}' for n in os.environ.get('FLOWAMP_HARNESS_NAMES', '').split(',')
    if n.strip()
)
# `<accountId>/<region>` scopes where a listing did not complete this sweep, withheld from
# _ORG_SCOPES_READ: assuming the role is not enough to earn inactivation authority,
# because a throttled listing would otherwise retire every agent the account has. A missing
# operation (an old SDK) is exempt, or it would freeze the scope on every run; that is safe
# because the same SDK could never have discovered rows for that surface. _ORG_LISTING_WARN
# is the subset worth a warning (real failures, not an unreachable or missing API).
_ORG_LISTING_FAILED: set = set()
_ORG_LISTING_WARN: set = set()


def _org_scope_of(meta: dict) -> str:
    """The `<accountId>/<region>` authority scope of an org-discovered row."""
    return f"{(meta or {}).get('accountId', '')}/{(meta or {}).get('region', '')}"


def _note_org_listing_failure(account_id: str, region: str, exc: BaseException) -> None:
    kind = _listing_failure_kind(exc)
    if kind == 'missing':
        return
    _ORG_LISTING_FAILED.add(f'{account_id}/{region}')
    if kind == 'failed':
        _ORG_LISTING_WARN.add(f'{account_id}/{region}')


def _listing_failure_kind(exc: BaseException) -> str:
    """Classify a failed listing: 'missing', 'unreachable' or 'failed'.

    'missing'     the operation is not there at all: the client predates it, or the service
                  rejects it as unknown. Fails identically on every run.
    'unreachable' no endpoint answered (EndpointConnectionError). Permanent in a region
                  without the service, but can also be a transient network failure, so it
                  never earns inactivation authority; it is just not worth a warning.
    'failed'      a throttle, a denial, a 5xx, or anything else: a real failure, reported.

    No kind grants authority by itself; authority comes only from a listing that completed.
    """
    # Only the missing-operation AttributeError: a client too old to have the method. Any
    # other AttributeError is a bug in this code and must stay a reported failure.
    if isinstance(exc, AttributeError) and "has no attribute 'list_" in str(exc):
        return 'missing'
    if type(exc).__name__ == 'UnknownServiceError':
        return 'missing'
    code = (getattr(exc, 'response', None) or {}).get('Error', {}).get('Code', '')
    if code in ('UnknownOperationException', 'InvalidAction'):
        return 'missing'
    if type(exc).__name__ == 'EndpointConnectionError':
        return 'unreachable'
    return 'failed'


def _surface_unavailable(exc: BaseException) -> bool:
    """True when a failed listing is not worth a warning: a missing operation or an
    unreachable endpoint. These recur on every run, so warning would mark the connector
    'partial' forever. The surface still gets no inactivation authority for the run."""
    return _listing_failure_kind(exc) != 'failed'

# Real cross-account org discovery, on by default (CDK enableOrgDiscovery). The aws-org
# connector enumerates the AWS Organization (organizations:ListAccounts, callable only from
# the management or a delegated-admin account), assumes ORG_DISCOVERY_ROLE_NAME in each
# member account, and lists Bedrock Agents plus AgentCore runtimes per region. Anywhere else
# ListAccounts fails and the connector returns [] with a warning surfaced to the UI, rather
# than falling back to simulated data.
ORG_DISCOVERY_ENABLED = os.environ.get('ORG_DISCOVERY_ENABLED', 'true') == 'true'
# Role assumed in each member account: the read-only role from
# cdk/member-role/flowamp-org-discovery-role.json, deployed by StackSet. Discovery needs only
# three List calls, so it must not run as AWSControlTowerExecution: Control Tower creates that
# role with AdministratorAccess, which would give a request any signed-in user can trigger admin
# rights in every member account. An admin role is still usable by setting this explicitly.
ORG_DISCOVERY_ROLE_NAME = os.environ.get('ORG_DISCOVERY_ROLE_NAME', 'FlowAMPOrgDiscoveryRole')
# Cognito group allowed to change connectors and trigger a cross-account sync. Everyone signed
# in can still read. Set by the CDK stack.
ADMIN_GROUP_NAME = os.environ.get('ADMIN_GROUP_NAME', 'flowamp-admins')


def _caller_claims(event):
    return ((event.get('requestContext') or {}).get('authorizer') or {}).get('claims') or {}


def _caller_groups(event):
    """Cognito groups of the caller, from the API Gateway user pool authorizer's claims.

    A REST API Cognito authorizer flattens claims to strings, so a multi-valued claim can arrive
    as a list, as 'a,b', or as '[a, b]' depending on the integration; all three are accepted.
    """
    claims = _caller_claims(event)
    raw = claims.get('cognito:groups')
    if isinstance(raw, list):
        return {str(g).strip() for g in raw if str(g).strip()}
    if isinstance(raw, str):
        return {g.strip() for g in raw.strip('[]').replace(',', ' ').split() if g.strip()}
    return set()


def _is_admin(event):
    return ADMIN_GROUP_NAME in _caller_groups(event)


def _forbidden(headers):
    return {'statusCode': 403, 'headers': headers, 'body': json.dumps({
        'error': f'Only members of the {ADMIN_GROUP_NAME} group can do this.'})}
# Regions to scan per member account (comma-separated). Bedrock Agents is regional, so an
# explicit list is scanned rather than every region. Defaults to this Lambda's region.
ORG_DISCOVERY_REGIONS = [
    r.strip() for r in os.environ.get(
        'ORG_DISCOVERY_REGIONS', os.environ.get('AWS_REGION', 'us-east-1')
    ).split(',') if r.strip()
]

# ── Enforcement write access (E3) ──
# Off by default: applying the gate writes Cedar policies and attaches policy engines to gateways,
# FlowAMP's first writes into the infrastructure it governs. Enabled with -c enableEnforcementWrite=true.
ENFORCEMENT_WRITE_ENABLED = os.environ.get('ENFORCEMENT_WRITE_ENABLED', 'false') == 'true'

# ── AWS Agent Registry source ──
# `hybrid` (default): scripted discovery finds agents, the registry connector records where each
# is listed. `scan`: the registry connector is off and no registry API is called.
DISCOVERY_MODE = os.environ.get('DISCOVERY_MODE', 'hybrid')
# Registries to start with, from `-c agentRegistryArns=`. Used only until an operator saves a
# registry list in the UI; after that the stored list is the only source.
SEED_REGISTRY_ARNS = [a.strip() for a in os.environ.get('SEED_REGISTRY_ARNS', '').split(',')
                      if a.strip()]
# Where to look for registries to suggest (and to auto-add on first run when nothing is seeded):
# this Region plus the org discovery Regions, since a registry is regional.
REGISTRY_SUGGEST_REGIONS = list(dict.fromkeys(
    [os.environ.get('AWS_REGION', 'us-east-1')] + ORG_DISCOVERY_REGIONS))

def _now() -> str:
    """The current UTC instant, computed per call.

    Deliberately a function, not a module-level constant. Lambda reuses a warm container
    across invocations, so a constant evaluated at import time is the COLD START instant:
    every `lastSyncedAt` / `updatedAt` / `syncedAt` this handler wrote reported when the
    container booted rather than when the sync ran. That is most visible on
    POST /discovery/sync, which self-invokes into the same container seconds later and is
    reused across UI clicks, so a freshly triggered sync could report hours of age.

    The `...Z` form matches discovery-scanner and discovery-scan-invoker, which write
    `lastSyncAt` on the SAME platform sentinel row. `datetime.isoformat()` emits
    `+00:00` with microseconds, so mixing the two made any string comparison or sort
    across the three writers wrong. Second precision also means two calls within one
    record produce an identical value.
    """
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

# Per-run, per-connector warnings surfaced to the UI, e.g. accounts that could not be assumed
# during org discovery. Reset at the start of each connector run so the results dict can carry
# them back through POST /discovery/sync to the browser.
_CONNECTOR_WARNINGS: list = []


# Invented usage fields: demo_metrics writes them, nothing real does (per-agent spend lives in
# COST# rows from Cost Explorer). upsert_agent strips them from real agents' rows.
DEMO_METRIC_FIELDS = ('requests', 'errors', 'avgResponseMs', 'utilization', 'monthlyCost', 'costPerInvocation')


def demo_metrics(seed_key: str) -> dict:
    """Illustrative operational metrics, for sample-data deploys only.

    Returns {} unless the stack was deployed with seedSampleData: these numbers are derived from a
    hash of the agent id, not measured, and every connector merges them into the agent's row, so on
    a real deploy they would show invented requests and monthly cost for real agents as if they were
    facts. RAI score fields stay 0: the rai-scorer owns those.
    """
    if not SEED_SAMPLE_DATA:
        return {}
    import hashlib
    h = int(hashlib.sha256(seed_key.encode()).hexdigest(), 16)
    requests = 800 + h % 9000
    errors = h % 25
    return {
        'requests': requests,
        'errors': errors,
        'avgResponseMs': 40 + h % 260,
        'utilization': 45 + h % 50,
        'monthlyCost': 120 + h % 700,
        'costPerInvocation': round(0.0001 + (h % 20) / 10000.0, 4),
    }

# Fields the discovery pipeline may fill in but a human can lock. If any is empty
# and not human-verified, the record is classified 'enrich'; otherwise 'refresh'.
# Not `category`: it is a business classification owned by operators and edited by hand like
# `owner`, so no real connector sets it and a row without one is
# Uncategorized. Matches _ENRICHMENT_FIELDS in discovery-scanner/main.py.
ENRICHMENT_FIELDS = ('capabilities', 'riskTier', 'suggestedOwner')
# Never overwritten on an existing row by a discovery sync (carried forward from
# the stored record). 'status' is human/lifecycle-owned; 'discoveredAt' is the
# first-seen timestamp; 'agentId' is the key.
IMMUTABLE_FIELDS = frozenset({'agentId', 'discoveredAt', 'status'})

# ── Helpers ──

def _clean_native_id(name: str, fallback_id: str) -> str:
    """Return the agentId to use for a discovered native agent.

    Mirrors the AgentCore discovery-scanner's `_clean_agent_id`: prefer the operator-defined
    name when it is a clean identifier (no ':' or '/'), else the raw platform id. The name
    keeps the key stable across runtime redeploys, keeps /agents/{agentId}/... URLs free of
    reserved characters, and makes this Lambda and the scanner converge on one key for an
    agent instead of double-writing it.
    """
    if name and ':' not in name and '/' not in name:
        return name
    return fallback_id


def decimal_default(obj):
    if isinstance(obj, Decimal):
        return float(obj)
    raise TypeError


# ── Connector configuration (DynamoDB) + credentials (Secrets Manager) ──
#
# The split is required: non-secret settings live on the platform sentinel row so the UI can
# read them back, while the client secret lives
# only in Secrets Manager. Nothing writes the secret into DynamoDB, and no read path returns it.

def _connector_secret_name(platform: str) -> str:
    return f"{CONNECTOR_SECRET_PREFIX}/{platform}"


def load_connector_config(platform: str) -> dict:
    """Return the stored config for a connector, or {} when never configured."""
    try:
        item = table.get_item(
            Key={'agentId': PLATFORM_SENTINEL_PK, 'sk': f'PLATFORM#{platform}'},
        ).get('Item') or {}
        return item
    except Exception as e:
        logger.error(f"Unable to read connector config for {platform}: {e}")
        return {}


def save_connector_config(platform: str, body: dict) -> dict:
    """Upsert a connector's config, writing the secret to Secrets Manager.

    Returns the stored (redacted) config. The incoming clientSecret is optional on
    update: omitting it keeps the existing secret, so an operator can edit the endpoint
    without re-entering credentials.
    """
    secret_value = body.get('clientSecret') or ''
    secret_arn = ''
    if secret_value:
        secret_arn = _put_connector_secret(platform, secret_value)
    else:
        secret_arn = (load_connector_config(platform) or {}).get('secretArn', '')

    # Tenant and client only: the endpoint, accounts and projects are discovered from Azure at
    # sweep time, so nothing stored here can drift or be mistyped into re-keying a fleet.
    item = {
        'agentId': PLATFORM_SENTINEL_PK,
        'sk': f'PLATFORM#{platform}',
        'platformId': platform,
        'name': body.get('name') or 'Microsoft Foundry',
        'enabled': bool(body.get('enabled', True)),
        'tenantId': body.get('tenantId') or '',
        'clientId': body.get('clientId') or '',
        'secretArn': secret_arn,
        'updatedAt': _now(),
    }
    table.put_item(Item=item)
    return redact_connector_config(item)


def delete_connector_config(platform: str) -> None:
    """Remove a connector's config row and its secret. Best-effort on the secret."""
    table.delete_item(Key={'agentId': PLATFORM_SENTINEL_PK, 'sk': f'PLATFORM#{platform}'})
    try:
        secrets.delete_secret(
            SecretId=_connector_secret_name(platform),
            ForceDeleteWithoutRecovery=True,
        )
    except Exception as e:
        # A missing secret is not an error: the config may never have had one.
        logger.info(f"Connector secret delete skipped for {platform}: {type(e).__name__}")


def redact_connector_config(item: dict) -> dict:
    """Project a config row for the API. Never returns the secret, only whether a
    credential exists, so the UI can show 'configured' without reading it."""
    return {
        'platform': item.get('platformId') or item.get('sk', '').replace('PLATFORM#', ''),
        'name': item.get('name', ''),
        'enabled': bool(item.get('enabled', False)),
        'tenantId': item.get('tenantId', ''),
        'clientId': item.get('clientId', ''),
        'credentialSet': bool(item.get('secretArn')),
        # Whether this connector takes operator-supplied configuration at all, so the UI does
        # not offer Edit/Remove on connectors configured by CDK flags.
        'configurable': (item.get('platformId') or '') in CONFIGURABLE_CONNECTORS
                        or (item.get('platformId') or '') == registry_source.PLATFORM,
        # AWS Agent Registry only: the registries FlowAMP reads (ARN + enabled). Nothing secret.
        'registries': _decimals_to_native(item.get('registries') or []),
        'discoveryMode': DISCOVERY_MODE if (item.get('platformId') or '') == registry_source.PLATFORM else '',
        'updatedAt': item.get('updatedAt', ''),
        'lastSyncAt': item.get('lastSyncAt', ''),
        'lastSyncStatus': item.get('lastSyncStatus', ''),
        'lastError': item.get('lastError', ''),
        # Coverage, so the UI can answer "what did the last sweep see?" and not only
        # "did it error?".
        'lastSyncSummary': item.get('lastSyncSummary', ''),
        # Per-connector telemetry the UI renders generically when the tile is clicked (org
        # id, accounts scanned, projects swept, ...). Written by _record_sync_outcome and
        # must contain nothing secret, since this projection is the public read path.
        'details': _decimals_to_native(item.get('details') or {}),
    }


def _decimals_to_native(obj):
    """DynamoDB returns every number as Decimal, which json.dumps cannot serialize.

    Converts rather than relying on the `decimal_default` encoder, because a couple of API
    paths call json.dumps without it.
    """
    if isinstance(obj, Decimal):
        return int(obj) if obj == obj.to_integral_value() else float(obj)
    if isinstance(obj, dict):
        return {k: _decimals_to_native(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_decimals_to_native(v) for v in obj]
    return obj


def _put_connector_secret(platform: str, client_secret: str) -> str:
    """Create or rotate the connector's secret. Returns its ARN."""
    name = _connector_secret_name(platform)
    payload = json.dumps({'clientSecret': client_secret})
    try:
        resp = secrets.create_secret(
            Name=name,
            SecretString=payload,
            Description=f'FlowAMP connector credentials for {platform}',
        )
        return resp['ARN']
    except secrets.exceptions.ResourceExistsException:
        resp = secrets.put_secret_value(SecretId=name, SecretString=payload)
        return resp['ARN']


def _read_connector_secret(platform: str) -> str:
    """Read the connector's clientSecret. Returns '' when absent."""
    try:
        raw = secrets.get_secret_value(SecretId=_connector_secret_name(platform))
        return (json.loads(raw['SecretString']) or {}).get('clientSecret', '')
    except Exception as e:
        logger.error(f"Unable to read connector secret for {platform}: {type(e).__name__}")
        return ''


_LAST_SYNC_OUTCOME: dict = {}

# Discovery events on the Activity page (GET /events lists every EVENT# row). Same row shape and
# 90-day TTL as data-handler's write_event, which cannot be imported from here.
DISCOVERY_EVENT_TTL_DAYS = 90
DISCOVERY_ACTOR = 'discovery'
_RUN_SEVERITY = {'ok': 'info', 'partial': 'warning', 'error': 'error'}


def _write_discovery_event(agent_id: str, event_type: str, payload: dict,
                           severity: str = 'info') -> None:
    """Append one EVENT# row. Never raises: an audit row is a record of discovery, and losing
    one must not fail or roll back the discovery it describes. Logged by exception type."""
    try:
        import uuid
        event_id = str(uuid.uuid4())
        ts = _now()
        item = {
            'agentId': agent_id or 'system',
            'sk': f'EVENT#{ts}#{event_id}',
            'eventId': event_id,
            'eventType': event_type,
            'timestamp': ts,
            'payload': payload or {},
            'ttl': int(time.time()) + DISCOVERY_EVENT_TTL_DAYS * 86400,
            'actor': DISCOVERY_ACTOR,
            'severity': severity,
        }
        table.put_item(Item=json.loads(json.dumps(item, default=decimal_default),
                                       parse_float=Decimal))
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"Could not write {event_type} event for {agent_id}: {type(exc).__name__}")


def _lifecycle_event_payload(agent: dict, previous: str, new: str, reason: str) -> dict:
    """Payload of a discovery-written `lifecycle_change` event.

    `lifecycle_change` is reused rather than adding agent_discovered / agent_inactivated: the
    scanner already records both transitions under it, and data-handler uses it for every
    operator transition, so the Activity page keeps one stream of state changes. The
    previousState/newState/entityType/entityId keys match flowamp_tools.log_lifecycle_change;
    name, platform, account and source are what a reader needs to place the agent.
    """
    meta = agent.get('platformMetadata') or {}
    return {
        'entityType': 'agent',
        'entityId': agent.get('agentId', ''),
        'previousState': previous,
        'newState': new,
        'reason': reason,
        'name': agent.get('name', ''),
        'platform': agent.get('platform', ''),
        'account': agent.get('accountId') or meta.get('accountId') or meta.get('accountName') or '',
        'source': meta.get('source') or agent.get('source') or '',
    }


def _record_sync_outcome(platform: str, status: str, error: str = '',
                         summary: str = '', details: dict | None = None) -> None:
    """Stamp the connector row with the result of the last run, so the UI can show why a
    connector is quiet without the operator reading CloudWatch. Written for every connector
    that runs, including those taking no operator configuration (native, aws-org).

    `summary` carries one-line coverage ("14 project(s) synced, 2 unreadable: …"). An error
    string alone cannot answer "did we see everything?", which for a multi-scope sweep is the
    more important question: a sync that read 2 of 50 projects reports no error at all.

    `details` is per-connector telemetry the UI renders generically: a flat map of
    key -> str | int | list[str], so a connector can add a field without a UI change. It must
    contain nothing secret, since GET /discovery/connectors returns it, which is also why
    `secretArn` is the only credential-shaped value ever stored on this row.
    """
    # Kept for run_discovery's `discovery_run` event, so the Activity page shows the same
    # status and summary line as the connector tile.
    _LAST_SYNC_OUTCOME[platform] = {'status': status, 'error': error, 'summary': summary}
    try:
        expr = ('SET lastSyncAt = :t, lastSyncStatus = :s, lastError = :e, '
                'lastSyncSummary = :sum, platformId = :p')
        vals = {
            ':t': _now(), ':s': status, ':e': error[:500], ':sum': summary[:500],
            ':p': platform,
        }
        if details is not None:
            expr += ', details = :d'
            vals[':d'] = _sanitize_details(details)
        table.update_item(
            Key={'agentId': PLATFORM_SENTINEL_PK, 'sk': f'PLATFORM#{platform}'},
            UpdateExpression=expr,
            ExpressionAttributeValues=vals,
        )
    except Exception as e:
        logger.info(f"Could not stamp sync outcome for {platform}: {type(e).__name__}")


def _record_platform_details(platform: str, details: dict) -> None:
    """Refresh a platform tile's `details` map and leave the status fields untouched.

    Needed where this Lambda has something to explain about a platform but is not the thing
    that ran it. Native discovery is owned by the AgentCore discovery-scanner on the default
    deploy path, and the scanner (plus discovery-scan-invoker, for the failures the scanner
    cannot report for itself) writes lastSyncAt/lastSyncStatus/lastError/lastSyncSummary on
    this same row. The 6-hour scheduled sync visits every connector including native, so
    calling _record_sync_outcome here would overwrite that real outcome with 'skipped' within
    hours of every scan, and a failed scan would again be indistinguishable from a quiet one.

    Same swallow-and-log contract as _record_sync_outcome: losing an explanatory tile must
    never fail a discovery run.
    """
    try:
        table.update_item(
            Key={'agentId': PLATFORM_SENTINEL_PK, 'sk': f'PLATFORM#{platform}'},
            UpdateExpression='SET details = :d, platformId = :p',
            ExpressionAttributeValues={
                ':d': _sanitize_details(details or {}),
                ':p': platform,
            },
        )
    except Exception as e:
        logger.info(f"Could not stamp platform details for {platform}: {type(e).__name__}")


def _sanitize_details(details: dict) -> dict:
    """Coerce a details map into what DynamoDB stores and the UI can render generically.

    Keeps str / int / bool and lists of strings, stringifies anything else, drops empties.
    Lists are capped so a badly-scoped estate cannot bloat the row or the API response; the
    count lives in its own key, so truncating the list loses nothing.
    """
    clean: dict = {}
    for key, value in (details or {}).items():
        if value is None or value == '' or value == []:
            continue
        if isinstance(value, bool) or isinstance(value, int):
            clean[key] = value
        elif isinstance(value, (list, tuple, set)) and value and all(isinstance(v, dict) for v in value):
            # A list of flat records (the per-account `coverage` table): kept as maps, not
            # stringified, so the UI can read the fields. Capped by its producer (_COVERAGE_MAX),
            # not the 20-item cap below, which would silently drop accounts from the table.
            clean[key] = [
                {k: (v if isinstance(v, (bool, int)) else
                     [str(x) for x in v][:50] if isinstance(v, (list, tuple, set)) else str(v)[:300])
                 for k, v in rec.items() if v is not None}
                for rec in list(value)[:_COVERAGE_MAX]]
        elif isinstance(value, (list, tuple, set)):
            items = [str(v) for v in value if str(v)]
            if items:
                clean[key] = items[:20]
        else:
            clean[key] = str(value)[:300]
    return clean


# ── Microsoft Entra auth + Foundry HTTP ──

def _entra_token(tenant_id: str, client_id: str, client_secret: str,
                 scope: str = FOUNDRY_SCOPE) -> str:
    """Mint (or reuse) an Entra access token for one Azure audience.

    Client-credentials grant via urllib rather than azure-identity, so this Lambda needs no
    vendored dependencies. `scope` selects the audience: the Foundry data plane (default) or
    ARM. Tokens are cached per (tenant, client, scope); the scope must be part of the key, or
    an ARM token gets handed to a data-plane call and fails as a 401.
    """
    cache_key = (tenant_id, client_id, scope)
    cached = _token_cache.get(cache_key)
    if cached and cached[1] > time.time():
        return cached[0]

    body = urllib.parse.urlencode({
        'grant_type': 'client_credentials',
        'client_id': client_id,
        'client_secret': client_secret,
        'scope': scope,
    }).encode()
    req = urllib.request.Request(
        ENTRA_TOKEN_URL.format(tenant=urllib.parse.quote(tenant_id, safe='')),
        data=body,
        headers={'Content-Type': 'application/x-www-form-urlencoded'},
        method='POST',
    )
    try:
        with urllib.request.urlopen(req, timeout=_HTTP_TIMEOUT) as resp:
            payload = json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        # Entra's JSON body names the cause (bad secret, wrong tenant, expired secret), which
        # is more useful than a bare 401 for the most common setup failure. The secret itself
        # is never echoed.
        detail = ''
        try:
            detail = (json.loads(e.read().decode()) or {}).get('error_description', '')[:200]
        except Exception:
            detail = f'HTTP {e.code}'
        raise RuntimeError(f'Entra token request failed: {detail}') from None

    token = payload.get('access_token') or ''
    if not token:
        raise RuntimeError('Entra token response contained no access_token')
    # Refresh a minute early so a long connector run cannot expire mid-pagination.
    _token_cache[cache_key] = (token, time.time() + int(payload.get('expires_in', 3600)) - 60)
    return token


class AzureDenied(RuntimeError):
    """Azure authenticated the caller but refused the operation (401/403).

    A distinct type because a denial is neither a failure to retry nor an empty result to act
    on: it means "unknown". Callers sweeping many scopes catch it to mark one scope `denied`
    and continue, so a denied scope is never mistaken for an empty one, which would inactivate
    its agents.
    """


class AzureThrottled(RuntimeError):
    """Azure throttled or errored past the retries. Also 'unknown', not 'empty'."""


def _azure_get(base: str, path: str, token: str, params: dict | None = None,
               api_version: str = FOUNDRY_API_VERSION) -> dict:
    """GET an Azure JSON endpoint (ARM or the Foundry data plane) and decode it.

    One helper for both planes so they share a retry policy and error taxonomy: the sweep must
    treat a denial identically whether it came from ARM enumeration or a data-plane read.
    Retries 429 and 5xx with backoff; 401/403 is not retried, because a missing role assignment
    is not a transient condition.
    """
    query = dict(params or {})
    query['api-version'] = api_version
    url = f"{base.rstrip('/')}/{path.lstrip('/')}?{urllib.parse.urlencode(query)}"
    req = urllib.request.Request(url, headers={'Authorization': f'Bearer {token}'})

    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=_HTTP_TIMEOUT) as resp:
                return json.loads(resp.read().decode() or '{}')
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise AzureDenied(
                    f'Azure returned {e.code}: authenticated but not authorized. Assign the '
                    f'app registration a Foundry role that can list agents (allow up to '
                    f'~30 minutes for it to take effect).'
                ) from None
            if e.code == 429 or e.code >= 500:
                if attempt < 3:
                    time.sleep(2 ** attempt)
                    continue
                raise AzureThrottled(f'Azure request failed after retries: HTTP {e.code}') from None
            raise RuntimeError(f'Azure request failed: HTTP {e.code}') from None
        except urllib.error.URLError as e:
            if attempt < 3:
                time.sleep(2 ** attempt)
                continue
            raise AzureThrottled(f'Azure unreachable: {e.reason}') from None
    raise AzureThrottled('Azure request failed after retries')


def _foundry_get(endpoint: str, path: str, token: str, params: dict | None = None) -> dict:
    """GET a Foundry data-plane path. Thin wrapper over _azure_get for readability."""
    return _azure_get(endpoint, path, token, params, api_version=FOUNDRY_API_VERSION)


def _arm_get(resource_path: str, token: str, api_version: str,
             params: dict | None = None) -> dict:
    """GET an Azure Resource Manager path (resource IDs start with '/subscriptions/...')."""
    return _azure_get(ARM_BASE, resource_path, token, params, api_version=api_version)


_NON_KEY_CHARS = re.compile(r'[^A-Za-z0-9._-]+')


def _arm_list_subscriptions(arm_token: str) -> list:
    """Subscriptions the service principal can see. [] if it can see none.

    Inherent blind spot: a subscription the principal cannot enumerate does not appear here and
    nothing reveals that it exists, so this is "what is visible", not "what exists". Coverage
    is bounded by Azure role assignments made outside FlowAMP.
    """
    payload = _arm_get('/subscriptions', arm_token, ARM_SUBSCRIPTIONS_API_VERSION)
    return [
        {'id': s.get('subscriptionId', ''), 'name': s.get('displayName', '')}
        for s in (payload.get('value') or [])
        if s.get('subscriptionId') and str(s.get('state', '')).lower() != 'disabled'
    ]


def _arm_list_foundry_accounts(arm_token: str, subscription_id: str,
                               subscription_name: str = '') -> list:
    """Foundry accounts in one subscription, with the data-plane base URL each advertises.

    Filtered to kind=AIServices: the same subscription commonly holds Speech, Vision or OpenAI
    Cognitive Services accounts, none of which host agents. Each account publishes its own
    Foundry endpoint under properties.endpoints['AI Foundry API'], so the operator never pastes
    a URL and a renamed resource cannot silently break discovery.
    """
    payload = _arm_get(
        f'/subscriptions/{subscription_id}/providers/Microsoft.CognitiveServices/accounts',
        arm_token, ARM_COGNITIVE_API_VERSION,
    )
    accounts = []
    for acct in payload.get('value') or []:
        if str(acct.get('kind', '')) != FOUNDRY_ACCOUNT_KIND:
            continue
        endpoints = (acct.get('properties') or {}).get('endpoints') or {}
        base = endpoints.get(FOUNDRY_ENDPOINT_KEY) or ''
        if not base:
            # An AIServices account without a Foundry endpoint hosts no agents API. Skipped
            # rather than guessing a URL from the resource name.
            continue
        accounts.append({
            'id': acct.get('id', ''),
            'name': acct.get('name', ''),
            'endpointBase': base.rstrip('/'),
            'subscriptionId': subscription_id,
            # Carried through so an agent row can show "<id> - <name>", as the registry does
            # for an AWS account. The subscription is the AWS-account analogue (billing and
            # isolation boundary); a Foundry project is a sub-scope of it.
            'subscriptionName': subscription_name,
        })
    return accounts


def _arm_list_projects(arm_token: str, account: dict) -> list:
    """Project names in one Foundry account.

    ARM returns each project's `name` as '<account>/<project>', so only the child segment is
    taken; passing the compound form to the data plane returns 404.
    """
    payload = _arm_get(f"{account['id']}/projects", arm_token, ARM_COGNITIVE_API_VERSION)
    names = []
    for proj in payload.get('value') or []:
        raw = str(proj.get('name') or '')
        names.append(raw.split('/')[-1] if '/' in raw else raw)
    return [n for n in names if n]


def _foundry_project_key(account_name: str, project: str) -> str:
    """Stable identifier for one project within the sweep: '<account>/<project>'.

    Stored on every agent row as platformMetadata.projectKey and used to scope inactivation, so
    it must be derived the same way on the discovery and the inactivation side.
    """
    return f'{account_name}/{project}'


def _foundry_agent_key(agent_name: str, agent_id: str, project_key: str) -> str:
    """Build the AgentTable partition key for a Foundry agent: `<name>-<scope hash>`.

    The bare agent name is not usable as a key: Foundry enforces name uniqueness only within a
    project, and the normal enterprise topology is a project per environment, so one logical
    agent in dev, staging and prod is expected and a bare-name key would leave two of the three
    ungoverned. The key therefore carries a 6-hex-character digest of `project_key`
    (`<account>/<project>`), which is unique per scope, deterministic whatever order ARM returns
    subscriptions/accounts/projects in, and bounded at name + 7 characters so it stays readable
    in `/agents/{agentId}/lifecycle` URLs (agentId is a path parameter, hence the
    [A-Za-z0-9._-] sanitization). The full scope is not lost: it is stored in platformMetadata
    and shown on the detail page, and the Agent column still displays the bare `name`.

    Account names are globally unique in Azure (they form the endpoint's DNS label), so
    `<account>/<project>` needs no tenant or subscription component. sha256 is a stable
    non-cryptographic digest here; nothing security-relevant depends on it. Renaming a Foundry
    account or project changes the digest and re-keys its agents, which is inherent to putting
    scope in the key.
    """
    clean = _NON_KEY_CHARS.sub('-', agent_name or agent_id).strip('-')[:180]
    digest = hashlib.sha256((project_key or '').encode()).hexdigest()[:6]
    return f'{clean}-{digest}'

def classify_record(agent, existing):
    """Decide what to do with a discovered agent: add / enrich / refresh.

    Keyed on the platform's agentId (no ARN cleaning needed):
      - 'add':     no existing INFO row
      - 'enrich':  exists but at least one of displayName/ENRICHMENT_FIELDS is empty on
                   both the incoming and stored record, and is not locked
      - 'refresh': exists and fully populated; only bump lastSyncedAt
    Returns (action, missing_fields).
    """
    existing = existing or {}
    verified = list(existing.get('humanVerifiedFields') or [])
    if not existing:
        return 'add', []
    missing = [
        f for f in ('displayName', *ENRICHMENT_FIELDS)
        if not (agent.get(f) or existing.get(f)) and f not in verified
    ]
    return ('enrich' if missing else 'refresh'), missing

def _is_absent(value) -> bool:
    """None, '' and empty containers carry no information; 0 and False do."""
    return value is None or value == '' or (isinstance(value, (list, dict, set)) and not value)


# Manual records that name a platform ARN, read once per discovery run (run_discovery resets it),
# so a newly discovered agent can adopt the record a human registered for it.
_MANUAL_INDEX = None


def _manual_record_for(agent: dict):
    global _MANUAL_INDEX
    try:
        from flowamp_status import adopt
    except ImportError:  # pragma: no cover - only outside a built bundle
        return None, None
    if _MANUAL_INDEX is None:
        try:
            _MANUAL_INDEX = adopt.load_index(table)
        except Exception as e:  # noqa: BLE001
            logger.warning(f'manual records unreadable, none adopted this run: {type(e).__name__}')
            _MANUAL_INDEX = {}
    m = adopt.find_manual(_MANUAL_INDEX, agent.get('platformArn'), agent.get('backingRuntimeArn'))
    return (m, adopt) if m and m.get('agentId') != agent.get('agentId') else (None, None)


def upsert_agent(agent: dict):
    """Write a normalized agent record, classifying add/enrich/refresh.

    Preserves RAI scores, immutable fields and any human-verified fields, so a discovery
    sync never overwrites operator decisions.
    """
    # Agent rows are the canonical "INFO" row for their agentId. The table is keyed
    # agentId + sk; cost and event rows live under other sk values.
    agent['sk'] = 'INFO'
    existing = table.get_item(Key={'agentId': agent['agentId'], 'sk': 'INFO'}).get('Item', {})
    # Keep RAI scores from previous runs; discovery does not own them.
    for k in ('score', 'fairness', 'transparency', 'accountability', 'ethics'):
        if k not in agent or agent[k] == 0:
            agent[k] = existing.get(k, 0)

    action, _missing = classify_record(agent, existing)
    verified = list(existing.get('humanVerifiedFields') or [])
    agent['lastSyncedAt'] = _now()

    if action == 'add':
        # AgentRecord uses 'discovered' for a newly-found agent; the UI badge set is
        # active/warning/error/inactive/discovered.
        agent['status'] = agent.get('status') or 'discovered'
        agent['discoveredAt'] = _now()
        agent['aiInferred'] = False
        agent['humanVerifiedFields'] = []
        # A human registered this agent by hand with its platform ARN: take over that record's
        # fields and decision, then remove it, so the catalog holds one row (flowamp_status.adopt).
        manual, adopt = _manual_record_for(agent)
        if manual:
            agent.update(adopt.adopted_fields(manual))
    else:
        manual = None
        # enrich / refresh: MERGE onto the stored row rather than replace it. put_item writes
        # the whole item, so writing only what the connector produced would drop every
        # field it does not know about (costCenter, businessUnit, tags, escalationGroup,
        # complianceSummary, raiScoreStatus, invocable, ...), and the connectors' `owner: ''`
        # would wipe a human-assigned owner. Three rules:
        #   - start from the stored row, so anything the connector does not send survives;
        #   - a human-verified field is never overwritten;
        #   - an EMPTY incoming value never blanks a stored non-empty one. 0 and False are
        #     values, not absences, so a real invocable=False still lands. This also
        #     protects owners that were set without a lock.
        merged = dict(existing)
        for f, value in agent.items():
            if f in verified:
                continue
            if _is_absent(value) and not _is_absent(existing.get(f)):
                continue
            merged[f] = value
        agent = merged
        for f in IMMUTABLE_FIELDS:
            if f in existing:
                agent[f] = existing[f]
        agent['humanVerifiedFields'] = existing.get('humanVerifiedFields', [])
        agent['aiInferred'] = existing.get('aiInferred', False)
        agent['lastSyncedAt'] = _now()

    # Invented usage numbers belong only to seeded demo agents, so a stored row that carries any
    # is stripped here as well as never written (put_item rewrites the whole item).
    if not SEED_SAMPLE_DATA:
        for f in DEMO_METRIC_FIELDS:
            agent.pop(f, None)
    # Convert floats to Decimal for DynamoDB
    agent = json.loads(json.dumps(agent, default=decimal_default), parse_float=Decimal)
    table.put_item(Item=agent)
    if manual:
        try:
            adopt.retire_manual(table, manual, agent['agentId'])
            _MANUAL_INDEX.pop(str(manual.get('platformArn') or ''), None)
        except Exception as e:  # noqa: BLE001
            # The discovered row already carries the fields; the manual row is retried next run.
            logger.warning(f"manual record {manual['agentId']} not retired: {type(e).__name__}")
    # 'add' | 'enrich' | 'refresh', so run_discovery can record newly discovered agents.
    return action


# ═══════════════════════════════════════════════════════════════
# Microsoft Foundry (Agent Service) connector - real API
# ═══════════════════════════════════════════════════════════════
#
# Two agent kinds are persisted and therefore discoverable:
#   prompt  - declarative (model + instructions + tools); Foundry runs the agent loop
#   hosted  - the customer's own container or zip, run by Foundry
#
# Not discoverable: an ephemeral agent built per-call through the Responses API persists no
# Foundry resource, so no API can enumerate it. An inherent platform blind spot, documented in
# the README.


def _foundry_latest_version(agent: dict) -> dict:
    """Return the agent's latest version object, or {}.

    `versions` is a dict, not a version string: `{"latest": {...}}`, where the nested object
    carries `version`, `description`, `definition` (kind + model + instructions),
    `instance_identity` and timestamps. Almost everything worth recording lives there rather
    than on the agent, whose only fields are id / name / state / configuration_state / versions.
    """
    versions = agent.get('versions') or {}
    if not isinstance(versions, dict):
        return {}
    latest = versions.get('latest') or versions.get('latestVersion') or {}
    return latest if isinstance(latest, dict) else {}


def _foundry_agent_identity(version: dict) -> str:
    """The agent's own Entra identity principal, recorded as platform metadata. Lives on the
    version, not the agent, hence the argument.

    Not used as `owner`: this is the identity the agent authenticates as, not the team
    accountable for it, and a bare GUID in the Owner column would read as accountability
    information while being the agent identifying itself. Resolving it to a display name would
    need Microsoft Graph (Directory.Read.All), a second token scope and separate admin consent,
    so it is stored as-is for a reviewer to look up.
    """
    for key in ('instance_identity', 'instanceIdentity', 'blueprint'):
        identity = version.get(key) or {}
        if isinstance(identity, dict):
            for field in ('principal_id', 'principalId', 'client_id', 'clientId', 'name'):
                if identity.get(field):
                    return str(identity[field])
    return ''


def _foundry_list_agents(endpoint: str, token: str, kind: str) -> list:
    """Page the Foundry agents collection for one kind. Returns raw agent dicts.

    Cursor pagination: the collection returns `data` plus `has_more`/`last_id`, so paging walks
    forward with `after`. `nextLink` is honoured too, since both shapes appear across Foundry API
    revisions and handling only one would silently truncate a fleet at the first page.
    """
    collected: list = []
    after = None
    for _ in range(50):  # hard stop: 50 pages is far beyond any real fleet
        params = {'kind': kind, 'limit': 100}
        if after:
            params['after'] = after
        payload = _foundry_get(endpoint, 'agents', token, params)
        page = payload.get('data') or payload.get('value') or []
        collected.extend(page)
        if not payload.get('has_more') and not payload.get('nextLink'):
            break
        after = payload.get('last_id') or (page[-1].get('id') if page else None)
        if not after:
            break
    return collected


def _normalize_foundry_agent(src: dict, kind: str, runtime_label: str,
                             account: dict, project: str) -> dict | None:
    """Map one raw Foundry agent onto the AgentRecord shape the catalog stores.

    Emits no metrics: Azure exposes token and request counts per model deployment, not per
    agent, so there is no accurate per-agent `requests`, `errors` or `monthlyCost`. Absent
    is correct here; zero would be a claim.
    """
    agent_id = str(src.get('id') or '')
    agent_name = str(src.get('name') or agent_id)
    if not (agent_id or agent_name):
        return None

    version = _foundry_latest_version(src)
    definition = version.get('definition') or {}
    metadata = version.get('metadata') or {}
    # Foundry's operational state, not the version's `status`: that describes the version's own
    # lifecycle and reads 'active' even for a disabled endpoint, so it would report a disabled
    # agent as live.
    state = str(src.get('state') or '').lower()
    account_name = account.get('name', '')
    project_key = _foundry_project_key(account_name, project)

    # Platform run state. `state` is the operational switch and drives the bucket, but a version
    # that is not `active` outranks it: an agent Foundry reports as enabled whose latest version
    # failed to deploy cannot serve traffic. Hosted agents contribute no session state, because
    # the sandbox lifecycle is Active/Idle/Resumed per session with a 15-minute default idle
    # timeout, so a 6-hourly sample would read 'idle' for a busy agent and flap.
    version_status = str(version.get('status') or '').lower()
    if version_status and version_status != 'active':
        status_bucket = PLATFORM_STATUS_FAILED
        status_raw = f'{state}/{version_status}'
    else:
        status_bucket = None
        status_raw = state

    return {
        'agentId': _foundry_agent_key(agent_name, agent_id, project_key),
        'name': agent_name,
        'platform': 'microsoft',
        'platformAgentId': agent_id,
        # No AWS ARN exists for a Foundry agent, so this is the cross-platform equivalent: the
        # agent's own data-plane URL, `<endpoint>/api/projects/<project>/agents/<name>`, which is
        # where Foundry's per-agent GET lives. Chosen over the alternatives because it is:
        #   - unique: Foundry enforces agent-name uniqueness per project, and the endpoint's
        #     host is the account name, globally unique as a DNS label;
        #   - stable: a resource-group or subscription move changes the ARM resource id but not
        #     the endpoint, and nothing here depends on ARM's listing order;
        #   - resolvable: it names a real resource rather than a digest like agentId.
        # The name rather than `id`: the per-agent path is keyed by name, and whether `id` always
        # equals it is not established from a live payload. Renaming the account or project
        # changes it, the same limit as agentId.
        'platformResourceId': (
            f"{account.get('endpointBase', '')}/api/projects/{project}/agents/{agent_name}"
            if account.get('endpointBase') and project and agent_name else ''
        ),
        # A field copy off the version, not enrichment. Often empty, in which case the reviewer
        # fills it in.
        'description': version.get('description') or metadata.get('description') or '',
        # No `category`: operators own it (see ENRICHMENT_FIELDS). Omitting the key, rather
        # than sending '', is what lets upsert_agent leave an operator's value untouched.
        'system': 'Microsoft Foundry',
        # Execution surface, shown in the registry's Runtime column. Prompt vs hosted is the
        # Foundry analogue of harness vs runtime on AgentCore.
        'runtime': runtime_label,
        'source': 'external-connector',
        # Every newly discovered agent enters pending-review, including one Foundry reports as
        # `disabled`. The FlowAMP lifecycle is a governance state, not a mirror of the platform's
        # operational state: mapping `disabled` to `inactive` would let an agent skip review. The
        # platform's own state is kept as `state` / `configurationState` in platformMetadata.
        'status': 'pending-review',
        # Foundry's own run state, alongside (not instead of) the governance status above.
        **platform_status_fields(status_raw, status_bucket),
        'score': 0, 'fairness': 0, 'transparency': 0, 'accountability': 0, 'ethics': 0,
        # Left unset: Foundry records no owner and no creator (the API carries only timestamps,
        # and agent CRUD does not reach the Azure Activity Log), so the registry shows
        # "Unassigned" until a reviewer assigns one.
        'owner': '',
        'platformMetadata': {
            'source': 'foundry-agent-service',
            'agentIdentity': _foundry_agent_identity(version),
            'kind': str(definition.get('kind') or kind),
            'state': state,
            # Distinct from `state`: Foundry reports both, and they can disagree.
            'configurationState': str(src.get('configuration_state') or ''),
            'latestVersion': str(version.get('version') or ''),
            # The foundation model behind the agent: governance-relevant on its own, and the only
            # capability metadata this API provides without extra calls.
            'model': str(definition.get('model') or ''),
            'agentGuid': str(version.get('agent_guid') or ''),
            'blueprintId': str(
                (version.get('blueprint_reference') or {}).get('blueprint_id') or ''
            ),
            'digitalWorkerType': str(
                src.get('digitalWorkerType') or src.get('digital_worker_type') or ''
            ),
            # Where this agent lives, so inactivation can be scoped to projects the sweep
            # actually read and the UI can show provenance.
            'subscriptionId': account.get('subscriptionId', ''),
            'subscriptionName': account.get('subscriptionName', ''),
            # Platform-agnostic account identity for the registry's Account column: for Azure the
            # subscription is the AWS-account equivalent. Identical key names across connectors
            # keep the column free of per-platform branching.
            'accountId': account.get('subscriptionId', ''),
            'accountLabel': account.get('subscriptionName', ''),
            # The Foundry resource name, under the same key the org connector uses for an
            # AWS account name.
            'accountName': account_name,
            'projectName': project,
            # What the agentId digest is derived from, so the key and the scope shown on the
            # detail page can never describe different projects.
            'projectKey': project_key,
            'projectEndpoint': f"{account.get('endpointBase', '')}/api/projects/{project}",
        },
    }


def sweep_foundry_tenant(cfg: dict) -> tuple:
    """Walk an Azure tenant and return (agents, coverage).

    subscriptions -> Foundry accounts -> projects -> agents, from one service principal.
    Coverage is `{project_key: 'ok' | 'denied' | 'throttled'}`: a project that could not be read
    is unknown, not empty, so its previously-discovered agents must not be inactivated. Only
    projects marked 'ok' are authoritative about what exists.

    A per-scope denial never raises out of here. A tenant where the principal can read two
    projects out of fifty discovers those two and leaves the rest alone.
    """
    tenant_id = cfg.get('tenantId') or ''
    client_id = cfg.get('clientId') or ''
    client_secret = _read_connector_secret('microsoft')

    coverage: dict = {}
    agents: list = []
    # agentId -> project_key of the row that claimed it. The key carries a digest of the project
    # scope, so a cross-project clash should be impossible; this is defence in depth against a
    # digest collision, or one name appearing twice within a project. Overwriting silently would
    # reassign one agent's COMPLIANCE#/EVENT# history to another.
    claimed: dict = {}

    arm_token = _entra_token(tenant_id, client_id, client_secret, scope=ARM_SCOPE)
    data_token = _entra_token(tenant_id, client_id, client_secret, scope=FOUNDRY_SCOPE)

    try:
        subscriptions = _arm_list_subscriptions(arm_token)
    except AzureDenied:
        _CONNECTOR_WARNINGS.append(
            'Microsoft Foundry: the app registration cannot list subscriptions. Grant it '
            'at least Reader on the subscriptions you want discovered.'
        )
        return [], coverage
    if not subscriptions:
        _CONNECTOR_WARNINGS.append(
            'Microsoft Foundry: no subscriptions are visible to the app registration.'
        )
        return [], coverage

    for sub in subscriptions:
        try:
            accounts = _arm_list_foundry_accounts(arm_token, sub['id'], sub.get('name', ''))
        except (AzureDenied, AzureThrottled) as e:
            _CONNECTOR_WARNINGS.append(
                f"Microsoft Foundry: could not list Foundry accounts in subscription "
                f"{sub.get('name') or sub['id']}: {e}"
            )
            continue

        for account in accounts:
            try:
                projects = _arm_list_projects(arm_token, account)
            except (AzureDenied, AzureThrottled) as e:
                _CONNECTOR_WARNINGS.append(
                    f"Microsoft Foundry: could not list projects in account "
                    f"{account['name']}: {e}"
                )
                continue

            for project in projects:
                key = _foundry_project_key(account['name'], project)
                endpoint = f"{account['endpointBase']}/api/projects/{project}"
                project_agents: list = []
                outcome = 'ok'
                for kind, runtime_label in FOUNDRY_AGENT_KINDS:
                    try:
                        raw = _foundry_list_agents(endpoint, data_token, kind)
                    except AzureDenied:
                        # The whole project is unreadable. Stop trying the other kind: a partial
                        # read of one project is still unknown.
                        outcome = 'denied'
                        break
                    except AzureThrottled:
                        outcome = 'throttled'
                        break
                    for src in raw:
                        record = _normalize_foundry_agent(
                            src, kind, runtime_label, account, project)
                        if record:
                            project_agents.append(record)

                coverage[key] = outcome
                if outcome == 'ok':
                    for record in project_agents:
                        prior = claimed.get(record['agentId'])
                        if prior and prior != key:
                            # Same agent name in two projects: keep the first and report it, since
                            # overwriting moves one agent's history onto another and dropping it
                            # silently hides an agent from governance.
                            _CONNECTOR_WARNINGS.append(
                                f"Microsoft Foundry: agent name '{record['agentId']}' exists in "
                                f"both {prior} and {key}; only the first is registered. Rename "
                                f"one agent, or the two cannot be governed separately."
                            )
                            logger.warning(
                                'Foundry agentId collision %s: %s vs %s',
                                record['agentId'], prior, key)
                            continue
                        claimed[record['agentId']] = key
                        agents.append(record)
                else:
                    # Discard a partial project's agents: upserting some while the project counts
                    # as unknown is a half-truth, and they are re-read on the next clean sweep.
                    logger.warning('Foundry project %s: %s', key, outcome)

    return agents, coverage


def _coverage_summary(coverage: dict) -> str:
    """One-line coverage string for the connector row, e.g.
    '14 projects swept, 2 denied: acct/proj-a, acct/proj-b'.

    From an agent count alone, a sync that read 2 of 50 projects and one that read all 50 both
    look like success.
    """
    ok = sorted(k for k, v in coverage.items() if v == 'ok')
    bad = sorted(k for k, v in coverage.items() if v != 'ok')
    summary = f'{len(ok)} project(s) synced'
    if bad:
        shown = ', '.join(bad[:5]) + (' …' if len(bad) > 5 else '')
        summary += f', {len(bad)} unreadable: {shown}'
    return summary


def discover_microsoft(config: dict) -> list:
    """Discover every Foundry agent an Azure tenant exposes to this service principal.

    Returns [] and records a warning when the connector is unconfigured or disabled, so a
    default deploy stays quiet.
    """
    # First, before any early return: every return below that skips the sweep would
    # otherwise leave the PREVIOUS run's coverage in this warm container, and run_discovery
    # would inactivate against those projects with nothing seen, retiring their agents.
    _FOUNDRY_COVERAGE.clear()
    cfg = config or load_connector_config('microsoft')
    if not cfg or not cfg.get('secretArn'):
        _CONNECTOR_WARNINGS.append(
            'Microsoft Foundry is not configured. Add the connector in Settings to discover agents.'
        )
        return []
    if not cfg.get('enabled', True):
        logger.info('Microsoft Foundry connector is disabled; skipping')
        return []
    if not (cfg.get('tenantId') and cfg.get('clientId')):
        _CONNECTOR_WARNINGS.append(
            'Microsoft Foundry config is incomplete (needs tenant ID and client ID).'
        )
        return []
    if not _read_connector_secret('microsoft'):
        _CONNECTOR_WARNINGS.append(
            'Microsoft Foundry credential is missing from Secrets Manager. Re-enter the client secret.'
        )
        return []

    try:
        agents, coverage = sweep_foundry_tenant(cfg)
    except Exception as e:
        # Sign-in failure, or anything the per-scope handling above did not absorb.
        _CONNECTOR_WARNINGS.append(f'Microsoft Foundry sweep failed: {e}')
        _record_sync_outcome('microsoft', 'error', str(e), '')
        return []

    # Hand the coverage map to run_discovery so inactivation is scoped to the readable projects.
    # Module-level rather than a return value because the CONNECTORS dispatch table types every
    # connector as `config -> list`.
    _FOUNDRY_COVERAGE.clear()
    _FOUNDRY_COVERAGE.update(coverage)

    summary = _coverage_summary(coverage)
    logger.info('Microsoft Foundry: %d agent(s); %s', len(agents), summary)
    # Status must reflect coverage, not just whether an exception surfaced: a per-project denial
    # is recorded in `coverage` without raising a warning, so keying status off warnings alone
    # would report a partial sweep as a clean 'ok'.
    unreadable = [k for k, v in coverage.items() if v != 'ok']
    status = 'partial' if (_CONNECTOR_WARNINGS or unreadable) else 'ok'
    readable = [k for k, v in coverage.items() if v == 'ok']
    _record_sync_outcome(
        'microsoft',
        status,
        _CONNECTOR_WARNINGS[0] if _CONNECTOR_WARNINGS else '',
        summary,
        details={
            'tenantId': cfg.get('tenantId', ''),
            'clientId': cfg.get('clientId', ''),
            # Distinct counts rather than one "projects" number: a single figure cannot express
            # "found 14, read 12".
            'subscriptionsVisible': len({
                (a.get('platformMetadata') or {}).get('subscriptionId', '') for a in agents
            } - {''}) or None,
            'foundryAccounts': len({k.split('/')[0] for k in coverage}) or None,
            'projectsFound': len(coverage),
            'projectsRead': len(readable),
            'projectsUnreadable': len(unreadable),
            'unreadableProjects': unreadable,
            'agentsDiscovered': len(agents),
            'agentKinds': [label for _kind, label in FOUNDRY_AGENT_KINDS],
        },
    )
    return agents


# ═══════════════════════════════════════════════════════════════
# Okta Secure AI connector
# ═══════════════════════════════════════════════════════════════

OKTA_SIMULATED_AGENTS = [
    {"platformAgentId": "okta-identity-governance", "name": "Identity Governance Agent", "category": "Security", "status": "active", "requests": 9800, "errors": 5, "avgResponseMs": 95, "utilization": 92, "monthlyCost": 450, "costPerInvocation": 0.0003, "owner": "IAM Team"},
    {"platformAgentId": "okta-threat-detector", "name": "Agent Threat Detector", "category": "Security", "status": "active", "requests": 22000, "errors": 18, "avgResponseMs": 42, "utilization": 96, "monthlyCost": 680, "costPerInvocation": 0.0001, "owner": "SOC"},
]

def discover_okta(config: dict) -> list:
    """Return the simulated Okta agent list.

    A real implementation would call the Okta Admin API and Secure AI endpoints.
    """
    agents = []
    for src in OKTA_SIMULATED_AGENTS:
        agents.append({
            'agentId': f"okta:{src['platformAgentId']}",
            'name': src['name'],
            'platform': 'okta',
            'platformAgentId': src['platformAgentId'],
            # Demo data only (gated by SEED_SAMPLE_DATA, invented agents): the fixture's category
            # shows a populated registry. Real connectors never set one; operators own it.
            'category': src['category'],
            'system': 'Okta Secure AI',
            # `system` names the platform; `runtime` is the execution surface the UI filters on.
            'runtime': 'External API',
            'source': 'external-connector',
            # As with every connector, a discovered agent enters pending-review whatever the
            # source platform calls it: the fixtures say 'active', which would let a demo agent
            # skip the review gate the real ones go through.
            'status': 'pending-review',
            'platformStatus': src['status'],
            'requests': src['requests'],
            'errors': src['errors'],
            'avgResponseMs': src['avgResponseMs'],
            'utilization': src['utilization'],
            'monthlyCost': src['monthlyCost'],
            'costPerInvocation': src['costPerInvocation'],
            'score': 0, 'fairness': 0, 'transparency': 0, 'accountability': 0, 'ethics': 0,
            'owner': src.get('owner', ''),
            'platformMetadata': {'source': 'okta-secure-ai', 'org': 'contoso.okta.com'},
        })
    return agents


# ═══════════════════════════════════════════════════════════════
# MuleSoft Agent Fabric connector
# ═══════════════════════════════════════════════════════════════

MULESOFT_SIMULATED_AGENTS = [
    {"platformAgentId": "mule-sap-invoice", "name": "SAP Invoice Processor", "category": "Finance", "status": "active", "requests": 7800, "errors": 22, "avgResponseMs": 410, "utilization": 83, "monthlyCost": 1100, "costPerInvocation": 0.0010, "owner": "Finance Ops"},
    {"platformAgentId": "mule-servicenow-ticket", "name": "ServiceNow Ticket Router", "category": "IT Operations", "status": "active", "requests": 11400, "errors": 28, "avgResponseMs": 185, "utilization": 88, "monthlyCost": 760, "costPerInvocation": 0.0004, "owner": "IT Service Mgmt"},
]

def discover_mulesoft(config: dict) -> list:
    """Return the simulated MuleSoft agent list.

    A real implementation would call the MuleSoft Anypoint Platform API.
    """
    agents = []
    for src in MULESOFT_SIMULATED_AGENTS:
        agents.append({
            'agentId': f"mule:{src['platformAgentId']}",
            'name': src['name'],
            'platform': 'mulesoft',
            'platformAgentId': src['platformAgentId'],
            # Demo data only (gated by SEED_SAMPLE_DATA, invented agents): the fixture's category
            # shows a populated registry. Real connectors never set one; operators own it.
            'category': src['category'],
            'system': 'MuleSoft Agent Fabric',
            # `system` names the platform; `runtime` is the execution surface the UI filters on.
            'runtime': 'External API',
            'source': 'external-connector',
            # As with every connector, a discovered agent enters pending-review whatever the
            # source platform calls it: the fixtures say 'active', which would let a demo agent
            # skip the review gate the real ones go through.
            'status': 'pending-review',
            'platformStatus': src['status'],
            'requests': src['requests'],
            'errors': src['errors'],
            'avgResponseMs': src['avgResponseMs'],
            'utilization': src['utilization'],
            'monthlyCost': src['monthlyCost'],
            'costPerInvocation': src['costPerInvocation'],
            'score': 0, 'fairness': 0, 'transparency': 0, 'accountability': 0, 'ethics': 0,
            'owner': src.get('owner', ''),
            'platformMetadata': {'source': 'anypoint-agent-fabric', 'org': 'contoso'},
        })
    return agents


# ═══════════════════════════════════════════════════════════════
# Native AWS connector - Amazon Bedrock Agents + AgentCore runtimes
# ═══════════════════════════════════════════════════════════════

def discover_native(config: dict) -> list:
    """Discover agents running natively in this AWS account: AgentCore harnesses, AgentCore
    runtimes and any Bedrock Agents Classic agents.

    Inactive unless NATIVE_DISCOVERY_ENABLED is true; by default the AgentCore
    discovery-scanner owns native discovery and run_discovery skips this connector.

    Best-effort: a missing API or permission for one source does not abort the others.

    Bedrock Agents Classic is in maintenance mode (CreateAgent is blocked for accounts without
    prior usage), but existing agents keep working and the read APIs stay open to everyone, so a
    customer's Classic fleet still has to be discoverable: this is a governance plane, and it
    reports what exists rather than only what is current.
    """
    agents = []
    # Rebuilt every run: a surface earns inactivation authority only by listing in full now.
    _NATIVE_SURFACES_READ.clear()

    # Bedrock Agents
    try:
        bedrock_agent = boto3.client('bedrock-agent')
        paginator = bedrock_agent.get_paginator('list_agents')
        for page in paginator.paginate():
            for a in page.get('agentSummaries', []):
                agent_id = a['agentId']
                agent_name = a.get('agentName', agent_id)
                agents.append({
                    # The agent name rather than a prefixed id, matching the scanner's keying so
                    # the two discoverers never create duplicate rows for one agent, and keeping
                    # /agents/{agentId}/... URLs free of ':' and '/'.
                    'agentId': _clean_native_id(agent_name, agent_id),
                    'name': agent_name,
                    'platform': 'native',
                    'platformAgentId': agent_id,
                    # The source resource's ARN under the name the scanner uses, so AWS Agent
                    # Registry records (provenance sourceId = that ARN) join exactly.
                    'platformArn': _classic_agent_arn(
                        _caller_partition(), os.environ.get('AWS_REGION', ''),
                        _own_account_id(), agent_id),
                    # No `category`: operator-owned; see ENRICHMENT_FIELDS.
                    'system': 'Amazon Bedrock Agents',
                    # Execution surface, shown in the registry's Runtime column. The connector
                    # must report it or the column renders empty.
                    'runtime': 'Bedrock Agent Classic',
                    # 'pending-review' is a valid entry state in the data-handler lifecycle
                    # machine, so an operator can move the agent on from the UI.
                    'status': 'pending-review',
                    **demo_metrics(agent_id),
                    'score': 0, 'fairness': 0, 'transparency': 0, 'accountability': 0, 'ethics': 0,
                    'owner': '',
                    'platformMetadata': {
                        'source': 'bedrock-agents',
                        'agentStatus': a.get('agentStatus', ''),
                        'updatedAt': str(a.get('updatedAt', '')),
                    },
                })
        logger.info(f"Native: found {len(agents)} Bedrock Agent(s)")
        _NATIVE_SURFACES_READ.add('bedrock-agents')
    except Exception as e:
        logger.error(f"Native Bedrock Agents discovery failed: {e}")
        # No entry in _NATIVE_SURFACES_READ, so run_discovery gives this surface no
        # inactivation authority this run: a failed listing is indistinguishable from an
        # empty one, so logging alone would let one throttle retire every Classic row.
        # The same applies to the two AgentCore passes below; the scanner's equivalent guard
        # is _scan_health in discovery-scanner/main.py. The warning is skipped for an API
        # that is simply not there, which would otherwise read 'partial' on every run.
        if not _surface_unavailable(e):
            _CONNECTOR_WARNINGS.append(
                f'Bedrock Agents (Classic) could not be listed, so no Classic agent was '
                f'inactivated this run: {type(e).__name__}')

    # Bedrock AgentCore harnesses: the managed agent loop (model + prompt + tools declared as
    # configuration) that AgentCore runs for you.
    #
    # Enumerated before runtimes because AgentCore implements a harness as a runtime, so the same
    # logical agent is returned by both ListHarnesses and ListAgentRuntimes. Each harness's
    # backing runtime name is recorded here and skipped in the runtime pass below, or one agent
    # registers twice under two different names.
    harness_runtime_names = set()
    harness_records: list = []
    # Backing-runtime name -> agentRuntimeArn, collected where the runtime pass skips them.
    backing_runtime_arns: dict = {}
    # Tracks whether the harness listing below actually succeeded. An empty
    # `harness_runtime_names` means both "no harnesses exist" and "the call failed", and the
    # runtime pass has to tell those apart or it double-registers every harness.
    harness_listing_ok = True
    try:
        agentcore = boto3.client('bedrock-agentcore-control')
        # Paginate, matching discovery-scanner/main.py: a truncated harness listing leaves
        # `harness_runtime_names` incomplete, and the runtime pass below then registers every
        # missing harness a second time as its own `harness_<name>` backing runtime.
        harness_count = 0
        harness_token = None
        while True:
            kwargs = {} if not harness_token else {'nextToken': harness_token}
            resp = agentcore.list_harnesses(**kwargs)
            for h in resp.get('harnesses', []):
                harness_count += 1
                h_id = h.get('harnessId', h.get('harnessName', ''))
                h_name = h.get('harnessName', h_id)
                # AgentCore names the backing runtime `harness_<harnessName>`.
                harness_runtime_names.add(f"harness_{h_name}")
                # Appended per item, as before, so a later page failing keeps earlier ones;
                # `harness_records` holds the same dicts for the backing-ARN pass below.
                agents.append({
                    'agentId': _clean_native_id(h_name, h_id),
                    'name': h_name,
                    'platform': 'native',
                    'platformAgentId': h_id,
                    # HarnessSummary's ARN field is `arn`, not `harnessArn`.
                    'platformArn': h.get('arn') or h.get('harnessArn', ''),
                    # No `category`: operator-owned; see ENRICHMENT_FIELDS.
                    'system': 'Amazon Bedrock AgentCore',
                    'runtime': 'AgentCore Harness',
                    'status': 'pending-review',
                    **demo_metrics(h_id),
                    'score': 0, 'fairness': 0, 'transparency': 0, 'accountability': 0, 'ethics': 0,
                    'owner': '',
                    'platformMetadata': {
                        'source': 'bedrock-agentcore-harness',
                        'status': h.get('status', ''),
                        'updatedAt': str(h.get('updatedAt', '')),
                    },
                })
                harness_records.append(agents[-1])
            harness_token = resp.get('nextToken')
            if not harness_token:
                break
        logger.info(f"Native: found {harness_count} AgentCore harness(es)")
        _NATIVE_SURFACES_READ.add('bedrock-agentcore-harness')
    except Exception as e:
        # ListHarnesses needs a recent SDK and a region where harnesses are available.
        harness_listing_ok = False
        logger.info(f"Native AgentCore harness discovery skipped: {e}")
        if not _surface_unavailable(e):
            _CONNECTOR_WARNINGS.append(
                f'AgentCore harnesses could not be listed, so no harness was inactivated '
                f'this run: {type(e).__name__}')

    # Bedrock AgentCore runtimes (containerized / direct-code agents), excluding
    # the runtimes that merely back a harness discovered above.
    try:
        agentcore = boto3.client('bedrock-agentcore-control')
        # Paginate: ListAgentRuntimes defaults to 10 per page (max 100), so one call silently
        # drops the rest of the fleet.
        skipped = 0
        # Skipped only on the `harness_` prefix guess, with ListHarnesses down. Any of them
        # could be a customer runtime genuinely named that way, so a non-zero count takes
        # inactivation authority away from the runtime surface for this run.
        prefix_skipped = 0
        seen = 0
        rt_token = None
        while True:
            kwargs = {} if not rt_token else {'nextToken': rt_token}
            resp = agentcore.list_agent_runtimes(**kwargs)
            for rt in resp.get('agentRuntimes', []):
                seen += 1
                rt_id = rt.get('agentRuntimeId', rt.get('agentRuntimeName', ''))
                rt_name = rt.get('agentRuntimeName', rt_id)
                # The prefix fallback applies only when the harness listing failed; see the
                # matching comment in discovery-scanner/main.py, which must stay in step.
                if rt_name in harness_runtime_names or rt_name in _OWN_HARNESS_BACKINGS:
                    skipped += 1
                    # Not an agent of its own, but its ARN is the harness's registry join key.
                    if rt.get('agentRuntimeArn'):
                        backing_runtime_arns[rt_name] = rt['agentRuntimeArn']
                    continue
                if not harness_listing_ok and rt_name.startswith('harness_'):
                    skipped += 1
                    prefix_skipped += 1
                    continue
                agents.append({
                    'agentId': _clean_native_id(rt_name, rt_id),
                    'name': rt_name,
                    'platform': 'native',
                    'platformAgentId': rt_id,
                    'platformArn': rt.get('agentRuntimeArn', ''),
                    # No `category`: operator-owned; see ENRICHMENT_FIELDS.
                    'system': 'Amazon Bedrock AgentCore',
                    'runtime': 'AgentCore Runtime',
                    'status': 'pending-review',
                    **demo_metrics(rt_id),
                    'score': 0, 'fairness': 0, 'transparency': 0, 'accountability': 0, 'ethics': 0,
                    'owner': '',
                    'platformMetadata': {'source': 'bedrock-agentcore', 'status': rt.get('status', ''),
                                         'accountId': _own_account_id(),
                                         'region': os.environ.get('AWS_REGION', '')},
                })
            rt_token = resp.get('nextToken')
            if not rt_token:
                break
        logger.info(
            f"Native: found {seen} AgentCore runtime(s), "
            f"{skipped} skipped as harness-backing"
        )
        # After every page: a backing runtime can sit on any page of the listing.
        _attach_backing_runtime_arns(harness_records, backing_runtime_arns)
        if prefix_skipped == 0:
            _NATIVE_SURFACES_READ.add('bedrock-agentcore')
        else:
            # A warning, not just a log: switching runtime inactivation off is an outcome an
            # operator needs to see, and it recurs every run while ListHarnesses is down.
            _CONNECTOR_WARNINGS.append(
                f'{prefix_skipped} harness_* runtime(s) could not be matched to a harness '
                f'because ListHarnesses failed, so no runtime was inactivated this run')
    except Exception as e:
        logger.info(f"Native AgentCore runtime discovery skipped: {e}")
        # Also covers a failure on a later page: the agents already appended from earlier
        # pages are real, but everything after the failed page is unknown, not gone.
        if not _surface_unavailable(e):
            _CONNECTOR_WARNINGS.append(
                f'AgentCore runtimes could not be listed in full, so no runtime was '
                f'inactivated this run: {type(e).__name__}')

    # Per-surface counts: a single total hides which inventory the agents came from, and hides a
    # surface returning nothing (a missing permission, a region without harnesses).
    by_surface: dict = {}
    for a in agents:
        by_surface[a.get('runtime', 'unknown')] = by_surface.get(a.get('runtime', 'unknown'), 0) + 1
    _record_sync_outcome(
        'native',
        'partial' if _CONNECTOR_WARNINGS else 'ok',
        _CONNECTOR_WARNINGS[0] if _CONNECTOR_WARNINGS else '',
        f'{len(agents)} agent(s) in this account',
        details={
            'accountId': _own_account_id(),
            'region': os.environ.get('AWS_REGION', ''),
            'surfacesScanned': ['AgentCore Harness', 'AgentCore Runtime', 'Bedrock Agent Classic'],
            'agentCoreHarnesses': by_surface.get('AgentCore Harness', 0),
            'agentCoreRuntimes': by_surface.get('AgentCore Runtime', 0),
            'bedrockAgentsClassic': by_surface.get('Bedrock Agent Classic', 0),
            'agentsDiscovered': len(agents),
            'discoveryOwner': 'discovery-handler Lambda (no LLM enrichment)',
        },
    )
    return agents


def _own_account_id() -> str:
    """This Lambda's account id, for display. '' on failure: telemetry must never break a run."""
    try:
        return boto3.client('sts').get_caller_identity()['Account']
    except Exception:
        return ''


_CALLER_PARTITION = None


def _caller_partition() -> str:
    """The AWS partition this Lambda runs in, read from its caller ARN, or '' on failure.

    Same source as the scanner's `_account_context_lookup`, so a constructed ARN is right
    outside the commercial partition rather than hardcoding `aws`. It also holds for member
    accounts: an AWS Organization cannot span partitions. Cached per container, as it cannot
    change; a failure is not cached, so the next call retries.
    """
    global _CALLER_PARTITION
    if _CALLER_PARTITION is None:
        try:
            parts = (boto3.client('sts').get_caller_identity().get('Arn') or '').split(':')
            if len(parts) > 2 and parts[1]:
                _CALLER_PARTITION = parts[1]
        except Exception:
            return ''
    return _CALLER_PARTITION or ''


def _classic_agent_arn(partition: str, region: str, account_id: str, agent_id: str) -> str:
    """The ARN of a Bedrock Agents Classic agent, or '' if any component is unknown.

    ListAgents' AgentSummary carries no ARN, so it is constructed, matching
    `_classic_agent_arn` in discovery-scanner/main.py (the two cannot share code). A partial
    ARN would be a join key that matches nothing, so it is never emitted.
    """
    if not (partition and region and account_id and agent_id):
        return ''
    return f"arn:{partition}:bedrock:{region}:{account_id}:agent/{agent_id}"


def _attach_backing_runtime_arns(harness_records: list, backing_arns: dict) -> None:
    """Set `backingRuntimeArn` on each harness record whose `harness_<name>` runtime was listed.

    AgentCore runs every harness on a backing runtime named `harness_<harnessName>`, and AWS
    Agent Registry detects the harness as that runtime, so its ARN is what joins a registry
    record to the harness row. The runtime pass skips that runtime as an agent; `backing_arns`
    is the name -> agentRuntimeArn map it collects at the skip. Exact names only, as in the
    skip itself.
    """
    for record in harness_records:
        arn = backing_arns.get(f"harness_{record.get('name', '')}")
        if arn:
            record['backingRuntimeArn'] = arn


# ═══════════════════════════════════════════════════════════════
# AWS Organization connector (cross-account) - simulated fallback
# ═══════════════════════════════════════════════════════════════
#
# The real cross-account path is _discover_aws_org_real below. This fixture list is the fallback
# used when org discovery is disabled and seedSampleData is on, so the cross-account data model
# can be demonstrated without an AWS Organization. Capped at one member account.
#
# The agentId carries accountId and region so identically-named agents in different accounts do
# not collide: native:<accountId>:<region>:harness:<id>.
ORG_SIMULATED_ACCOUNTS = [
    {"accountId": "111111111111", "accountName": "Production", "region": "us-east-1", "agents": [
        {"platformAgentId": "prod-order-orchestrator", "name": "Order Orchestrator", "category": "Customer Operations", "status": "active", "requests": 18400, "errors": 12, "avgResponseMs": 120, "utilization": 93, "monthlyCost": 1180, "costPerInvocation": 0.0006, "owner": "Customer BU"},
        {"platformAgentId": "prod-fraud-screener", "name": "Fraud Screener", "category": "Finance & Trading", "status": "active", "requests": 9200, "errors": 7, "avgResponseMs": 210, "utilization": 81, "monthlyCost": 760, "costPerInvocation": 0.0011, "owner": "Finance BU"},
    ]},
]


def discover_aws_org(config: dict) -> list:
    """Cross-account discovery, real or simulated.

    With ORG_DISCOVERY_ENABLED, runs the real scan: organizations:ListAccounts from the management
    or delegated-admin account, then sts:AssumeRole into a read-only role in each member account
    and list_agents per enabled region. When disabled, returns simulated agents only under
    seedSampleData, so invented agents never land in a catalog a customer trusts.
    """
    if ORG_DISCOVERY_ENABLED:
        return _discover_aws_org_real()
    if not SEED_SAMPLE_DATA:
        _record_sync_outcome('aws-org', 'skipped', '', 'Cross-account discovery is disabled',
                             details={
                                 'reason': 'enableOrgDiscovery is false, and the simulated fallback is gated behind seedSampleData.',
                                 'enableWith': '-c enableOrgDiscovery=true',
                             })
        return []

    agents = []
    for acct in ORG_SIMULATED_ACCOUNTS:
        for src in acct['agents']:
            agents.append({
                'agentId': f"native:{acct['accountId']}:{acct['region']}:harness:{src['platformAgentId']}",
                'name': src['name'],
                'platform': 'aws-org',
                'platformAgentId': src['platformAgentId'],
                'accountId': acct['accountId'],
                'accountName': acct['accountName'],
                'accountLabel': acct['accountName'],
                'region': acct['region'],
                # Demo data only (gated by SEED_SAMPLE_DATA, invented agents): the fixture's category
                # shows a populated registry. Real connectors never set one; operators own it.
                'category': src['category'],
                'system': 'Amazon Bedrock AgentCore',
                # A member account would be building on AgentCore rather than Classic, whose
                # CreateAgent is closed to accounts without prior usage.
                'runtime': 'AgentCore Harness',
                'source': 'external-connector',
            # As with every connector, a discovered agent enters pending-review whatever the
            # source platform calls it: the fixtures say 'active', which would let a demo agent
            # skip the review gate the real ones go through.
            'status': 'pending-review',
            'platformStatus': src['status'],
                'requests': src['requests'],
                'errors': src['errors'],
                'avgResponseMs': src['avgResponseMs'],
                'utilization': src['utilization'],
                'monthlyCost': src['monthlyCost'],
                'costPerInvocation': src['costPerInvocation'],
                'score': 0, 'fairness': 0, 'transparency': 0, 'accountability': 0, 'ethics': 0,
                'owner': src.get('owner', ''),
                'platformMetadata': {
                    'source': 'aws-organizations',
                    'accountId': acct['accountId'],
                    'accountName': acct['accountName'],
                    'accountLabel': acct['accountName'],
                    'region': acct['region'],
                },
            })
    return agents


def _org_account_map() -> dict:
    """Return {accountId: accountName} for ACTIVE accounts in the organization.

    organizations:ListAccounts is only callable from the management account or a registered
    delegated-administrator account. NextToken can appear even on an empty page.
    """
    org = boto3.client('organizations')
    accounts = {}
    paginator = org.get_paginator('list_accounts')
    for page in paginator.paginate():
        for a in page.get('Accounts', []):
            if a.get('Status') == 'ACTIVE':
                accounts[a['Id']] = a.get('Name', a['Id'])
    return accounts


class _AssumedSession:
    """Per-account credentials over ONE shared boto3 session.

    A boto3.Session per member account cost ~10 MB each: every session builds its own botocore
    loader and re-parses the endpoint and service models, and botocore sessions hold reference
    cycles, so a discarded one is freed only when the cyclic GC happens to run. A 7-account org
    sync peaked at 127 MB of a 128 MB function and stalled until the 300 s timeout. With one shared
    session the models load once and memory stays flat (measured ~81 MB at 7 accounts, ~83 MB at
    50). Exposes only `.client()`, the one method the per-account listers call.
    """

    _shared = None

    def __init__(self, credentials: dict):
        self._creds = {
            'aws_access_key_id': credentials['AccessKeyId'],
            'aws_secret_access_key': credentials['SecretAccessKey'],
            'aws_session_token': credentials['SessionToken'],
        }

    def client(self, service_name: str, **kwargs):
        if _AssumedSession._shared is None:
            _AssumedSession._shared = boto3.Session()
        return _AssumedSession._shared.client(service_name, **kwargs, **self._creds)


def _assume_discovery_session(account_id: str, management_account_id: str = ''):
    """Assume ORG_DISCOVERY_ROLE_NAME in account_id; return an _AssumedSession or None.

    Returns None and logs on failure, so one unreachable account never aborts the whole org scan:
    an invited account without OrganizationAccountAccessRole, or one that has not rolled out a
    scoped discovery role.
    """
    sts = boto3.client('sts')
    role_arn = f"arn:aws:iam::{account_id}:role/{ORG_DISCOVERY_ROLE_NAME}"
    try:
        resp = sts.assume_role(RoleArn=role_arn, RoleSessionName='flowamp-discovery')
        return _AssumedSession(resp['Credentials'])
    except Exception as e:
        # The service error code (AccessDenied), not the exception class (ClientError), which
        # says nothing.
        code = (getattr(e, 'response', None) or {}).get('Error', {}).get('Code') or type(e).__name__
        if account_id and account_id == management_account_id:
            # A service-managed StackSet never deploys to the management account, so a rollout
            # that covers every member account still leaves this one out. Say so, or the warning
            # reads as a broken rollout.
            _CONNECTOR_WARNINGS.append(
                f"account {account_id} (organization management account): could not assume "
                f"{ORG_DISCOVERY_ROLE_NAME} ({code}). StackSets do not deploy to the management "
                f"account; create a stack from cdk/member-role/flowamp-org-discovery-role.json "
                f"there to discover its agents."
            )
        else:
            # AccessDenied usually means the role is absent from that account or does not trust
            # this one: a non-enrolled account, or a wrong role name.
            _CONNECTOR_WARNINGS.append(
                f"account {account_id}: could not assume {ORG_DISCOVERY_ROLE_NAME} ({code})"
            )
        logger.warning(f"Org discovery: cannot assume {role_arn}: {e}")
        return None


def _list_bedrock_agents_in(session, account_id: str, account_name: str, region: str) -> list:
    """List Amazon Bedrock Agents in one account+region via an assumed-role session."""
    found = []
    try:
        client = session.client('bedrock-agent', region_name=region)
        paginator = client.get_paginator('list_agents')
        logger.info(f"Org discovery: listing bedrock-agents in {account_id}/{region}")
        for page in paginator.paginate():
            for a in page.get('agentSummaries', []):
                platform_agent_id = a['agentId']
                # agentId carries accountId and region so identically-named agents in different
                # accounts never collide.
                found.append({
                    'agentId': f"native:{account_id}:{region}:bedrock-agent:{platform_agent_id}",
                    'name': a.get('agentName', platform_agent_id),
                    'platform': 'aws-org',
                    'platformAgentId': platform_agent_id,
                    # Built for the MEMBER account and region the agent lives in, not this
                    # Lambda's; the partition is shared, as an organization cannot span one.
                    'platformArn': _classic_agent_arn(
                        _caller_partition(), region, account_id, platform_agent_id),
                    'accountId': account_id,
                    'accountName': account_name,
                    'accountLabel': account_name,
                    'region': region,
                    # No `category`: operator-owned; see ENRICHMENT_FIELDS.
                    'system': 'Amazon Bedrock Agents',
                    'runtime': 'Bedrock Agent Classic',
                    'source': 'external-connector',
                    'status': 'pending-review',
                    **platform_status_fields(a.get('agentStatus', '')),
                    **demo_metrics(f"{account_id}:{platform_agent_id}"),
                    'score': 0, 'fairness': 0, 'transparency': 0, 'accountability': 0, 'ethics': 0,
                    'owner': '',
                    'platformMetadata': {
                        'source': 'aws-organizations',
                        'accountId': account_id,
                        'accountName': account_name,
                        'accountLabel': account_name,
                        'region': region,
                        'agentStatus': a.get('agentStatus', ''),
                    },
                })
    except Exception as e:
        logger.warning(f"Org discovery: list_agents failed in {account_id}/{region}: {type(e).__name__}: {e}")
        _note_org_listing_failure(account_id, region, e)
    logger.info(f"Org discovery: {account_id}/{region} bedrock-agents found={len(found)}")
    return found


def _list_agentcore_harnesses_in(session, account_id: str, account_name: str, region: str):
    """List Bedrock AgentCore harnesses in one account+region via an assumed session.

    Returns (records, backing_runtime_names, listing_ok). The second value feeds the runtime
    lister so a harness is not also registered as its own backing runtime, as in
    discover_native(). The third distinguishes "this account+region has no harnesses" from
    "the call failed": both leave `backing` empty, but only the latter means the runtime
    lister cannot trust it and must fall back to the `harness_` prefix.
    """
    found = []
    backing = set()
    listing_ok = True
    try:
        client = session.client('bedrock-agentcore-control', region_name=region)
        # Paginate: ListHarnesses caps maxResults at 100, so a single call silently
        # truncates a large fleet. Worse than losing those rows, a truncated harness
        # listing leaves `backing` incomplete, and every harness missing from it gets
        # registered twice - once here and once as its own `harness_<name>` runtime.
        harness_token = None
        while True:
            kwargs = {} if not harness_token else {'nextToken': harness_token}
            resp = client.list_harnesses(**kwargs)
            for h in resp.get('harnesses', []):
                h_id = h.get('harnessId', h.get('harnessName', ''))
                h_name = h.get('harnessName', h_id)
                backing.add(f"harness_{h_name}")
                found.append({
                    'agentId': f"native:{account_id}:{region}:harness:{h_id}",
                    'name': h_name,
                    'platform': 'aws-org',
                    'platformAgentId': h_id,
                    'platformArn': h.get('arn') or h.get('harnessArn', ''),
                    'accountId': account_id,
                    'accountName': account_name,
                    'accountLabel': account_name,
                    'region': region,
                    # No `category`: operator-owned; see ENRICHMENT_FIELDS.
                    'system': 'Amazon Bedrock AgentCore',
                    'runtime': 'AgentCore Harness',
                    'source': 'external-connector',
                    'status': 'pending-review',
                    **platform_status_fields(h.get('status', '')),
                    **demo_metrics(f"{account_id}:{h_id}"),
                    'score': 0, 'fairness': 0, 'transparency': 0, 'accountability': 0, 'ethics': 0,
                    'owner': '',
                    'platformMetadata': {
                        'source': 'aws-organizations',
                        'accountId': account_id,
                        'accountName': account_name,
                        'accountLabel': account_name,
                        'region': region,
                        'status': h.get('status', ''),
                    },
                })
            harness_token = resp.get('nextToken')
            if not harness_token:
                break
    except Exception as e:
        # Harnesses are not available in every region; log and move on.
        listing_ok = False
        logger.info(f"Org discovery: list_harnesses skipped in {account_id}/{region}: {e}")
        _note_org_listing_failure(account_id, region, e)
    logger.info(f"Org discovery: {account_id}/{region} harnesses found={len(found)}")
    return found, backing, listing_ok


def _list_agentcore_runtimes_in(session, account_id: str, account_name: str, region: str,
                                skip_names=None, skip_harness_prefixed: bool = False,
                                backing_arns: dict | None = None) -> list:
    """List Bedrock AgentCore runtimes in one account+region via an assumed session.

    Cross-account discovery covers the same three surfaces as the single-account native
    connector. `skip_names` carries the harness-backing runtime names to exclude.

    `skip_harness_prefixed` is set when the harness listing for this account+region failed,
    which leaves `skip_names` empty and would otherwise register every harness twice: once
    from the harness pass and once as its own `harness_<name>` backing runtime. It is scoped
    to that failure on purpose, so a customer runtime legitimately named `harness_*` is still
    discovered whenever the harness pass succeeded.

    `backing_arns`, when given, is filled with name -> agentRuntimeArn for each runtime skipped
    because it is in `skip_names`, so the caller can attach it to the harness it backs.
    """
    found = []
    skip_names = skip_names or set()
    skipped = 0
    try:
        client = session.client('bedrock-agentcore-control', region_name=region)
        # Paginate: ListAgentRuntimes returns only 10 per page by default (max 100), so a
        # single call drops everything past the first page.
        rt_token = None
        while True:
            kwargs = {} if not rt_token else {'nextToken': rt_token}
            resp = client.list_agent_runtimes(**kwargs)
            for rt in resp.get('agentRuntimes', resp.get('agentRuntimeSummaries', [])):
                rt_id = rt.get('agentRuntimeId', rt.get('agentRuntimeName', ''))
                rt_name = rt.get('agentRuntimeName', rt_id)
                if (skip_harness_prefixed and rt_name not in skip_names
                        and rt_name.startswith('harness_')):
                    # Skipped on the prefix alone, with the harness listing down. It may be
                    # a customer runtime genuinely named harness_*, so this scope cannot
                    # prove anything is gone: no inactivation authority this run (the same
                    # guard the scanner and discover_native apply).
                    _ORG_LISTING_FAILED.add(f'{account_id}/{region}')
                if rt_name in skip_names or (
                    skip_harness_prefixed and rt_name.startswith('harness_')
                ):
                    skipped += 1
                    if (backing_arns is not None and rt_name in skip_names
                            and rt.get('agentRuntimeArn')):
                        backing_arns[rt_name] = rt['agentRuntimeArn']
                    continue
                found.append({
                    'agentId': f"native:{account_id}:{region}:agentcore:{rt_id}",
                    'name': rt_name,
                    'platform': 'aws-org',
                    'platformAgentId': rt_id,
                    'platformArn': rt.get('agentRuntimeArn', ''),
                    'accountId': account_id,
                    'accountName': account_name,
                    'accountLabel': account_name,
                    'region': region,
                    # No `category`: operator-owned; see ENRICHMENT_FIELDS.
                    'system': 'Amazon Bedrock AgentCore',
                    'runtime': 'AgentCore Runtime',
                    'source': 'external-connector',
                    'status': 'pending-review',
                    **platform_status_fields(rt.get('status', '')),
                    **demo_metrics(f"{account_id}:{rt_id}"),
                    'score': 0, 'fairness': 0, 'transparency': 0, 'accountability': 0, 'ethics': 0,
                    'owner': '',
                    'platformMetadata': {
                        'source': 'aws-organizations',
                        'accountId': account_id,
                        'accountName': account_name,
                        'accountLabel': account_name,
                        'region': region,
                        'status': rt.get('status', ''),
                    },
                })
            rt_token = resp.get('nextToken')
            if not rt_token:
                break
    except Exception as e:
        # AgentCore is not available in every region; log and move on.
        logger.info(f"Org discovery: list_agent_runtimes skipped in {account_id}/{region}: {e}")
        _note_org_listing_failure(account_id, region, e)
    logger.info(f"Org discovery: {account_id}/{region} runtimes found={len(found)}, "
                f"{skipped} skipped as harness-backing")
    return found


def _discover_aws_org_real() -> list:
    """Real cross-account discovery: enumerate the org, assume a role per member account, and list
    both Bedrock Agents and AgentCore runtimes across the configured regions.

    Runs from the management or delegated-admin account, and skips this Lambda's own account:
    those agents are covered by native discovery or the AgentCore scanner, so including them here
    would double-write them under a different native:<acct>:<region>:... key.
    """
    # First, before any early return: a failed STS call or a throttled ListAccounts returns
    # before the sweep and must not leave the previous run's accounts authorized here, or
    # run_discovery would retire every agent in them. The UI's polling keeps this container warm.
    _ORG_SCOPES_READ.clear()
    _ORG_LISTING_FAILED.clear()
    _ORG_LISTING_WARN.clear()
    try:
        own_account = boto3.client('sts').get_caller_identity()['Account']
    except Exception as e:
        logger.error(f"Org discovery: cannot resolve own account: {e}")
        return []

    try:
        account_map = _org_account_map()
    except Exception as e:
        # Almost always: not the management/delegated-admin account (AccessDenied).
        msg = (f"organizations:ListAccounts failed ({type(e).__name__}) — org discovery "
               f"must run from the management or a delegated-admin account")
        _CONNECTOR_WARNINGS.append(msg)
        logger.error(f"Org discovery: {msg}: {e}")
        # An operator can only fix this by moving the deployment, so say so on the tile rather
        # than leaving it silently empty.
        _record_sync_outcome('aws-org', 'error', msg, 'Cannot enumerate the organization',
                             details={
                                 'reason': 'organizations:ListAccounts was refused. Cross-account discovery must run from the organization management account or a delegated administrator.',
                                 'deployedInAccount': own_account,
                                 'assumedRole': ORG_DISCOVERY_ROLE_NAME,
                             })
        return []

    logger.info(f"Org discovery: own={own_account} accounts={list(account_map.keys())} "
                f"regions={ORG_DISCOVERY_REGIONS} role={ORG_DISCOVERY_ROLE_NAME}")
    management_account_id = _management_account_id()
    agents = []
    scanned = 0
    unreachable: list = []
    scanned_accounts: set = set()
    role_gaps: dict = {}
    for account_id, account_name in account_map.items():
        if account_id == own_account:
            continue  # covered by single-account native discovery
        session = _assume_discovery_session(account_id, management_account_id)
        if session is None:
            # Named, not just counted: "3 accounts skipped" is not actionable, whereas the account
            # ids point straight at the missing role.
            unreachable.append(f'{account_name or account_id} ({account_id})')
            continue
        scanned += 1
        scanned_accounts.add(account_id)
        role_gaps[account_id] = _member_role_gaps(session, ORG_DISCOVERY_REGIONS[0])
        for region in ORG_DISCOVERY_REGIONS:
            agents.extend(_list_bedrock_agents_in(session, account_id, account_name, region))
            # Harnesses first: their backing runtimes are then skipped below so one
            # logical agent is not registered twice.
            harnesses, backing, harness_listing_ok = _list_agentcore_harnesses_in(
                session, account_id, account_name, region)
            agents.extend(harnesses)
            backing_arns: dict = {}
            agents.extend(_list_agentcore_runtimes_in(
                session, account_id, account_name, region, skip_names=backing,
                skip_harness_prefixed=not harness_listing_ok, backing_arns=backing_arns))
            _attach_backing_runtime_arns(harnesses, backing_arns)
    logger.info(f"Org discovery: scanned {scanned} member account(s) across "
                f"{len(ORG_DISCOVERY_REGIONS)} region(s); found {len(agents)} agent(s)")

    # Hand the successfully-read accounts to run_discovery so inactivation is limited to them.
    # Cleared every run, so a stale set cannot authorize inactivation in an unreached account.
    _ORG_SCOPES_READ.clear()
    _ORG_SCOPES_READ.update(
        {f'{acct}/{region}' for acct in scanned_accounts for region in ORG_DISCOVERY_REGIONS}
        - _ORG_LISTING_FAILED)
    if _ORG_LISTING_WARN:
        _CONNECTOR_WARNINGS.append(
            'Listing failed in ' + ', '.join(sorted(_ORG_LISTING_WARN))
            + '; agents there were not inactivated this run')

    summary = f'{scanned} member account(s) scanned'
    if unreachable:
        summary += f', {len(unreachable)} unreachable'
    coverage = _org_coverage(account_map, own_account, scanned_accounts, agents,
                             _management_account_id())
    for c in coverage:
        if role_gaps.get(c['accountId']):
            c['missingPermissions'] = role_gaps[c['accountId']]
    _record_sync_outcome(
        'aws-org',
        'partial' if (unreachable or _CONNECTOR_WARNINGS) else 'ok',
        _CONNECTOR_WARNINGS[0] if _CONNECTOR_WARNINGS else '',
        summary,
        details={
            'organizationId': _org_id(),
            'managementAccountId': own_account,
            'assumedRole': ORG_DISCOVERY_ROLE_NAME,
            'regionsScanned': list(ORG_DISCOVERY_REGIONS),
            # `accountsInOrg` counts the whole org; `accountsScanned` excludes this account
            # (covered by native discovery) and any that could not be assumed into. The gap
            # between the two is the operator's coverage question.
            'accountsInOrg': len(account_map),
            'accountsScanned': scanned,
            'accountsUnreachable': len(unreachable),
            'unreachableAccounts': unreachable,
            'agentsDiscovered': len(agents),
            'ownAccountExcluded': own_account,
            # One entry per account, for the Sources coverage map.
            'coverage': coverage,
        },
    )
    return agents


# Cap on stored coverage entries: the connector row is a single DynamoDB item (400 KB limit), and an
# entry is ~150 bytes, so this leaves ample headroom while covering very large organizations.
_COVERAGE_MAX = 2000


# One cheap read per permission group of cdk/member-role/flowamp-org-discovery-role.json (by Sid). A
# member role deployed from an older template lacks the newer groups, and every read that needs them
# fails quietly (an empty Quality or Compliance view, not an error), so the Sources page names the
# gap per account. ListAgentsOnly is exercised by discovery itself; AgentCostRead is not probed
# because every Cost Explorer request is billed.
_ROLE_PROBES = (
    ('EnforcementCoverageRead', 'bedrock-agentcore-control', lambda c: c.list_gateways(maxResults=1)),
    ('ComplianceStandardsRead', 'securityhub', lambda c: c.get_enabled_standards(MaxResults=1)),
    ('EvaluationsRead', 'bedrock-agentcore-control', lambda c: c.list_online_evaluation_configs(maxResults=1)),
)


def _member_role_gaps(session, region: str) -> list:
    """The template permission groups the member role is missing, by Sid. Only an access-denied
    answer counts: Security Hub not being enabled, throttling or an absent API are not role gaps."""
    gaps = []
    for sid, service, call in _ROLE_PROBES:
        try:
            call(session.client(service, region_name=region))
        except Exception as e:  # noqa: BLE001
            code = ((getattr(e, 'response', None) or {}).get('Error') or {}).get('Code') or ''
            if code in ('AccessDenied', 'AccessDeniedException', 'UnauthorizedOperation'):
                gaps.append(sid)
    return gaps


def _org_coverage(account_map, own_account, scanned_accounts, agents, management_account_id):
    """Per-account coverage for the Sources page: who was read, what failed, and what was found.

    status: 'own' (this account; native discovery covers it), 'scanned', 'unreachable' (the
    discovery role could not be assumed), or 'listing-failed' (assumed, but a listing in some
    Region failed). Counting is per account from the agents returned this run.
    """
    per_account = {}
    for a in agents:
        acct = str(((a.get('platformMetadata') or {}).get('accountId')) or '')
        if acct:
            per_account[acct] = per_account.get(acct, 0) + 1
    failed = {}
    for scope in _ORG_LISTING_FAILED:
        acct, _, region = str(scope).partition('/')
        failed.setdefault(acct, []).append(region)
    out = []
    for account_id, account_name in sorted(account_map.items(), key=lambda kv: (kv[1] or kv[0]).lower()):
        if account_id == own_account:
            status = 'own'
        elif account_id not in scanned_accounts:
            status = 'unreachable'
        elif account_id in failed:
            status = 'listing-failed'
        else:
            status = 'scanned'
        out.append({
            'accountId': account_id, 'name': account_name or '', 'status': status,
            'management': bool(management_account_id) and account_id == management_account_id,
            'regions': list(ORG_DISCOVERY_REGIONS) if status in ('scanned', 'listing-failed') else [],
            'failedRegions': sorted(failed.get(account_id, [])),
            'agents': per_account.get(account_id, 0),
        })
    return out[:_COVERAGE_MAX]


def _management_account_id() -> str:
    """The organization's management account id, '' when DescribeOrganization is not allowed.

    Only used to word the warning for that account; discovery does not depend on it.
    """
    try:
        return boto3.client('organizations').describe_organization()['Organization'].get(
            'MasterAccountId', '')
    except Exception as e:
        logger.info(f'Org discovery: DescribeOrganization unavailable: {type(e).__name__}')
        return ''


def _org_id() -> str:
    """The AWS Organization id, for display. '' when it cannot be read.

    DescribeOrganization is a separate permission from ListAccounts, so a role scoped only to the
    latter still discovers agents and simply shows no org id.
    """
    try:
        return boto3.client('organizations').describe_organization()['Organization']['Id']
    except Exception as e:
        logger.info(f'Org discovery: DescribeOrganization unavailable: {type(e).__name__}')
        return ''


# ═══════════════════════════════════════════════════════════════
# Dispatcher
# ═══════════════════════════════════════════════════════════════

CONNECTORS = {
    'native': discover_native,
    'aws-org': discover_aws_org,
    'microsoft': discover_microsoft,
    'okta': discover_okta,
    'mulesoft': discover_mulesoft,
    # Last on purpose: it joins registry records to the agents the connectors above just wrote.
    # Not an agent source, so run_discovery dispatches it to sync_agent_registry instead.
    registry_source.PLATFORM: None,
    # After every agent source: records, per agent, the identity FlowAMP's gateway gate would
    # match on, and which gateways can enforce it. Read-only; see enforcement_coverage.py.
    'enforcement': None,
    # AWS Security Hub CSPM findings and AWS Config conformance pack results, joined to agents.
    'compliance-evidence': None,
    # AgentCore Evaluations (online configs, batch runs, scores) in this and every member account.
    'evaluations': None,
}

# Connectors that read a real API and can therefore prove an agent is gone. Only these may
# inactivate rows: the simulated okta/mulesoft connectors re-return a fixed list every run, so
# absence there proves nothing.
AUTHORITATIVE_PLATFORMS = frozenset({'native', 'microsoft', 'aws-org'})


def _scan_all(tbl, **kwargs) -> list:
    """Every item a Scan matches, across ALL pages.

    A Scan returns at most 1 MB per call, and AgentTable is single-table: INFO rows share it
    with EVENT#, EVIDENCE, REVIEW#, COST# and COMPLIANCE# rows, so it passes 1 MB within weeks.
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


def _inactivate_missing(platform: str, seen_ids: set, scopes_read: set | None = None,
                        scope_field: str = 'projectKey', scope_of=None,
                        inactivated_ids: list | None = None) -> int:
    """Mark agents on `platform` that were absent from this scan as inactive.

    Only connectors reading a real API may call this (see AUTHORITATIVE_PLATFORMS), and only when
    the scan is known to have succeeded. A denied or throttled listing is indistinguishable from
    an empty one, so treating it as empty would inactivate a live fleet wholesale.

    `scopes_read` narrows authority to the scopes actually read this run, keyed by
    `platformMetadata[scope_field]`. For a tenant-wide sweep this is essential: a project the
    service principal could not read contributes no agents, so without the narrowing every one of
    its agents would look deleted. None means the caller asserts authority over the whole platform
    (single-scope connectors).

    Rows where a human has locked 'status', and rows already inactive, are skipped.

    `inactivated_ids`, when given, receives the agentId of each row inactivated, so the caller
    can recompute their operating status after the run.
    """
    from boto3.dynamodb.conditions import Attr
    items = _scan_all(table, FilterExpression=Attr('sk').eq('INFO'))
    removed = 0
    for i in items:
        if i.get('platform') != platform:
            continue
        if scopes_read is not None:
            # `scope_field` differs per connector: Foundry scopes by project (`projectKey`), org
            # discovery by member account (`accountId`).
            # `scope_of` derives a composite scope (org discovery: account AND region).
            meta = i.get('platformMetadata') or {}
            scope = scope_of(meta) if scope_of else (meta.get(scope_field) or '')
            if scope not in scopes_read:
                # Either the scope was unreadable this run, or the row predates scope
                # tracking. Both mean the agent cannot be proven gone.
                continue
        if i['agentId'] in seen_ids:
            continue
        # Already inactive, or a final human decision (rejected, decommissioned) that absence from
        # a listing must not override: inactive -> active is a legal transition, so inactivating
        # a rejected agent would make it re-activatable.
        if i.get('status') in ('inactive', 'rejected', 'decommissioned'):
            continue
        # Respect a human lock on status.
        if 'status' in (i.get('humanVerifiedFields') or []):
            logger.info(f"Skipping inactivation of {i['agentId']}: status is human-verified")
            continue
        # Clear the platform status as well as setting the governance one: the agent is gone from a
        # scope that was provably read, so leaving 'running' on the row would make the drift matrix
        # report "inactive but still serving traffic" for a deleted agent. 'not-found' is recorded
        # raw so the detail view can say why the status is unknown.
        try:
            table.update_item(
                Key={'agentId': i['agentId'], 'sk': 'INFO'},
                UpdateExpression=(
                    'SET #s = :inactive, lastSyncedAt = :now, platformStatus = :pstatus, '
                    'platformStatusRaw = :praw, platformStatusAt = :now'
                ),
                # Not if the status became final (or inactive) since the scan read it.
                ConditionExpression='attribute_exists(agentId) AND NOT (#s IN (:inactive, :rejected, :decom))',
                ExpressionAttributeNames={'#s': 'status'},
                ExpressionAttributeValues={
                    ':inactive': 'inactive', ':rejected': 'rejected', ':decom': 'decommissioned',
                    ':now': _now(),
                    ':pstatus': PLATFORM_STATUS_UNKNOWN,
                    ':praw': 'not-found',
                },
            )
        except Exception as e:  # noqa: BLE001
            if (getattr(e, 'response', None) or {}).get('Error', {}).get('Code') == 'ConditionalCheckFailedException':
                logger.info(f"Skipping inactivation of {i['agentId']}: status changed during the run")
                continue
            raise
        removed += 1
        if inactivated_ids is not None:
            inactivated_ids.append(i['agentId'])
        # After the write, so the event never claims an inactivation that did not happen.
        _write_discovery_event(
            i['agentId'], 'lifecycle_change',
            _lifecycle_event_payload(
                i, i.get('status') or 'unknown', 'inactive',
                'Absent from an authoritative listing of a scope read in full this run'),
            severity='warning')
    return removed


def _recompute_operating_status(agent_ids, actor: str = 'discovery') -> int:
    """Re-evaluate the stored operating status of each agent this sync just wrote.

    The status is stored on the INFO row and readers only read it, so it must follow its
    inputs: every writer of an input recomputes after its own write, or the stored value goes
    stale until some unrelated writer happens to touch the agent. Called once per agent per
    run (ids are de-duplicated, order kept), after the writes, never per row mid-loop.

    Never raises. A recompute failure must not fail or roll back the write that preceded it,
    which is already durable; it is logged by exception type and the next writer of any input
    of that agent recomputes it again. The import is deferred to here so a bundle missing
    `flowamp_status` degrades to a logged error rather than a module that cannot load.
    """
    try:
        from flowamp_status.store import NON_AGENT_PREFIXES, recompute
    except Exception as exc:  # noqa: BLE001
        logger.error('operating status: flowamp_status unavailable (%s); not recomputed',
                     type(exc).__name__)
        return 0
    done = 0
    for agent_id in dict.fromkeys(a for a in agent_ids or () if a):
        # Framework, AOP, access and platform rows share the table but have no status.
        if str(agent_id).startswith(NON_AGENT_PREFIXES):
            continue
        try:
            recompute(table, agent_id, actor=actor)
            done += 1
        except Exception as exc:  # noqa: BLE001
            logger.warning('operating status recompute failed for %s: %s',
                           agent_id, type(exc).__name__)
    return done


def _write_run_event(platform: str, run: dict) -> None:
    """One `discovery_run` event per connector per run, with the status and summary the
    connector recorded on its tile. A connector that recorded 'skipped' (cross-account
    discovery disabled) did not run, and is left out like the skips run_discovery makes itself:
    those recur every 6 hours and say nothing new."""
    recorded = _LAST_SYNC_OUTCOME.get(platform) or {}
    if run.get('error'):
        status, summary = 'error', recorded.get('summary') or f"Discovery failed: {run['error']}"
    else:
        status = recorded.get('status') or ('partial' if _CONNECTOR_WARNINGS else 'ok')
        summary = recorded.get('summary') or f"{run['found']} agent(s) found"
    if status == 'skipped':
        return
    _write_discovery_event('system', 'discovery_run', {
        'platform': platform,
        'status': status,
        'summary': summary,
        'error': run.get('error') or recorded.get('error') or '',
        'found': run['found'],
        'new': run['new'],
        'refreshed': run['refreshed'],
        'inactivated': run['inactivated'],
        'warnings': len(_CONNECTOR_WARNINGS),
    }, severity=_RUN_SEVERITY.get(status, 'info'))


# ── AWS Agent Registry connector ──
#
# Not an agent source: it writes LISTING# rows into the partitions of agents discovery already
# found, so it runs outside the upsert loop below. The registry list is runtime configuration on
# the connector row (`registries`), managed from the Sources page, so an operator can add, swap
# or drop registries without a redeploy.

def _registry_client(region: str):
    return boto3.client('agent-registry-control', region_name=region)


# agent-registry-control first shipped in botocore 1.43.66. The public Lambda Python images
# already include it, but the managed runtime can lag behind (1.42.x in some Regions, even in
# Auto update mode). The bundle therefore carries the service model
# (botocore_models/, loaded through AWS_DATA_PATH set by the stack). This check remains for a
# deployment that drops it: the connector then reports itself skipped, with the reason.
_REGISTRY_SDK_MIN = '1.43.66'


def _registry_sdk_missing() -> str:
    try:
        available = boto3.session.Session().get_available_services()
    except Exception:  # noqa: BLE001
        return ''
    if 'agent-registry-control' in available:
        return ''
    try:
        import botocore
        have = botocore.__version__
    except Exception:  # noqa: BLE001
        have = 'unknown'
    return (f'The Lambda runtime SDK (botocore {have}) has no AWS Agent Registry client and the '
            f'bundled model was not found (AWS_DATA_PATH); it needs botocore {_REGISTRY_SDK_MIN} '
            f'or the botocore_models directory in the bundle.')


def _list_all_records(client, registry_arn: str) -> list:
    """Every record in the registry, all pages. Raises on any failure: a partial listing must
    never reach reconcile(), which reads a missing record as a removed listing."""
    records, token = [], None
    while True:
        kw = {'registryId': registry_arn, 'maxResults': 100}
        if token:
            kw['nextToken'] = token
        resp = client.list_registry_records(**kw)
        records.extend(resp.get('registryRecords') or [])
        token = resp.get('nextToken')
        if not token:
            return records


# Bound on GetRegistryRecord calls per registry per sync. Only manual records that join nothing
# by provenance are read, so this is normally a handful; the bound keeps a large hand-built
# catalog from turning one sync into thousands of calls.
_METADATA_READS_MAX = 500


def _attach_platform_ids(client, registry_arn: str, records: list, index: dict) -> None:
    """Read customMetadata.flowampPlatformId for manual records that need it (see
    registry_source.needs_metadata). A failed read leaves that record unjoined, never raises."""
    reads = 0
    for rec in records:
        if reads >= _METADATA_READS_MAX or not registry_source.needs_metadata(rec, index):
            continue
        reads += 1
        try:
            full = client.get_registry_record(registryId=registry_arn, recordId=rec['recordId'])
            pid = (full.get('customMetadata') or {}).get('flowampPlatformId')
            if pid:
                rec['flowampPlatformId'] = str(pid)
        except Exception as e:  # noqa: BLE001
            logger.info(f"GetRegistryRecord {rec.get('recordId')}: {type(e).__name__}")


def _registry_summary(client, registry_arn: str) -> dict:
    """Name, scope and auto-detection state, for the tile. Best effort: a registry shared by
    RAM with read-only permission still answers GetRegistry, but nothing here is required."""
    try:
        r = client.get_registry(registryId=registry_arn)
    except Exception as e:  # noqa: BLE001
        logger.info(f'GetRegistry unavailable for {registry_arn}: {type(e).__name__}')
        return {}
    auto = r.get('autoDetection') or {}
    return {
        'name': r.get('name') or '',
        'registryStatus': r.get('status') or '',
        'scope': ((auto.get('configuration') or {}).get('scope')) or '',
        'autoDetection': auto.get('status') or ('OFF' if auto else ''),
    }


def suggest_registries(regions=None) -> list:
    """Registries this account owns or can see, in the suggestion Regions. For the Sources page's
    "Find registries" and for first-run auto-configuration. Never raises; a Region that fails
    is reported with its error so the operator sees why nothing was found there."""
    found = []
    for region in regions or REGISTRY_SUGGEST_REGIONS:
        try:
            client, token = _registry_client(region), None
            while True:
                resp = client.list_registries(**({'nextToken': token} if token else {}))
                for r in resp.get('registries') or []:
                    auto = r.get('autoDetection') or {}
                    found.append({
                        'arn': r.get('registryArn'), 'name': r.get('name') or '',
                        'region': region, 'registryStatus': r.get('status') or '',
                        'scope': ((auto.get('configuration') or {}).get('scope')) or '',
                        'autoDetection': auto.get('status') or '',
                    })
                token = resp.get('nextToken')
                if not token:
                    break
        except Exception as e:  # noqa: BLE001
            found.append({'region': region, 'error': f'{type(e).__name__}: {e}'[:300]})
    return found


def _registry_config() -> tuple[dict, list]:
    """(connector row, registry list). The first time the connector runs with no stored list,
    it is seeded from `-c agentRegistryArns`, or else from the READY registries in the suggestion
    Regions, and saved, so the operator starts from something real and edits from there."""
    cfg = load_connector_config(registry_source.PLATFORM)
    if 'registries' in cfg:
        regs, _ = registry_source.normalize_registries(cfg.get('registries'))
        return cfg, regs
    if SEED_REGISTRY_ARNS:
        regs, errors = registry_source.normalize_registries(
            [{'arn': a, 'addedBy': 'deploy'} for a in SEED_REGISTRY_ARNS])
        for err in errors:
            logger.warning(f'agentRegistryArns: {err}')
    else:
        regs, _ = registry_source.normalize_registries([
            {'arn': s['arn'], 'addedBy': 'auto'} for s in suggest_registries()
            if s.get('arn') and s.get('registryStatus') == 'READY'])
    for r in regs:
        r['addedAt'] = _now()
    _save_registry_list(regs, enabled=True)
    return load_connector_config(registry_source.PLATFORM), regs


def _save_registry_list(registries: list, enabled: bool = True) -> None:
    # update_item, not put_item: the row also holds lastSync*/details written by the sync.
    table.update_item(
        Key={'agentId': PLATFORM_SENTINEL_PK, 'sk': f'PLATFORM#{registry_source.PLATFORM}'},
        UpdateExpression='SET registries = :r, enabled = :e, #n = :n, platformId = :p, updatedAt = :t',
        ExpressionAttributeNames={'#n': 'name'},
        ExpressionAttributeValues={':r': registries, ':e': bool(enabled), ':n': 'AWS Agent Registry',
                                   ':p': registry_source.PLATFORM, ':t': _now()},
    )


def _info_rows() -> list:
    from boto3.dynamodb.conditions import Attr
    return _scan_all(table, FilterExpression=Attr('sk').eq('INFO'))


def _listing_rows() -> list:
    from boto3.dynamodb.conditions import Attr
    return _scan_all(table, FilterExpression=Attr('sk').begins_with(registry_source.LISTING_PREFIX))


def _apply_listing_changes(put: list, delete: list) -> None:
    for key in delete:
        table.delete_item(Key=key)
    for row in put:
        table.put_item(Item=row)


def drop_inactive_registry_listings(active_arns) -> set:
    """Delete the LISTING# rows of registries that were removed or disabled, at once (not on the
    next sync), and recompute those agents. Returns the agent ids touched."""
    drop = registry_source.rows_to_drop(_listing_rows(), active_arns)
    _apply_listing_changes([], drop)
    touched = {k['agentId'] for k in drop}
    if touched:
        _recompute_operating_status(touched, actor='registry')
    return touched


def _ensure_registry_agent(registry: dict, rec: dict, index: dict, now: str) -> str | None:
    """Create or refresh the catalog agent for a record only the registry can see (see
    registry_source.registry_only_agent), add it to `index` so the record joins to it, and return
    its id. None when the record describes no such agent, or one already known under another id."""
    agent = registry_source.registry_only_agent(registry, rec, now)
    if not agent:
        return None
    joined = next((index[k] for k in registry_source.record_join_keys(rec) if k in index), None)
    if joined and joined != agent['agentId']:
        return None  # already a catalog agent under another id (discovered, or registered)
    action = upsert_agent(agent)
    index[agent['platformArn'] or agent['platformResourceId']] = agent['agentId']
    if action == 'add':
        _write_discovery_event(
            agent['agentId'], 'lifecycle_change',
            _lifecycle_event_payload(agent, 'none', 'pending-review',
                                     f"Found in AWS Agent Registry ({agent['system']})"))
    return agent['agentId']


def _is_not_found(exc: BaseException) -> bool:
    code = ((getattr(exc, 'response', None) or {}).get('Error') or {}).get('Code', '')
    return 'NotFound' in code or 'NotFound' in type(exc).__name__


def handle_registry_events(event: dict) -> dict:
    """Apply a batch of AWS Agent Registry events (EventBridge -> SQS -> here) one record at a time.

    Each event names a record (`resources[0]` is its ARN); the record is re-read with
    GetRegistryRecord and only that record's listing is reconciled, so a change lands in seconds
    without re-reading every registry. A burst (auto-detection cataloguing a new account) arrives
    as a few batches, and a record named several times in one batch is read once. Events from
    registries FlowAMP is not configured to read are ignored. A record that no longer exists drops
    its listing. Deletions and lifted quarantines emit no event, so the scheduled sync stays the
    backstop. Returns SQS partial-batch failures, so only the records that failed are retried.
    """
    if DISCOVERY_MODE == 'scan' or _registry_sdk_missing():
        return {'batchItemFailures': []}
    cfg = load_connector_config(registry_source.PLATFORM)
    regs, _ = registry_source.normalize_registries(cfg.get('registries'))
    active = {r['arn']: r for r in regs if r.get('enabled')} if cfg.get('enabled', True) else {}
    names = {r.get('arn'): r.get('name') for r in ((cfg.get('details') or {}).get('registries') or [])}
    wanted: dict = {}   # (registryArn, recordId) -> [messageId, ...]
    kinds: dict = {}
    for msg in event.get('Records') or []:
        try:
            ev = json.loads(msg.get('body') or '{}')
        except json.JSONDecodeError:
            continue  # not an event; retrying cannot fix it
        ref = registry_source.parse_record_arn((ev.get('resources') or [''])[0])
        if not ref or ref['registryArn'] not in active:
            continue
        key = (ref['registryArn'], ref['recordId'])
        wanted.setdefault(key, []).append(msg.get('messageId'))
        kinds[key] = ev.get('detail-type') or ''
    if not wanted:
        return {'batchItemFailures': []}
    index = registry_source.join_index(_info_rows())
    existing = _listing_rows()
    now = _now()
    touched: set = set()
    failures = []
    for (rarn, rid), mids in wanted.items():
        parsed = registry_source.parse_registry_arn(rarn) or {}
        reg = {**active[rarn], 'name': names.get(rarn) or '', 'region': parsed.get('region', ''),
               'account': parsed.get('account', '')}
        mine = [r for r in existing if r.get('registryArn') == rarn
                and registry_source._record_id_of(r) == rid]
        try:
            client = _registry_client(reg['region'])
            try:
                rec = registry_source.normalize_record(
                    client.get_registry_record(registryId=rarn, recordId=rid))
            except Exception as e:  # noqa: BLE001
                if not _is_not_found(e):
                    raise
                rec = None
            if rec is None:
                drop = [{'agentId': r['agentId'], 'sk': r['sk']} for r in mine]
                _apply_listing_changes([], drop)
                touched |= {k['agentId'] for k in drop}
                agent_id, status = (drop[0]['agentId'] if drop else 'system'), 'DELETED'
            else:
                pid = (rec.get('customMetadata') or {}).get('flowampPlatformId')
                if pid:
                    rec['flowampPlatformId'] = str(pid)
                _ensure_registry_agent(reg, rec, index, now)
                # Only this record's rows are passed, so reconcile can never delete another
                # record's listing on the strength of a one-record read.
                diff = registry_source.reconcile(reg, [rec], index, mine, now)
                _apply_listing_changes(diff['put'], diff['delete'])
                touched |= diff['touched']
                agent_id = next(iter(diff['touched']), None) or (mine[0]['agentId'] if mine else 'system')
                status = str(rec.get('status') or '').upper()
                if rec.get('quarantineStatus'):
                    status += f" / {str(rec['quarantineStatus']).upper()}"
            _write_discovery_event(agent_id, 'registry_record_changed', {
                'platform': registry_source.PLATFORM, 'event': kinds.get((rarn, rid), ''),
                'registry': reg['name'] or rarn, 'recordId': rid,
                'record': (rec or {}).get('displayName') or (rec or {}).get('name') or rid,
                'status': status,
            }, severity='warning' if 'QUARANTINED' in status else 'info')
        except Exception as e:  # noqa: BLE001
            logger.warning(f'Registry event for {rid} failed: {type(e).__name__}: {e}')
            failures.extend({'itemIdentifier': m} for m in mids if m)
    if touched:
        _recompute_operating_status(touched, actor='registry')
        # A quarantine (or its listing) changes who the gate lets through.
        if ENFORCEMENT_WRITE_ENABLED:
            try:
                apply_enforcement(trigger='registry')
            except Exception as e:  # noqa: BLE001
                logger.warning(f'gate re-apply after registry events failed: {type(e).__name__}')
    return {'batchItemFailures': failures}


def sync_agent_registry() -> dict:
    """Read every enabled registry and reconcile its records into LISTING# rows."""
    p = registry_source.PLATFORM
    run = {'found': 0, 'new': 0, 'refreshed': 0, 'inactivated': 0, 'error': ''}
    _LAST_SYNC_OUTCOME.pop(p, None)
    if DISCOVERY_MODE == 'scan':
        _record_sync_outcome(p, 'skipped', '', 'Off (discoveryMode=scan)', details={
            'reason': 'Deployed with -c discoveryMode=scan, so no registry is read.',
            'enableWith': '-c discoveryMode=hybrid'})
        return {'platform': p, 'skipped': 'discoveryMode=scan', 'syncedAt': _now()}
    missing = _registry_sdk_missing()
    if missing:
        _record_sync_outcome(p, 'skipped', '', 'Waiting for a newer Lambda runtime SDK',
                             details={'reason': missing})
        return {'platform': p, 'skipped': missing, 'syncedAt': _now()}
    touched: set = set()
    try:
        cfg, registries = _registry_config()
        active = [r for r in registries if r.get('enabled')] if cfg.get('enabled', True) else []
        index = registry_source.join_index(_info_rows())
        existing = _listing_rows()
        # Rows of registries removed or disabled since the last sync, normally already dropped by
        # the save; repeated here so a failed delete then cannot leave them counting.
        stale = registry_source.rows_to_drop(existing, [r['arn'] for r in active])
        _apply_listing_changes([], stale)
        touched |= {k['agentId'] for k in stale}
        now = _now()
        per_registry, unmatched, errors, tools = [], [], [], []
        totals = {'records': 0, 'matched': 0, 'unmatched': 0, 'tools': 0, 'agentsFromRegistry': 0}
        # Registry-only agents (EKS deployments, Quick, DevOps Agent spaces, manual records): seen
        # this run, and the registries whose complete listing gives authority to retire the rest.
        registry_agents_seen, registries_read = set(), set()
        for reg in active:
            parsed = registry_source.parse_registry_arn(reg['arn']) or {}
            entry = {'arn': reg['arn'], 'region': parsed.get('region', ''),
                     'account': parsed.get('account', '')}
            try:
                client = _registry_client(entry['region'])
                entry.update(_registry_summary(client, reg['arn']))
                records = _list_all_records(client, reg['arn'])
            except Exception as e:  # noqa: BLE001
                # This registry's rows are kept: an unreadable registry proves nothing removed.
                entry['error'] = f'{type(e).__name__}: {e}'[:300]
                errors.append(f"{entry.get('name') or reg['arn']}: {entry['error']}")
                per_registry.append(entry)
                continue
            # Outside the try: a failed metadata read must not discard the listing just read.
            _attach_platform_ids(client, reg['arn'], records, index)
            registries_read.add(reg['arn'])
            for rec in records:
                rtype = str(rec.get('recordType') or '').upper()
                if rtype in ('GATEWAY', 'MCP', 'SKILL') and len(tools) < registry_source.UNMATCHED_MAX:
                    tools.append(registry_source.tool_entry({**reg, **entry}, rec))
                aid = _ensure_registry_agent({**reg, **entry}, rec, index, now)
                if aid:
                    registry_agents_seen.add(aid)
                    touched.add(aid)
                    totals['agentsFromRegistry'] += 1
            diff = registry_source.reconcile({**reg, **entry}, records, index, existing, now)
            _apply_listing_changes(diff['put'], diff['delete'])
            touched |= diff['touched']
            old_ids = {registry_source._record_id_of(r) for r in existing
                       if r.get('registryArn') == reg['arn']}
            run['new'] += sum(1 for r in diff['put'] if r['recordId'] not in old_ids)
            run['refreshed'] += sum(1 for r in diff['put'] if r['recordId'] in old_ids)
            run['inactivated'] += sum(1 for k in diff['delete']
                                      if k['sk'].rsplit('#', 1)[-1] not in
                                      {r['recordId'] for r in diff['put']})
            entry.update(diff['stats'])
            # Flat string: _sanitize_details keeps one level of record fields, not nested maps.
            entry['byStatus'] = ', '.join(f'{k} {v}' for k, v in sorted(diff['stats']['byStatus'].items()))
            entry['lastSyncAt'] = now
            per_registry.append(entry)
            unmatched.extend(diff['unmatched'])
            for k in ('records', 'matched', 'unmatched', 'tools'):
                totals[k] += diff['stats'][k]
        # Retire registry-only agents whose record is gone, but only within registries read in
        # full this run: an unreadable registry proves nothing was removed.
        if registries_read:
            retired: list = []
            _inactivate_missing(p, registry_agents_seen, scopes_read=registries_read,
                                scope_field='registryArn', inactivated_ids=retired)
            touched |= set(retired)
        run['found'] = totals['records']
        status = 'error' if errors and len(errors) == len(active) else 'partial' if errors else 'ok'
        if not active:
            status, summary = 'skipped', 'No registry configured'
        else:
            summary = (f"{totals['records']} record(s) in {len(active)} registr"
                       f"{'y' if len(active) == 1 else 'ies'}: {totals['matched']} matched, "
                       f"{totals['unmatched']} listed but not discovered, {totals['tools']} tool(s)"
                       + (f", {totals['agentsFromRegistry']} agent(s) only the registry sees"
                          if totals['agentsFromRegistry'] else ''))
            if errors:
                summary += f'; {len(errors)} unreadable'
        _record_sync_outcome(p, status, '; '.join(errors)[:500], summary, details={
            'registries': per_registry,
            'notDiscovered': unmatched[:registry_source.UNMATCHED_MAX],
            'notDiscoveredCount': totals['unmatched'],
            'tools': tools,
            'toolsCount': totals['tools'],
            'agentsFromRegistry': totals['agentsFromRegistry'],
            'discoveryMode': DISCOVERY_MODE,
        })
        result = {'platform': p, 'registries': len(active), **totals, 'syncedAt': _now()}
        if errors:
            result['warnings'] = errors
        return result
    except Exception as e:  # noqa: BLE001
        logger.error(f'Agent Registry sync failed: {e}')
        run['error'] = f'{type(e).__name__}: {e}'[:500]
        _record_sync_outcome(p, 'error', run['error'], 'Registry sync failed')
        return {'platform': p, 'error': str(e), 'syncedAt': _now()}
    finally:
        _write_run_event(p, run)
        if touched:
            _recompute_operating_status(touched, actor='registry')


def _paged(call, key, **kw) -> list:
    out, token = [], None
    while True:
        resp = call(**({**kw, 'nextToken': token} if token else kw))
        out.extend(resp.get(key) or [])
        token = resp.get('nextToken')
        if not token:
            return out


def _enforcement_facts_in(client, account: str, region: str, now: str, eks_wanted: dict | None = None) -> tuple[dict, list]:
    """Per-agent identity facts and gateway rows for one account and Region. Raises on failure,
    so the caller can tell an unreadable scope from an empty one."""
    facts: dict = {}
    for h in _paged(client.list_harnesses, 'harnesses'):
        d = client.get_harness(harnessId=h.get('harnessId') or h.get('harnessName'))
        d = d.get('harness') or d
        arn = d.get('arn') or h.get('arn') or ''
        if arn:
            facts[arn] = {'kind': 'harness', 'roleArn': d.get('executionRoleArn') or '',
                          'gateways': enforcement_coverage.harness_gateways(d),
                          # For the compliance guardrail check: a guardrail set on the harness model.
                          'modelParams': ((((d.get('model') or {}).get('bedrockModelConfig')) or {})
                                          .get('additionalParams')) or {}}
    for r in _paged(client.list_agent_runtimes, 'agentRuntimes'):
        if str(r.get('agentRuntimeName') or '').startswith('harness_'):
            continue  # a harness's backing runtime; the harness is the agent
        d = client.get_agent_runtime(agentRuntimeId=r['agentRuntimeId'])
        arn = d.get('agentRuntimeArn') or r.get('agentRuntimeArn') or ''
        if arn:
            facts[arn] = {'kind': 'runtime', 'roleArn': d.get('roleArn') or '',
                          'templateArn': d.get('workloadIdentityTemplateArn') or '',
                          'platformVersion': d.get('platformVersion') or ''}
    gateways = []
    for g in _paged(client.list_gateways, 'items'):
        d = client.get_gateway(gatewayIdentifier=g['gatewayId'])
        gateways.append(enforcement_coverage.gateway_row(d, account, region, now))
    # EKS Pod Identity associations: the role (and IAM workload identity) of each service account,
    # which is how an EKS agent is identified. Only what AWS Agent Registry found is read: the
    # cluster and namespace of each registry EKS agent, and the service account named after its
    # deployment. Other pods in the account are never read, so they cannot affect any agent's
    # coverage. Best effort, like the engines below: a member role without the EKS reads still gets
    # its AgentCore coverage.
    wanted = (eks_wanted or {}).get(f'{account}/{region}') or {}
    try:
        eks = client._flowamp_eks if wanted else None
        for (cluster, namespace), names in sorted(wanted.items()):
            for a in _paged(eks.list_pod_identity_associations, 'associations',
                            clusterName=cluster, namespace=namespace):
                if a.get('serviceAccount') not in names:
                    continue
                d = (eks.describe_pod_identity_association(clusterName=cluster, associationId=a['associationId'])
                     .get('association') or {})
                key = f"{account}/{region}/{cluster}/{d.get('namespace')}/{d.get('serviceAccount')}"
                facts['eks:' + key] = {'kind': 'eks', 'roleArn': d.get('roleArn') or '',
                                       'templateArn': ((d.get('workloadIdentityConfig') or {}).get('workloadIdentityTemplateArn') or ''),
                                       'serviceAccount': d.get('serviceAccount') or '', 'cluster': cluster}
        # Marks this scope's EKS as read in full: only then is a missing association a finding.
        if wanted:
            facts[f'eksread:{account}/{region}'] = {}
    except Exception as e:  # noqa: BLE001
        logger.info(f'EKS Pod Identity read unavailable in {account}/{region}: {type(e).__name__}')
    # Policy engines, so an operator can pick one for a gateway. Rows share the sentinel partition.
    # Best effort: a member role without ListPolicyEngines (an older StackSet) must not cost the
    # account its agent coverage, which needs only the reads above.
    try:
        for pe in _paged(client.list_policy_engines, 'policyEngines'):
            gateways.append(enforcement_coverage.engine_row(pe, account, region, now))
    except Exception as e:  # noqa: BLE001
        logger.info(f'ListPolicyEngines unavailable in {account}/{region}: {type(e).__name__}')
    return facts, gateways


def sync_enforcement_coverage() -> dict:
    """Record, per agent, whether FlowAMP's approve/deny can be enforced at AgentCore Gateway and
    on what identity, plus every gateway as an enforcement point. Read-only: nothing here writes
    to the accounts it reads.

    Scopes are this account plus, with org discovery on, every member account whose discovery
    role can be assumed, in this Region and the org discovery Regions. Agents in a scope that
    could not be read keep their stored coverage; gateways there keep their rows.
    """
    p = 'enforcement'
    run = {'found': 0, 'new': 0, 'refreshed': 0, 'inactivated': 0, 'error': ''}
    _LAST_SYNC_OUTCOME.pop(p, None)
    now = _now()
    facts: dict = {}
    gateways: list = []
    read_scopes, errors = set(), []
    try:
        info_rows = _info_rows()
        # The EKS agents AWS Agent Registry found, by scope: {acct/region: {(cluster, ns): {deployments}}}.
        eks_wanted: dict = {}
        for info in info_rows:
            if info.get('platform') != 'agent-registry':
                continue
            k = enforcement_coverage.eks_key((info.get('platformMetadata') or {}).get('sourceId') or info.get('platformArn'))
            if k:
                acct, region, cluster, ns, name = k.split('/')
                eks_wanted.setdefault(f'{acct}/{region}', {}).setdefault((cluster, ns), set()).add(name)
        own = boto3.client('sts').get_caller_identity()['Account']
        sessions = [(own, None)]
        if ORG_DISCOVERY_ENABLED:
            try:
                mgmt = _management_account_id()
                for acct in _org_account_map():
                    if acct != own:
                        sessions.append((acct, _assume_discovery_session(acct, mgmt)))
            except Exception as e:  # noqa: BLE001
                errors.append(f'organization: {type(e).__name__}')
        for acct, session in sessions:
            if acct != own and session is None:
                errors.append(f'{acct}: discovery role not assumable')
                continue
            for region in REGISTRY_SUGGEST_REGIONS:
                try:
                    client = (session.client('bedrock-agentcore-control', region_name=region) if session
                              else boto3.client('bedrock-agentcore-control', region_name=region))
                    try:
                        client._flowamp_eks = (session.client('eks', region_name=region) if session
                                               else boto3.client('eks', region_name=region))
                    except Exception:  # noqa: BLE001
                        client._flowamp_eks = None
                    f, g = _enforcement_facts_in(client, acct, region, now, eks_wanted)
                    facts.update(f)
                    gateways.extend(g)
                    read_scopes.add(f'{acct}/{region}')
                except Exception as e:  # noqa: BLE001
                    code = ((getattr(e, 'response', None) or {}).get('Error') or {}).get('Code') or type(e).__name__
                    errors.append(f'{acct}/{region}: {code}')
        engine_rows = [g for g in gateways if g['sk'].startswith(enforcement_coverage.ENGINE_PREFIX)]
        gateways = [g for g in gateways if g['sk'].startswith(enforcement_coverage.GATEWAY_PREFIX)]
        roles = enforcement_coverage.role_counts(facts)
        counts: dict = {}
        for info in info_rows:
            aid = str(info.get('agentId') or '')
            if aid.startswith(('compliance:', 'aop:', 'access:')):
                continue
            arn = str(info.get('platformArn') or '')
            parts = arn.split(':')
            scope = f'{parts[4]}/{parts[3]}' if len(parts) > 5 else ''
            fact = facts.get(arn) if scope in read_scopes else None
            if info.get('platform') == 'agent-registry':
                eks_assoc = {k[4:]: v for k, v in facts.items() if k.startswith('eks:')}
                eks_scope = '/'.join(enforcement_coverage.eks_key(
                    (info.get('platformMetadata') or {}).get('sourceId') or arn).split('/')[:2])
                if f'eksread:{eks_scope}' not in facts:
                    counts['kept'] = counts.get('kept', 0) + 1
                    continue  # EKS in its account was not readable: keep what is stored
                fact = enforcement_coverage.eks_fact(info, eks_assoc)
            cov = enforcement_coverage.classify(info, fact, roles, now)
            if cov is None:
                counts['kept'] = counts.get('kept', 0) + 1
                continue
            counts[cov['status']] = counts.get(cov['status'], 0) + 1
            old = info.get('enforcementCoverage') or {}
            if {k: v for k, v in old.items() if k != 'checkedAt'} == {k: v for k, v in cov.items() if k != 'checkedAt'}:
                continue
            table.update_item(Key={'agentId': aid, 'sk': 'INFO'},
                              UpdateExpression='SET enforcementCoverage = :c',
                              ExpressionAttributeValues={':c': cov})
            run['refreshed'] += 1
        # Gateways: replace the rows of every scope read in full; leave unread scopes alone.
        from boto3.dynamodb.conditions import Key
        held = table.query(KeyConditionExpression=Key('agentId').eq(enforcement_coverage.SENTINEL_PK)).get('Items', [])
        seen = {g['sk'] for g in gateways + engine_rows}
        for row in held:
            if f"{row.get('account')}/{row.get('region')}" in read_scopes and row['sk'] not in seen:
                table.delete_item(Key={'agentId': row['agentId'], 'sk': row['sk']})
        for g in gateways + engine_rows:
            table.put_item(Item=g)
        run['found'] = len(facts)
        engines = sum(1 for g in gateways if g['policyEngineArn'])
        summary = (f"{counts.get('ready', 0)} ready, {counts.get('needs-setup', 0)} need setup, "
                   f"{counts.get('unsupported', 0)} unsupported, {counts.get('out-of-scope', 0)} out of scope"
                   + (f", {counts['kept']} not readable (previous result kept)" if counts.get('kept') else '')
                   + f"; {len(gateways)} gateway(s), {engines} with a policy engine")
        status = 'partial' if errors else 'ok'
        _record_sync_outcome(p, status, '; '.join(errors)[:500], summary, details={
            'scopesRead': sorted(read_scopes), 'scopesUnreadable': errors[:50],
            'gateways': len(gateways), 'gatewaysWithEngine': engines, **{f'agents_{k}': v for k, v in counts.items()},
        })
        out = {'platform': p, 'agents': counts, 'gateways': len(gateways), 'syncedAt': now}
        if errors:
            out['warnings'] = errors
        return out
    except Exception as e:  # noqa: BLE001
        logger.error(f'Enforcement coverage failed: {e}')
        run['error'] = f'{type(e).__name__}: {e}'[:500]
        _record_sync_outcome(p, 'error', run['error'], 'Enforcement coverage failed')
        return {'platform': p, 'error': str(e), 'syncedAt': now}
    finally:
        _write_run_event(p, run)


def _paged_caps(call, key, **kw) -> list:
    """Pagination for the APIs that spell the token NextToken (Security Hub, Config)."""
    out, token = [], None
    while True:
        resp = call(**({**kw, 'NextToken': token} if token else kw))
        out.extend(resp.get(key) or [])
        token = resp.get('NextToken')
        if not token:
            return out


# Security Hub controls that describe AI resources: AgentCore and Bedrock.
_SH_FILTERS = {
    'RecordState': [{'Value': 'ACTIVE', 'Comparison': 'EQUALS'}],
    'WorkflowStatus': [{'Value': 'SUPPRESSED', 'Comparison': 'NOT_EQUALS'}],
    'ProductName': [{'Value': 'Security Hub', 'Comparison': 'EQUALS'}],
    'ComplianceSecurityControlId': [{'Value': 'BedrockAgentCore.', 'Comparison': 'PREFIX'},
                                    {'Value': 'Bedrock.', 'Comparison': 'PREFIX'}],
}
# AWS Config rule evaluations that Config sends to Security Hub, on AgentCore resources: how
# conformance pack results from every member account reach the Security Hub administrator.
_SH_CONFIG_FILTERS = {
    'RecordState': [{'Value': 'ACTIVE', 'Comparison': 'EQUALS'}],
    'WorkflowStatus': [{'Value': 'SUPPRESSED', 'Comparison': 'NOT_EQUALS'}],
    'ProductName': [{'Value': 'Config', 'Comparison': 'EQUALS'}],
    'ResourceId': [{'Value': 'arn:aws:bedrock-agentcore:', 'Comparison': 'PREFIX'}],
}


def _standard_id(arn: str) -> str:
    # arn:aws:securityhub:<region>::standards/<id>/v/<v>  ->  <id>/v/<v>, as findings name it
    tail = str(arn or '').split('::', 1)[-1]
    return tail.replace('standards/', '', 1)


def _enabled_standards_by_scope(scopes, own: str, region: str) -> dict:
    """{(account, region): {'ids': set, 'exact': bool}} for every scope findings came from.

    Findings keep naming a disabled standard until the control is next evaluated, so the enabled
    set is read per account and Region, best source first:
      1. the account itself (GetEnabledStandards): this account directly, a member account through
         ORG_DISCOVERY_ROLE_NAME, which needs securityhub:GetEnabledStandards (member template);
      2. the organization's central configuration policy for the account, readable by the
         delegated administrator from its home Region. Not exact: service-managed standards
         (AWS Control Tower) are never in a policy, so compliance_evidence.keep_standard keeps them;
      3. neither: the scope is left out and its findings keep every standard they name.
    Everything here is read-only and best effort; a failure only narrows what is filtered."""
    out, sessions, policies = {}, {}, {}

    def enabled_via(client_factory, reg):
        sh = client_factory('securityhub', region_name=reg)
        return {_standard_id(x.get('StandardsArn')) for x in
                _paged_caps(sh.get_enabled_standards, 'StandardsSubscriptions')
                if x.get('StandardsStatus') in ('READY', 'INCOMPLETE', 'PENDING')}

    def member_session(acct):
        if acct not in sessions:
            sessions[acct] = None
            if ORG_DISCOVERY_ENABLED:
                try:
                    c = boto3.client('sts').assume_role(
                        RoleArn=f"arn:aws:iam::{acct}:role/{ORG_DISCOVERY_ROLE_NAME}",
                        RoleSessionName='flowamp-compliance-evidence')['Credentials']
                    sessions[acct] = _AssumedSession(c)
                except Exception as e:  # noqa: BLE001
                    logger.info(f'standards: cannot assume into {acct}: {type(e).__name__}')
        return sessions[acct]

    def policy_standards(acct):
        if acct not in policies:
            policies[acct] = None
            try:
                sh = boto3.client('securityhub', region_name=region)
                assoc = sh.get_configuration_policy_association(Target={'AccountId': acct})
                pid = assoc.get('ConfigurationPolicyId') or ''
                if pid and pid != 'SELF_MANAGED_SECURITY_HUB' and assoc.get('AssociationStatus') == 'SUCCESS':
                    hub = (sh.get_configuration_policy(Identifier=pid).get('ConfigurationPolicy') or {}).get('SecurityHub') or {}
                    if hub.get('ServiceEnabled', True):
                        policies[acct] = {_standard_id(a) for a in hub.get('EnabledStandardIdentifiers') or []}
            except Exception as e:  # noqa: BLE001
                logger.info(f'standards: no central configuration policy readable for {acct}: {type(e).__name__}')
        return policies[acct]

    for acct, reg in sorted(scopes):
        if not acct or not reg:
            continue
        try:
            if acct == own:
                out[(acct, reg)] = {'ids': enabled_via(boto3.client, reg), 'exact': True}
                continue
            sess = member_session(acct)
            if sess is not None:
                out[(acct, reg)] = {'ids': enabled_via(sess.client, reg), 'exact': True}
                continue
        except Exception as e:  # noqa: BLE001
            logger.info(f'standards: GetEnabledStandards failed for {acct}/{reg}: {type(e).__name__}')
        ids = policy_standards(acct)
        if ids is not None:
            out[(acct, reg)] = {'ids': ids, 'exact': False}
    return out


def _agent_account(info: dict) -> str:
    parts = str(info.get('platformArn') or '').split(':')
    return parts[4] if len(parts) > 5 else str((info.get('platformMetadata') or {}).get('accountId') or '')


def sync_compliance_evidence() -> dict:
    """Join AWS Security Hub CSPM findings and AWS Config conformance pack results to agents.

    Read-only. Per agent, one EVIDENCE row (every item with its source) and a compact
    `complianceSummary` on the INFO row; per account, one row per conformance pack and one for the
    account-level Security Hub AI controls. Everything per resource comes from Security Hub in this
    account, which sees every member account when it is the Security Hub administrator: its own
    control findings, and the conformance pack evaluations AWS Config sends to it. Config is read
    here only for this account's pack summaries and as the rule-to-pack reference. Agents in an
    account no source covered keep what they had.
    """
    p = 'compliance-evidence'
    run = {'found': 0, 'new': 0, 'refreshed': 0, 'inactivated': 0, 'error': ''}
    _LAST_SYNC_OUTCOME.pop(p, None)
    now = _now()
    region = os.environ.get('AWS_REGION', 'us-east-1')
    errors, account_rows = [], []
    per_agent: dict = {}
    covered: set = set()
    try:
        own = boto3.client('sts').get_caller_identity()['Account']
        info_rows = [i for i in _info_rows()
                     if not str(i.get('agentId', '')).startswith(('compliance:', 'aop:', 'access:'))]
        idx = compliance_evidence.index_resources(info_rows)

        def merge(src):
            for a, items in src.items():
                per_agent.setdefault(a, []).extend(items)

        # Conformance packs in this account: the account-level summary, and the reference for
        # which pack (and framework controls) a rule belongs to in every account.
        pack_rules: dict = {}
        try:
            cfg = boto3.client('config', region_name=region)
            packs = [c['ConformancePackName'] for c in _paged_caps(cfg.describe_conformance_packs, 'ConformancePackDetails')]
            for pack in packs:
                pack_rules[pack] = _paged_caps(cfg.describe_conformance_pack_compliance,
                                               'ConformancePackRuleComplianceList', ConformancePackName=pack)
                account_rows.append(compliance_evidence.pack_summary(pack, pack_rules[pack], own, region, now))
        except Exception as e:  # noqa: BLE001
            errors.append(f'Config conformance packs: {type(e).__name__}')
        rule_packs = compliance_evidence.pack_rule_map(pack_rules)
        try:
            sh = boto3.client('securityhub', region_name=region)
            findings = _paged_caps(sh.get_findings, 'Findings', Filters=_SH_FILTERS, MaxResults=100)
            enabled = _enabled_standards_by_scope({(f.get('AwsAccountId') or '', f.get('Region') or '')
                                                   for f in findings}, own, region)
            agents_sh, accounts_sh = compliance_evidence.from_securityhub(findings, idx, enabled)
            merge(agents_sh)
            cfg_findings = _paged_caps(sh.get_findings, 'Findings', Filters=_SH_CONFIG_FILTERS, MaxResults=100)
            merge(compliance_evidence.from_config_findings(cfg_findings, idx, rule_packs))
            covered |= ({f.get('AwsAccountId') for f in findings + cfg_findings if f.get('AwsAccountId')} | {own})
            for scope, items in accounts_sh.items():
                acct, reg = (scope.split('/') + [''])[:2]
                account_rows.append({'agentId': compliance_evidence.SENTINEL_PK, 'sk': f'SH#{acct}#{reg}',
                                     'account': acct, 'region': reg, 'items': items[:200], 'checkedAt': now})
        except Exception as e:  # noqa: BLE001
            errors.append(f'Security Hub: {type(e).__name__}')
        # Account-level enforced guardrails (apply to every model call in the account).
        enforced = set()
        try:
            br = boto3.client('bedrock', region_name=region)
            if br.list_enforced_guardrails_configuration().get('guardrailsConfig'):
                enforced.add(own)
        except Exception as e:  # noqa: BLE001
            logger.info(f'enforced guardrail read unavailable: {type(e).__name__}')
        written = 0
        for info in info_rows:
            aid = info['agentId']
            native = compliance_evidence.native_checks(info, enforced, now)
            if _agent_account(info) not in covered:
                # No AWS source read this account: keep its AWS evidence, refresh only FlowAMP's.
                held = table.get_item(Key={'agentId': aid, 'sk': compliance_evidence.EVIDENCE_SK}).get('Item') or {}
                items = [i for i in (held.get('items') or []) if i.get('source') != 'flowamp'] + native
            else:
                items = per_agent.get(aid, []) + native
            table.put_item(Item={'agentId': aid, 'sk': compliance_evidence.EVIDENCE_SK, 'items': items,
                                 'checkedAt': now})
            table.update_item(Key={'agentId': aid, 'sk': 'INFO'},
                              UpdateExpression='SET complianceSummary = :c',
                              ExpressionAttributeValues={':c': {**compliance_evidence.summarize(items), 'checkedAt': now}})
            written += 1
        for row in account_rows:
            table.put_item(Item=json.loads(json.dumps(row, default=str)))
        # Account rows this run did not rewrite (an account or Region that stopped reporting, a
        # deleted pack) would otherwise stay on the Compliance page forever. Only for a source
        # read in full this run: a failed read keeps what it had.
        prefixes = [px for px, label in (('SH#', 'Security Hub'), ('PACK#', 'Config conformance packs'))
                    if not any(e.startswith(label) for e in errors)]
        if prefixes:
            from boto3.dynamodb.conditions import Key
            held, kw = [], {'KeyConditionExpression': Key('agentId').eq(compliance_evidence.SENTINEL_PK)}
            while True:
                page = table.query(**kw)
                held.extend(page.get('Items', []))
                if not page.get('LastEvaluatedKey'):
                    break
                kw['ExclusiveStartKey'] = page['LastEvaluatedKey']
            for row in compliance_evidence.stale_account_rows(held, {r['sk'] for r in account_rows}, prefixes):
                table.delete_item(Key={'agentId': row['agentId'], 'sk': row['sk']})
        run['found'] = written
        # Evidence is a status input (Blocked / Attention): re-evaluate, and keep the gate in step.
        changed = [i['agentId'] for i in info_rows]
        _recompute_operating_status(changed, actor='compliance-evidence')
        if ENFORCEMENT_WRITE_ENABLED:
            try:
                apply_enforcement(trigger='compliance evidence')
            except Exception as e:  # noqa: BLE001
                logger.warning(f'gate re-apply after compliance evidence failed: {type(e).__name__}')
        withdata = sum(1 for a in per_agent if per_agent[a])
        summary = (f"{withdata} agent(s) with evidence, {written} updated; "
                   f"{sum(1 for r in account_rows if r['sk'].startswith('PACK#'))} conformance pack(s)"
                   + (f"; unreadable: {', '.join(errors)}" if errors else ''))
        _record_sync_outcome(p, 'partial' if errors else 'ok', '; '.join(errors)[:500], summary,
                             details={'accountsCovered': sorted(covered)})
        return {'platform': p, 'agentsWithEvidence': withdata, 'agentsUpdated': written,
                'packs': [r['pack'] for r in account_rows if r['sk'].startswith('PACK#')],
                'syncedAt': now, **({'warnings': errors} if errors else {})}
    except Exception as e:  # noqa: BLE001
        logger.error(f'Compliance evidence failed: {e}')
        run['error'] = f'{type(e).__name__}: {e}'[:500]
        _record_sync_outcome(p, 'error', run['error'], 'Compliance evidence failed')
        return {'platform': p, 'error': str(e), 'syncedAt': now}
    finally:
        _write_run_event(p, run)


def _evaluations_in(factory, region: str) -> tuple[dict, list]:
    """({'configs', 'batches', 'scores'}, errors) in one account and Region. `factory(service,
    region)` returns a client in that account. Each part is read on its own: a part that fails is
    left out of the result (the caller keeps what it stored before) and named in `errors`, so a
    missing permission or a throttle never replaces good data with an empty list."""
    ev = evaluations_source
    parts, errors = {}, []

    def code_of(e):
        return ((getattr(e, 'response', None) or {}).get('Error') or {}).get('Code') or type(e).__name__

    try:
        ctrl = factory('bedrock-agentcore-control', region)
        configs = []
        # These two list APIs page with a lowercase nextToken.
        for c in _paged(ctrl.list_online_evaluation_configs, 'onlineEvaluationConfigs')[:100]:
            try:
                c = {**c, **ctrl.get_online_evaluation_config(onlineEvaluationConfigId=c['onlineEvaluationConfigId'])}
            except Exception:  # noqa: BLE001 - the summary still names it
                pass
            configs.append(ev.summarize_online(c))
        parts['configs'] = configs
    except Exception as e:  # noqa: BLE001
        errors.append(f'online configs: {code_of(e)}')
    try:
        data = factory('bedrock-agentcore', region)
        batches = []
        for b in _paged(data.list_batch_evaluations, 'batchEvaluations')[:50]:
            try:
                b = {**b, **data.get_batch_evaluation(batchEvaluationId=b['batchEvaluationId'])}
            except Exception:  # noqa: BLE001
                pass
            batches.append(ev.summarize_batch(b))
        parts['batches'] = batches
    except Exception as e:  # noqa: BLE001
        errors.append(f'batch runs: {code_of(e)}')
    try:
        cw = factory('cloudwatch', region)
        metrics = _paged_caps(cw.list_metrics, 'Metrics', Namespace=ev.METRIC_NAMESPACE)
        queries, meta = ev.metric_queries(metrics)
        now = datetime.now(timezone.utc)
        results = []
        for i in range(0, len(queries), 500):
            results += cw.get_metric_data(MetricDataQueries=queries[i:i + 500], StartTime=now - timedelta(days=1),
                                          EndTime=now, ScanBy='TimestampDescending').get('MetricDataResults', [])
        parts['scores'] = ev.scores_from(results, meta)
    except Exception as e:  # noqa: BLE001
        errors.append(f'scores: {code_of(e)}')
    for err in errors:
        logger.warning(f'evaluations in {region}: {err}')
    return parts, errors


def sync_evaluations() -> dict:
    """Read AgentCore Evaluations (online configs, batch runs, 24h scores) in this account and every
    member account the discovery role can enter, in this Region and the org discovery Regions.
    One row per account and Region under FLOWAMP_EVALS. Read-only on the accounts it reads.

    A part that could not be read keeps its previously stored value and makes the run 'partial'.
    Rows of accounts no longer in the organization are deleted when the account list was read."""
    p = 'evaluations'
    run = {'found': 0, 'new': 0, 'refreshed': 0, 'inactivated': 0, 'error': ''}
    _LAST_SYNC_OUTCOME.pop(p, None)
    now, errors, written = _now(), [], 0
    try:
        own = boto3.client('sts').get_caller_identity()['Account']
        sessions = [(own, None)]
        org_accounts = None
        if ORG_DISCOVERY_ENABLED:
            try:
                mgmt = _management_account_id()
                org_accounts = set(_org_account_map())
                sessions += [(a, _assume_discovery_session(a, mgmt)) for a in sorted(org_accounts) if a != own]
            except Exception as e:  # noqa: BLE001
                errors.append(f'organization: {type(e).__name__}')
        held = {r['sk']: r for r in _query_partition(evaluations_source.SENTINEL_PK)}
        for acct, session in sessions:
            if acct != own and session is None:
                errors.append(f'{acct}: discovery role not assumable')
                continue
            factory = ((lambda svc, reg, s=session: s.client(svc, region_name=reg)) if session
                       else (lambda svc, reg: boto3.client(svc, region_name=reg)))
            for region in REGISTRY_SUGGEST_REGIONS:
                parts, part_errors = _evaluations_in(factory, region)
                prev = held.get(f'EVALS#{acct}#{region}') or {}
                row = evaluations_source.scope_row(
                    acct, region, *(parts.get(k, prev.get(k) or []) for k in ('configs', 'batches', 'scores')), now)
                if part_errors:
                    row['errors'] = part_errors
                    errors.extend(f'{acct}/{region}: {e}' for e in part_errors)
                table.put_item(Item=json.loads(json.dumps(row, default=str), parse_float=Decimal))
                written += 1
                run['found'] += len(row['configs']) + len(row['batches'])
        if org_accounts is not None:
            keep = org_accounts | {own}
            for sk, r in held.items():
                if sk.startswith('EVALS#') and r.get('account') not in keep:
                    table.delete_item(Key={'agentId': evaluations_source.SENTINEL_PK, 'sk': sk})
        summary = f'{run["found"]} evaluation config(s) and run(s) across {written} account Region(s)'
        _record_sync_outcome(p, 'partial' if errors else 'ok', '; '.join(errors)[:500], summary)
        return {'platform': p, 'scopes': written, 'found': run['found'], 'syncedAt': now,
                **({'warnings': errors} if errors else {})}
    except Exception as e:  # noqa: BLE001
        run['error'] = f'{type(e).__name__}: {e}'[:500]
        _record_sync_outcome(p, 'error', run['error'], 'Evaluations sync failed')
        return {'platform': p, 'error': str(e), 'syncedAt': now}
    finally:
        _write_run_event(p, run)


def _query_partition(pk: str) -> list:
    from boto3.dynamodb.conditions import Key
    items, kw = [], {'KeyConditionExpression': Key('agentId').eq(pk)}
    while True:
        page = table.query(**kw)
        items.extend(page.get('Items', []))
        if not page.get('LastEvaluatedKey'):
            return items
        kw['ExclusiveStartKey'] = page['LastEvaluatedKey']


FINOPS_COLLECTOR_FN = os.environ.get('FINOPS_COLLECTOR_FN', '')
FINOPS_MIN_INTERVAL_SECONDS = 120


def _request_finops_refresh() -> dict:
    """Start the Cost Explorer collector now (asynchronously). Every run makes billed Cost Explorer
    requests in each account with agents, so a second request within FINOPS_MIN_INTERVAL_SECONDS
    reports the run already in progress instead of starting another."""
    if not FINOPS_COLLECTOR_FN:
        return {'platform': 'finops', 'error': 'The Cost Explorer collector is not deployed (enableCostExplorer=false).'}
    key = {'agentId': PLATFORM_SENTINEL_PK, 'sk': 'PLATFORM#finops'}
    now = datetime.now(timezone.utc)
    last = (table.get_item(Key=key).get('Item') or {}).get('lastRequestedAt', '')
    try:
        recent = last and (now - datetime.fromisoformat(last.replace('Z', '+00:00'))).total_seconds() < FINOPS_MIN_INTERVAL_SECONDS
    except ValueError:
        recent = False
    if recent:
        return {'platform': 'finops', 'status': 'already-running', 'requestedAt': last}
    table.update_item(Key=key, UpdateExpression='SET lastRequestedAt = :t, platformId = :p',
                      ExpressionAttributeValues={':t': now.strftime('%Y-%m-%dT%H:%M:%SZ'), ':p': 'finops'})
    boto3.client('lambda').invoke(FunctionName=FINOPS_COLLECTOR_FN, InvocationType='Event', Payload=b'{}')
    return {'platform': 'finops', 'status': 'started'}


def run_discovery(platforms: list[str] | None = None) -> list[dict]:
    """Run discovery for specified platforms (or all if None)."""
    global _MANUAL_INDEX
    _MANUAL_INDEX = None    # re-read per run: a warm Lambda must see records registered since
    targets = platforms or list(CONNECTORS.keys())
    results = []
    for p in targets:
        if p == 'finops':
            # Only on request (the Cost page's Refresh): the collector has its own daily schedule.
            results.append(_request_finops_refresh())
            continue
        if p not in CONNECTORS:
            results.append({'platform': p, 'error': f'Unknown platform: {p}'})
            continue
        if p == registry_source.PLATFORM:
            results.append(sync_agent_registry())
            continue
        if p == 'compliance-evidence':
            results.append(sync_compliance_evidence())
            continue
        if p == 'evaluations':
            results.append(sync_evaluations())
            continue
        if p == 'enforcement':
            results.append(sync_enforcement_coverage())
            # Coverage may have changed who is identifiable; keep the applied gate in step.
            if ENFORCEMENT_WRITE_ENABLED:
                results.append({'platform': 'enforcement-apply', **apply_enforcement(trigger='sync')})
            continue
        # Native discovery is ceded to the AgentCore scanner when it is deployed, so the two never
        # double-write native agents. An explicit `platforms=['native']` request still reports the
        # skip rather than doing nothing.
        if p == 'native' and not NATIVE_DISCOVERY_ENABLED:
            results.append({
                'platform': p,
                'skipped': 'native discovery is owned by the AgentCore discovery-scanner',
                'syncedAt': _now(),
            })
            # A tile that never runs still has to explain itself, or it reads as broken — but
            # the explanation only, never the status fields. The scanner and its invoker own
            # lastSyncStatus for native and this sync did not run one, so stamping 'skipped'
            # here would bury the outcome of the last real scan. See _record_platform_details.
            _record_platform_details(p, {
                'discoveryOwner': 'discovery-scanner (AgentCore runtime, with LLM enrichment)',
                'reason': 'This Lambda cedes native discovery to the scanner so the two never double-write the same agent.',
                'syncStatusReportedBy': 'discovery-scanner, after each scan it runs. The status and timestamp above are that scan, not this 6-hourly connector sync.',
                'reEnableWith': '-c deployGovernanceAgents=false',
            })
            continue
        # Demo-only connectors stay out of a real catalog. Reported rather than silently absent, so
        # a per-connector Discover click explains itself instead of returning zero.
        if p in SIMULATED_CONNECTORS and not SEED_SAMPLE_DATA:
            results.append({
                'platform': p,
                'skipped': 'simulated connector; deploy with -c seedSampleData=true to load demo agents',
                'syncedAt': _now(),
            })
            _record_sync_outcome(p, 'skipped', '', 'Simulated connector, not enabled',
                                 details={
                                     'mode': 'simulated - returns hardcoded illustrative agents, no API call',
                                     'reason': 'Gated off so a real deployment never contains agents you do not have.',
                                     'enableWith': '-c seedSampleData=true',
                                 })
            continue
        # A connector needing operator-supplied credentials is inert until configured, and reported
        # as skipped rather than failed: unconfigured is the expected state on a default deploy.
        if p in CONFIGURABLE_CONNECTORS and not load_connector_config(p).get('secretArn'):
            results.append({
                'platform': p,
                'skipped': 'connector is not configured; add credentials in the FlowAMP UI',
                'syncedAt': _now(),
            })
            _record_sync_outcome(p, 'skipped', '', 'Not configured',
                                 details={
                                     'reason': 'No credentials stored. Configure the connector in the FlowAMP UI to start discovering.',
                                 })
            continue
        # Agents this connector's run wrote (upserted or inactivated), recomputed in `finally`.
        touched: list = []
        # For the run's `discovery_run` event, emitted in `finally` so a run that raised
        # is recorded too, with whatever it got through.
        run = {'found': 0, 'new': 0, 'refreshed': 0, 'inactivated': 0, 'error': ''}
        _LAST_SYNC_OUTCOME.pop(p, None)
        try:
            # Connector settings live on the platform sentinel row (credentials in
            # Secrets Manager); connectors that need none simply ignore an empty dict.
            _CONNECTOR_WARNINGS.clear()  # capture only this connector's warnings
            config = load_connector_config(p) if p in CONFIGURABLE_CONNECTORS else {}
            agents = CONNECTORS[p](config)
            run['found'] = len(agents)
            updated = 0
            for agent in agents:
                action = upsert_agent(agent)
                touched.append(agent.get('agentId'))
                updated += 1
                if action == 'add':
                    run['new'] += 1
                    # One event per NEWLY discovered agent; refreshes are not recorded, since
                    # every agent is re-seen every 6 hours and that would bury real changes.
                    _write_discovery_event(
                        agent.get('agentId'), 'lifecycle_change',
                        _lifecycle_event_payload(agent, 'none', agent.get('status') or 'discovered',
                                                 f'Newly discovered by the {p} connector'))
                elif action in ('enrich', 'refresh'):
                    run['refreshed'] += 1
            removed = 0
            # Inactivation needs an authoritative source and proof of what was read. For a
            # tenant-wide sweep, "the run had no warnings" is the wrong test: partial access is the
            # normal case, and one unreadable project out of fifty would freeze inactivation for the
            # whole estate. Foundry therefore narrows authority to the projects it read.
            if p == 'microsoft':
                scopes_read = {k for k, v in _FOUNDRY_COVERAGE.items() if v == 'ok'}
                if scopes_read:
                    seen = {a['agentId'] for a in agents}
                    removed = _inactivate_missing(p, seen, scopes_read=scopes_read,
                                                  inactivated_ids=touched)
            elif p == 'aws-org':
                # Scoped to the member accounts this run could assume into: a locked-out account must
                # never look like one whose agents were deleted.
                if _ORG_SCOPES_READ:
                    seen = {a['agentId'] for a in agents}
                    removed = _inactivate_missing(p, seen,
                                                  scopes_read=set(_ORG_SCOPES_READ),
                                                  scope_of=_org_scope_of,
                                                  inactivated_ids=touched)
            elif p == 'native':
                # Scoped per surface, like Foundry's projects and the org's accounts: a
                # surface whose listing failed or is unavailable keeps its rows. The
                # all-or-nothing `not _CONNECTOR_WARNINGS` test below let one surface the
                # SDK lacks freeze inactivation for all three, permanently.
                # `agents` must still be non-empty, as before: an empty listing that
                # "succeeded" (the wrong region, an account-level filter) must not retire
                # the whole catalog.
                if _NATIVE_SURFACES_READ and agents:
                    seen = {a['agentId'] for a in agents}
                    removed = _inactivate_missing(p, seen,
                                                  scopes_read=set(_NATIVE_SURFACES_READ),
                                                  scope_field='source',
                                                  inactivated_ids=touched)
            elif p in AUTHORITATIVE_PLATFORMS and agents and not _CONNECTOR_WARNINGS:
                # Single-scope connectors: a non-empty result proves the API answered, and no
                # warnings proves nothing was silently dropped.
                seen = {a['agentId'] for a in agents}
                removed = _inactivate_missing(p, seen, inactivated_ids=touched)
            run['inactivated'] = removed
            result = {
                'platform': p,
                'agentsDiscovered': len(agents),
                'agentsUpdated': updated,
                'agentsRemoved': removed,
                'syncedAt': _now(),
            }
            # Surface partial failures, e.g. unreachable org accounts, so the UI can warn instead of
            # silently reporting 0 discovered.
            if _CONNECTOR_WARNINGS:
                result['warnings'] = list(_CONNECTOR_WARNINGS)
            results.append(result)
            # Metadata only (counts and platform name), never full agent records or user-submitted
            # fields, which may contain sensitive data.
            logger.info(f"Discovered {len(agents)} agents from {p}, inactivated {removed}")
        except Exception as e:
            logger.error(f"Discovery failed for {p}: {e}")
            results.append({'platform': p, 'error': str(e), 'syncedAt': _now()})
            run['error'] = f'{type(e).__name__}: {e}'[:500]
        finally:
            _write_run_event(p, run)
            # Every connector (native fallback, org, Foundry, and the simulated ones when
            # seedSampleData lets them write rows) funnels through the upsert loop and
            # _inactivate_missing above, so this one call covers them all. The stored
            # operating status must follow its inputs, and readers only read it. In `finally`
            # so agents upserted before a later failure are still recomputed; the helper never
            # raises, so the sync result above stands either way.
            if touched:
                _recompute_operating_status(touched, actor='discovery')
    return results


def _test_connector(platform: str) -> dict:
    """Prove the stored credentials reach the tenant, and report how far they see.

    Runs the same sweep discovery does but writes nothing to the catalog, so an operator can tell
    "credentials wrong" from "no agents yet" from "only part of the estate is visible". Breadth
    (subscriptions, accounts, projects) is reported rather than a bare agent count, because 0
    agents across 14 projects and 0 agents because nothing was reachable look identical otherwise.
    """
    cfg = load_connector_config(platform)
    if not cfg.get('secretArn'):
        return {'ok': False, 'error': 'Connector is not configured.'}
    if not _read_connector_secret(platform):
        return {'ok': False, 'error': 'Stored credential could not be read from Secrets Manager.'}

    _CONNECTOR_WARNINGS.clear()
    try:
        agents, coverage = sweep_foundry_tenant(cfg)
    except Exception as e:
        return {'ok': False, 'error': str(e)}

    denied = sorted(k for k, v in coverage.items() if v != 'ok')
    accounts = {k.split('/')[0] for k in coverage}
    subscriptions = {
        (a.get('platformMetadata') or {}).get('subscriptionId', '') for a in agents
    }
    # A tenant can hold readable projects with no agents, in which case `agents` yields no
    # subscription ids. Falls back to "at least one" rather than reporting 0 subscriptions next to a
    # positive project count, which would read as a contradiction.
    sub_count = len({s for s in subscriptions if s}) or (1 if coverage else 0)

    result = {
        'ok': True,
        'subscriptions': sub_count,
        'accounts': len(accounts),
        'projects': len(coverage),
        'agentCount': len(agents),
        'denied': denied,
    }
    # `ok` means something was read, not merely that sign-in worked: finding projects and then being
    # refused by every one of them is a failed test, since the connector will discover nothing.
    if not any(v == 'ok' for v in coverage.values()):
        result['ok'] = False
        result['error'] = (
            _CONNECTOR_WARNINGS[0] if _CONNECTOR_WARNINGS else
            (f'Signed in and found {len(coverage)} project(s), but could not read any of '
             f'them. Check the app registration\'s Azure role assignment, and allow up to '
             f'~30 minutes for a new one to take effect.') if coverage else
            'Signed in, but no Foundry projects are visible to this app registration. '
            'Check its Azure role assignment, and allow up to ~30 minutes for a new one '
            'to take effect.'
        )
    return result


def _check_registry(arn: str) -> dict:
    """Can FlowAMP read this registry? GetRegistry plus one page of records."""
    parsed = registry_source.parse_registry_arn(arn) or {}
    try:
        client = _registry_client(parsed.get('region') or os.environ.get('AWS_REGION', 'us-east-1'))
        summary = _registry_summary(client, arn)
        resp = client.list_registry_records(registryId=arn, maxResults=1)
        return {'arn': arn, 'ok': True, **summary,
                'hasRecords': bool(resp.get('registryRecords'))}
    except Exception as e:  # noqa: BLE001
        return {'arn': arn, 'ok': False, 'error': f'{type(e).__name__}: {e}'[:300]}


def _handle_registry_route(event: dict, http_method: str, path: str, headers: dict) -> dict:
    """PUT replaces the registry list; DELETE clears it; POST .../test checks the stored
    registries and suggests others. Removing or disabling a registry drops its listings at once,
    so the operating status stops counting them without waiting for the next sync."""
    def reply(code, body):
        return {'statusCode': code, 'headers': headers, 'body': json.dumps(body, default=decimal_default)}

    if http_method == 'POST' and path.rstrip('/').endswith('/test'):
        cfg = load_connector_config(registry_source.PLATFORM)
        regs, _ = registry_source.normalize_registries(cfg.get('registries'))
        stored = {r['arn'] for r in regs}
        suggestions = [{**s, 'added': s.get('arn') in stored} for s in suggest_registries()]
        checks = [_check_registry(r['arn']) for r in regs]
        return reply(200, {'ok': all(c['ok'] for c in checks), 'registries': checks,
                           'suggestions': suggestions, 'regions': REGISTRY_SUGGEST_REGIONS})

    if http_method in ('PUT', 'DELETE'):
        if http_method == 'PUT':
            try:
                body = json.loads(event.get('body') or '{}')
            except json.JSONDecodeError:
                return reply(400, {'error': 'Body is not valid JSON'})
            regs, errors = registry_source.normalize_registries(body.get('registries'))
            if errors:
                return reply(400, {'error': '; '.join(errors)})
            enabled = body.get('enabled', True) is not False
        else:
            regs, enabled = [], True
        # Keep when and by whom each registry was first added; new ones are stamped now.
        prior = {r['arn']: r for r in registry_source.normalize_registries(
            load_connector_config(registry_source.PLATFORM).get('registries'))[0]}
        actor = (_caller_claims(event).get('cognito:username') or 'operator')[:100]
        for r in regs:
            old = prior.get(r['arn']) or {}
            r['addedBy'] = old.get('addedBy') or actor
            r['addedAt'] = old.get('addedAt') or _now()
        try:
            _save_registry_list(regs, enabled=enabled)
            active = [r['arn'] for r in regs if r['enabled']] if enabled else []
            dropped = drop_inactive_registry_listings(active)
        except Exception as e:  # noqa: BLE001
            logger.error(f'Registry config save failed: {type(e).__name__}')
            return reply(500, {'error': 'Could not save the registry list'})
        removed = sorted(set(prior) - {r['arn'] for r in regs})
        _write_discovery_event('system', 'connector_config_changed', {
            'platform': registry_source.PLATFORM, 'registries': len(regs),
            'enabled': sum(1 for r in regs if r['enabled']), 'removed': removed,
            'agentsAffected': len(dropped)}, severity='info')
        return reply(200, {'connector': redact_connector_config(
            load_connector_config(registry_source.PLATFORM)), 'agentsAffected': len(dropped)})

    return reply(405, {'error': f'{http_method} not supported on {path}'})


_ROLE_OR_STS_ARN = re.compile(r'^arn:aws[a-z-]*:(iam::\d{12}:role/.+|sts::\d{12}:assumed-role/[^/]+)$')


def _enforcement_rows() -> list:
    from boto3.dynamodb.conditions import Key
    return table.query(KeyConditionExpression=Key('agentId').eq(enforcement_coverage.SENTINEL_PK)).get('Items', [])


def _enforcement_preview() -> dict:
    """The gate FlowAMP would apply to each enabled enforced gateway, from the current decisions.
    Computed, never written: E2 shows it; applying it is the opt-in write step."""
    cfg = load_connector_config('enforcement')
    rows = _enforcement_rows()
    gws = {r['gatewayArn']: r for r in rows if str(r.get('sk', '')).startswith(enforcement_coverage.GATEWAY_PREFIX)}
    agents = [i for i in _info_rows()
              if not str(i.get('agentId', '')).startswith(('compliance:', 'aop:', 'access:'))]
    cfg = _decimals_to_native(cfg)
    # FlowAMP's own role calls the gateway when it validates a policy update; without this
    # exemption an enforcing gate would lock FlowAMP out of updating its own gate.
    try:
        me = boto3.client('sts').get_caller_identity()['Arn']   # arn:aws:sts::<acct>:assumed-role/<role>/<session>
        own = me.rsplit('/', 1)[0] if ':assumed-role/' in me else ''
        if own and own not in (cfg.get('exemptPrincipals') or []):
            cfg['exemptPrincipals'] = list(cfg.get('exemptPrincipals') or []) + [own]
    except Exception as e:  # noqa: BLE001
        logger.info(f'could not resolve own role for the gate exemption: {type(e).__name__}')
    # The same holds for a gateway in a member account, written through the org discovery role.
    try:
        own_acct = boto3.client('sts').get_caller_identity()['Account']
        for e in cfg.get('enforcedGateways') or []:
            acct = str(e.get('gatewayArn') or '').split(':')[4] if str(e.get('gatewayArn') or '').count(':') >= 5 else ''
            member = f'arn:aws:sts::{acct}:assumed-role/{ORG_DISCOVERY_ROLE_NAME}'
            if acct and acct != own_acct and member not in (cfg.get('exemptPrincipals') or []):
                cfg['exemptPrincipals'] = list(cfg.get('exemptPrincipals') or []) + [member]
    except Exception as e:  # noqa: BLE001
        logger.info(f'could not resolve member roles for the gate exemption: {type(e).__name__}')
    return enforcement_policy.preview(_decimals_to_native(agents), cfg, gws, _now())


_POLICY_TERMINAL_OK = 'ACTIVE'
_POLICY_FAILED = ('CREATE_FAILED', 'UPDATE_FAILED', 'DELETE_FAILED')


def _wait_policy(client, engine_id: str, policy_id: str, timeout_s: int = 90) -> dict:
    """CreatePolicy/UpdatePolicy return before validation; the policy settles in ~10-40 s. Only the
    terminal state counts: a policy that failed must never be treated as applied."""
    deadline = time.time() + timeout_s
    while True:
        p = client.get_policy(policyEngineId=engine_id, policyId=policy_id)
        if p.get('status') == _POLICY_TERMINAL_OK:
            return p
        if p.get('status') in _POLICY_FAILED:
            reasons = '; '.join(str(r) for r in (p.get('statusReasons') or []))[:300]
            raise RuntimeError(f"policy {p.get('name')} {p['status']}: {reasons}")
        if time.time() > deadline:
            raise RuntimeError(f"policy {p.get('name')} still {p.get('status')} after {timeout_s}s")
        time.sleep(3)


def _upsert_policy(client, engine_id: str, existing: dict, name: str, cedar: str, mode: str) -> tuple[dict, bool]:
    """Create or update one named policy, then wait for ACTIVE. Returns (policy, changed)."""
    current = existing.get(name)
    body = {'definition': {'cedar': {'statement': cedar}}, 'enforcementMode': mode,
            # The analyzer flags a deny-unless gate as "overly restrictive"; type errors still fail.
            'validationMode': 'IGNORE_ALL_FINDINGS'}
    if current:
        full = client.get_policy(policyEngineId=engine_id, policyId=current['policyId'])
        same = (((full.get('definition') or {}).get('cedar') or {}).get('statement') == cedar
                and full.get('enforcementMode') == mode and full.get('status') == _POLICY_TERMINAL_OK)
        if same:
            return full, False
        if full.get('status') == 'CREATE_FAILED':
            # A policy that never became valid holds nothing worth keeping and may refuse updates.
            # Only FlowAMP's own names reach here (they are the only names this function is given).
            client.delete_policy(policyEngineId=engine_id, policyId=current['policyId'])
            for _ in range(20):
                try:
                    client.get_policy(policyEngineId=engine_id, policyId=current['policyId'])
                except Exception:  # noqa: BLE001 - gone
                    break
                time.sleep(3)
        else:
            client.update_policy(policyEngineId=engine_id, policyId=current['policyId'], **body)
            return _wait_policy(client, engine_id, current['policyId']), True
    created = client.create_policy(policyEngineId=engine_id, name=name,
                                   description='Managed by FlowAMP', **body)
    return _wait_policy(client, engine_id, created['policyId']), True


def _shape_filter(value, shape):
    """Keep only what an API input shape accepts. GetGateway returns read-only fields that
    UpdateGateway rejects, and UpdateGateway REPLACES what it is given, so the gateway must be sent
    back whole, minus the read-only parts, with only the policy engine changed."""
    if shape.type_name == 'structure':
        if not isinstance(value, dict):
            return None
        out = {}
        for k, v in value.items():
            if k in shape.members and v is not None:
                fv = _shape_filter(v, shape.members[k])
                if fv is not None:
                    out[k] = fv
        return out
    if shape.type_name == 'list':
        return [x for x in (_shape_filter(v, shape.member) for v in value or []) if x is not None]
    if shape.type_name == 'map':
        return {k: _shape_filter(v, shape.value) for k, v in (value or {}).items()}
    return value


def _attach_engine(client, gw: dict, engine_arn: str, mode: str) -> None:
    op = client.meta.service_model.operation_model('UpdateGateway')
    params = _shape_filter({**gw, 'gatewayIdentifier': gw['gatewayId'],
                            'policyEngineConfiguration': {'arn': engine_arn, 'mode': mode}}, op.input_shape)
    client.update_gateway(**params)


def _start_apply(trigger: str) -> dict:
    """Run apply_enforcement in an async copy of this function; inline only if that fails."""
    if not ENFORCEMENT_WRITE_ENABLED:
        return {'skipped': 'enforcement write access is off; deploy with -c enableEnforcementWrite=true'}
    try:
        boto3.client('lambda', region_name=os.environ.get('AWS_REGION', 'us-west-2')).invoke(
            FunctionName=os.environ.get('AWS_LAMBDA_FUNCTION_NAME'), InvocationType='Event',
            Payload=json.dumps({'enforcement_apply': True, 'trigger': trigger}).encode())
        return {'status': 'started'}
    except Exception as e:  # noqa: BLE001
        logger.warning(f'async gate apply failed to start, running inline: {type(e).__name__}')
        return apply_enforcement(trigger=trigger)


def apply_enforcement(trigger: str = 'manual') -> dict:
    """Apply the gate to every enabled enforced gateway: write FlowAMP's Cedar policies, attach the
    policy engine where FlowAMP owns the attachment, and mark agents the gate denies.

    Order matters: policies first, each confirmed ACTIVE, and only then the engine attachment, so a
    gateway is never left default-deny with a policy that failed to create. Per gateway:
      * gateway had no engine  -> FlowAMP writes a baseline permit + the gate, then attaches the
        chosen engine in the configured mode (it owns the attachment from then on);
      * engine already attached -> FlowAMP writes only the gate; the customer's permits decide the rest.
    The gate's own enforcementMode follows the configured mode (LOG_ONLY / ACTIVE), so FlowAMP's
    Log only never changes how the customer's own policies behave.
    """
    if not ENFORCEMENT_WRITE_ENABLED:
        return {'skipped': 'enforcement write access is off; deploy with -c enableEnforcementWrite=true'}
    now = _now()
    cfg = load_connector_config('enforcement')
    applied = _decimals_to_native(cfg.get('appliedGates') or {})
    pv = _enforcement_preview()
    own = boto3.client('sts').get_caller_identity()['Account']
    results = []
    enforcing = []   # gateways where the gate is live (ENFORCE), for marking denied agents Blocked
    for pol in pv['policies']:
        gw_arn = pol['gatewayArn']
        entry = dict(applied.get(gw_arn) or {})
        try:
            parts = gw_arn.split(':')
            region, account = parts[3], parts[4]
            if not pol.get('supported'):
                raise ValueError('; '.join(pol.get('warnings') or ['gateway cannot be gated']))
            session = None
            if account != own:
                # Optional: gateways in member accounts are written through the org discovery role,
                # only if the operator has added the policy-write permissions to it there (the
                # shipped member template is read-only). Otherwise the AccessDenied below names it.
                session = _assume_discovery_session(account, _management_account_id())
                if session is None:
                    raise ValueError(f'cannot assume {ORG_DISCOVERY_ROLE_NAME} in {account}')
            if pol.get('engine') == 'create' or not pol.get('policyEngineArn'):
                raise ValueError('choose an existing policy engine for this gateway (FlowAMP-created engines come later)')
            engine_arn = pol['policyEngineArn']
            engine_id = engine_arn.rsplit('/', 1)[-1]
            client = (session.client('bedrock-agentcore-control', region_name=region) if session
                      else boto3.client('bedrock-agentcore-control', region_name=region))
            gw = client.get_gateway(gatewayIdentifier=gw_arn.rsplit('/', 1)[-1])
            attached = (gw.get('policyEngineConfiguration') or {}).get('arn') or ''
            if attached and attached != engine_arn:
                raise ValueError(f'gateway already uses policy engine {attached}')
            owns_attachment = (not attached) or bool(entry.get('attachedByFlowamp'))
            existing = {p['name']: p for p in _paged(client.list_policies, 'policies', policyEngineId=engine_id)}
            gate_mode = 'ACTIVE' if pol['mode'] == 'ENFORCE' else 'LOG_ONLY'
            changed = False
            if owns_attachment:
                _, c = _upsert_policy(client, engine_id, existing, enforcement_policy.baseline_name(gw_arn),
                                      enforcement_policy.baseline_policy(gw_arn), 'ACTIVE')
                changed |= c
            gate, c = _upsert_policy(client, engine_id, existing, pol['policyName'], pol['cedar'], gate_mode)
            changed |= c
            gw_mode = (gw.get('policyEngineConfiguration') or {}).get('mode')
            if not attached or (owns_attachment and gw_mode != pol['mode']):
                _attach_engine(client, gw, engine_arn, pol['mode'])
                changed = True
            entry = {'status': 'applied', 'policyId': gate['policyId'], 'policyName': pol['policyName'],
                     'policyEngineArn': engine_arn, 'mode': pol['mode'], 'fingerprint': pol.get('fingerprint', ''),
                     'allows': pol.get('allows', 0), 'attachedByFlowamp': owns_attachment,
                     'appliedAt': now if changed else entry.get('appliedAt', now), 'checkedAt': now, 'error': ''}
            if pol['mode'] == 'ENFORCE':
                enforcing.append(pol.get('gatewayName') or gw_arn.rsplit('/', 1)[-1])
        except Exception as e:  # noqa: BLE001
            logger.warning(f'Gate apply failed for {gw_arn}: {type(e).__name__}: {e}')
            entry = {**entry, 'status': 'error', 'error': f'{type(e).__name__}: {e}'[:400], 'checkedAt': now}
        applied[gw_arn] = entry
        results.append({'gatewayArn': gw_arn, **entry})
    table.update_item(Key={'agentId': PLATFORM_SENTINEL_PK, 'sk': 'PLATFORM#enforcement'},
                      UpdateExpression='SET appliedGates = :a, lastAppliedAt = :t, platformId = :p',
                      ExpressionAttributeValues={':a': applied, ':t': now, ':p': 'enforcement'})
    touched = _mark_gate_denials(pv, enforcing, now)
    if touched:
        _recompute_operating_status(touched, actor='enforcement')
    _write_discovery_event('system', 'enforcement_applied', {
        'trigger': trigger, 'gateways': len(results),
        'errors': sum(1 for r in results if r.get('status') == 'error'),
        'allowed': len(pv['allowed']), 'denied': len(pv['denied']),
        'enforcing': enforcing}, severity='warning' if any(r.get('status') == 'error' for r in results) else 'info')
    return {'applied': results, 'allowed': len(pv['allowed']), 'denied': len(pv['denied'])}


def _mark_gate_denials(pv: dict, enforcing: list, now: str) -> set:
    """An ENFORCEMENT row per agent the gate denies while it is live (ENFORCE) on some gateway, so
    the operating status reads Blocked; removed again once the agent is allowed. Only rows FlowAMP's
    gate wrote are ever removed: a quarantine or budget stop from elsewhere is left alone."""
    touched = set()
    denied = {a['agentId']: a for a in pv['denied']} if enforcing else {}
    from boto3.dynamodb.conditions import Attr
    held = [r for r in _scan_all(table, FilterExpression=Attr('sk').eq('ENFORCEMENT'))
            if r.get('source') == 'flowamp-gate']
    for row in held:
        if row['agentId'] not in denied:
            table.delete_item(Key={'agentId': row['agentId'], 'sk': 'ENFORCEMENT'})
            touched.add(row['agentId'])
    held_ids = {r['agentId'] for r in held}
    for aid in denied:
        if aid in held_ids:
            continue
        table.put_item(Item={'agentId': aid, 'sk': 'ENFORCEMENT', 'state': 'policy-denied',
                             'reason': f"denied by the FlowAMP gate on {', '.join(enforcing)}",
                             'source': 'flowamp-gate', 'at': now})
        touched.add(aid)
    return touched


def _handle_enforcement_config(event: dict, http_method: str, path: str, headers: dict) -> dict:
    """PUT the enforced-gateway list and exempt callers; POST .../test returns the generated gate
    (preview). Admin only, gated by the caller. Intent only: nothing is attached to a gateway or
    written to a policy engine until enforcement write access exists."""
    def reply(code, body):
        return {'statusCode': code, 'headers': headers, 'body': json.dumps(body, default=decimal_default)}
    if http_method == 'POST' and path.rstrip('/').endswith('/test'):
        return reply(200, _enforcement_preview())
    if http_method == 'POST' and path.rstrip('/').endswith('/apply'):
        # Policies settle in tens of seconds, past API Gateway's 29 s limit: run in the background
        # and let the page poll GET /enforcement for the result.
        return reply(202, _start_apply('manual (Apply now)'))
    if http_method != 'PUT':
        return reply(405, {'error': f'{http_method} not supported'})
    try:
        body = json.loads(event.get('body') or '{}')
    except json.JSONDecodeError:
        return reply(400, {'error': 'Body is not valid JSON'})
    rows = _enforcement_rows()
    known = {r['gatewayArn']: r for r in rows if str(r.get('sk', '')).startswith(enforcement_coverage.GATEWAY_PREFIX)}
    entries, errors = enforcement_coverage.normalize_config(body.get('gateways'), known)
    # Non-agent callers the gate must let through (a CI role, an operator role). Without them,
    # turning the gate on would lock out everything that is not an agent.
    exempt = []
    for x in body.get('exemptPrincipals') or []:
        x = str(x or '').strip()
        if not x:
            continue
        if not _ROLE_OR_STS_ARN.match(x):
            errors.append(f'Exempt caller must be an IAM role ARN: {x[:200]}')
        elif x not in exempt:
            exempt.append(x)
    if errors:
        return reply(400, {'error': '; '.join(errors)})
    prior = {e['gatewayArn']: e for e in (load_connector_config('enforcement').get('enforcedGateways') or [])}
    actor = (_caller_claims(event).get('cognito:username') or 'operator')[:100]
    for e in entries:
        old = prior.get(e['gatewayArn']) or {}
        e['addedBy'] = old.get('addedBy') or actor
        e['addedAt'] = old.get('addedAt') or _now()
    table.update_item(
        Key={'agentId': PLATFORM_SENTINEL_PK, 'sk': 'PLATFORM#enforcement'},
        UpdateExpression='SET enforcedGateways = :g, exemptPrincipals = :x, platformId = :p, updatedAt = :t',
        ExpressionAttributeValues={':g': entries, ':x': exempt, ':p': 'enforcement', ':t': _now()})
    _write_discovery_event('system', 'connector_config_changed', {
        'platform': 'enforcement', 'gateways': len(entries),
        'enforcing': sum(1 for e in entries if e['enabled'] and e['mode'] == 'ENFORCE'),
        'removed': sorted(set(prior) - {e['gatewayArn'] for e in entries})})
    # Saving the gateway list is itself a change to what should be enforced.
    out = {'enforcedGateways': entries, 'exemptPrincipals': exempt}
    if ENFORCEMENT_WRITE_ENABLED:
        out['apply'] = _start_apply('config')
    return reply(200, out)


_CONTROL_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')


def _recompute_all_and_reapply(actor: str) -> int:
    """Blocking changed for any number of agents: re-evaluate the fleet, then the gate."""
    ids = [i['agentId'] for i in _info_rows()
           if not str(i.get('agentId', '')).startswith(('compliance:', 'aop:', 'access:'))]
    n = _recompute_operating_status(ids, actor=actor)
    if ENFORCEMENT_WRITE_ENABLED:
        _start_apply(f'{actor} (compliance)')
    return n


def _handle_compliance_config(event: dict, http_method: str, headers: dict) -> dict:
    """PUT the blocking list: control or rule ids (Security Hub control ids such as
    BedrockAgentCore.1, Config rule names, or FlowAMP check ids) whose failure on an agent's own
    resources blocks that agent. Security Hub CRITICAL failures block whether listed or not."""
    def reply(code, body):
        return {'statusCode': code, 'headers': headers, 'body': json.dumps(body, default=decimal_default)}
    if http_method != 'PUT':
        return reply(405, {'error': f'{http_method} not supported'})
    try:
        body = json.loads(event.get('body') or '{}')
    except json.JSONDecodeError:
        return reply(400, {'error': 'Body is not valid JSON'})
    ids, bad = [], []
    for x in body.get('blockingControls') or []:
        x = str(x or '').strip()
        if not x:
            continue
        (ids if _CONTROL_ID.match(x) else bad).append(x)
    if bad:
        return reply(400, {'error': 'Not a control or rule id: ' + ', '.join(b[:60] for b in bad[:5])})
    ids = sorted(set(ids))
    prior = load_connector_config('compliance').get('blockingControls') or []
    table.update_item(Key={'agentId': PLATFORM_SENTINEL_PK, 'sk': 'PLATFORM#compliance'},
                      UpdateExpression='SET blockingControls = :b, platformId = :p, updatedAt = :t',
                      ExpressionAttributeValues={':b': ids, ':p': 'compliance', ':t': _now()})
    _write_discovery_event('system', 'connector_config_changed', {
        'platform': 'compliance', 'blockingControls': ids,
        'added': sorted(set(ids) - set(prior)), 'removed': sorted(set(prior) - set(ids))},
        severity='warning' if set(ids) - set(prior) else 'info')
    n = _recompute_all_and_reapply(actor=(_caller_claims(event).get('cognito:username') or 'operator')[:100])
    return reply(200, {'blockingControls': ids, 'agentsReevaluated': n})


def _handle_connector_route(event: dict, http_method: str, path: str, headers: dict) -> dict:
    """Serve the connector-configuration API.

    The client secret is write-only: it arrives in a PUT body, goes straight to Secrets Manager, and
    no response echoes it (GET reports only `credentialSet: true/false`). The request body is never
    logged, since Lambda logs are readable by anyone with CloudWatch access.
    """
    platform = (event.get('pathParameters') or {}).get('platform', '')

    if http_method == 'GET':
        from boto3.dynamodb.conditions import Key
        try:
            rows = table.query(
                KeyConditionExpression=Key('agentId').eq(PLATFORM_SENTINEL_PK),
            ).get('Items', [])
        except Exception as e:
            logger.error(f'Connector list failed: {e}')
            return {'statusCode': 500, 'headers': headers,
                    'body': json.dumps({'error': 'Could not read connector config'})}
        configs = [
            redact_connector_config(r) for r in rows
            if str(r.get('sk', '')).startswith('PLATFORM#')
        ]
        return {'statusCode': 200, 'headers': headers,
                'body': json.dumps({'connectors': configs}, default=decimal_default)}

    if not platform:
        return {'statusCode': 400, 'headers': headers,
                'body': json.dumps({'error': 'Missing platform in path'})}
    if platform == registry_source.PLATFORM:
        return _handle_registry_route(event, http_method, path, headers)
    if platform == 'enforcement':
        return _handle_enforcement_config(event, http_method, path, headers)
    if platform == 'compliance':
        return _handle_compliance_config(event, http_method, headers)
    if platform not in CONFIGURABLE_CONNECTORS:
        return {'statusCode': 400, 'headers': headers,
                'body': json.dumps({'error': f'Connector {platform} is not configurable'})}

    if http_method == 'POST' and path.rstrip('/').endswith('/test'):
        result = _test_connector(platform)
        # 200 even for a failed credential check: the request itself succeeded, and the UI needs the
        # message body to tell the operator what to fix.
        return {'statusCode': 200, 'headers': headers,
                'body': json.dumps(result, default=decimal_default)}

    if http_method == 'PUT':
        try:
            body = json.loads(event.get('body') or '{}')
        except json.JSONDecodeError:
            return {'statusCode': 400, 'headers': headers,
                    'body': json.dumps({'error': 'Body is not valid JSON'})}
        # No endpoint or project: the connector discovers those from the tenant itself.
        missing = [
            f for f in ('tenantId', 'clientId')
            if not (body.get(f) or '').strip()
        ]
        if missing:
            return {'statusCode': 400, 'headers': headers,
                    'body': json.dumps({'error': f"Missing required field(s): {', '.join(missing)}"})}
        # A first-time save must carry a secret; an edit may omit it to keep the stored one.
        if not body.get('clientSecret') and not load_connector_config(platform).get('secretArn'):
            return {'statusCode': 400, 'headers': headers,
                    'body': json.dumps({'error': 'clientSecret is required when first configuring a connector'})}
        try:
            stored = save_connector_config(platform, body)
        except Exception as e:
            # Log the exception type only: the message could contain the request payload.
            logger.error(f'Connector save failed for {platform}: {type(e).__name__}')
            return {'statusCode': 500, 'headers': headers,
                    'body': json.dumps({'error': 'Could not save connector config'})}
        return {'statusCode': 200, 'headers': headers,
                'body': json.dumps({'connector': stored}, default=decimal_default)}

    if http_method == 'DELETE':
        try:
            delete_connector_config(platform)
        except Exception as e:
            logger.error(f'Connector delete failed for {platform}: {type(e).__name__}')
            return {'statusCode': 500, 'headers': headers,
                    'body': json.dumps({'error': 'Could not delete connector config'})}
        return {'statusCode': 200, 'headers': headers, 'body': json.dumps({'deleted': True})}

    return {'statusCode': 405, 'headers': headers,
            'body': json.dumps({'error': f'{http_method} not supported on {path}'})}


def handler(event, context):
    """Invoked by:
      - EventBridge schedule (no body: sync all platforms)
      - API Gateway POST /discovery/sync (body.platforms: selective sync)
      - API Gateway GET /discovery/status (return last sync info)
    """
    # An approve/deny (or any change to the allow list) asks for the gate to be re-applied. Sent
    # asynchronously by the data handler, so the decision itself never waits on a policy write.
    if isinstance(event, dict) and event.get('enforcement_apply'):
        return apply_enforcement(trigger=str(event.get('trigger') or 'decision'))

    # AWS Agent Registry events, delivered by EventBridge through SQS (see team-stack.ts).
    if isinstance(event, dict) and (event.get('Records') or [{}])[0].get('eventSource') == 'aws:sqs':
        return handle_registry_events(event)

    # Async worker invocation, fire-and-forget from the API path below, so a multi-account org sync
    # is not bound by API Gateway's 29s limit. Payload: {"async_sync": true, "platforms": [...]|null}.
    if isinstance(event, dict) and event.get('async_sync'):
        results = run_discovery(event.get('platforms'))
        logger.info(f"Async discovery sync complete: {json.dumps(results, default=decimal_default)[:500]}")
        return {'ok': True, 'results': results}

    # EventBridge scheduled invocation
    if 'source' in event and event['source'] == 'aws.events':
        results = run_discovery()
        return {'statusCode': 200, 'body': json.dumps(results, default=decimal_default)}

    # API Gateway
    http_method = event.get('httpMethod', '')
    path = event.get('path', '')

    headers = {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': CORS_ALLOW_ORIGIN,
        'Access-Control-Allow-Headers': 'Content-Type',
        'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
    }

    if http_method == 'OPTIONS':
        return {'statusCode': 200, 'headers': headers, 'body': ''}

    # ── Connector configuration ──
    # Checked before /sync and /status: '/discovery/connectors/{p}/test' is a POST that must not be
    # mistaken for a sync.
    if '/connectors' in path:
        # Reading the (redacted) connector list stays open; saving, removing or testing a
        # credential is an admin action.
        if http_method != 'GET' and not _is_admin(event):
            return _forbidden(headers)
        return _handle_connector_route(event, http_method, path, headers)

    if http_method == 'POST' and '/sync' in path:
        # A sync assumes a role in every member account of the organization.
        if not _is_admin(event):
            return _forbidden(headers)
        body = json.loads(event.get('body', '{}') or '{}')
        platforms = body.get('platforms')  # None = all
        # Fire-and-forget: an org sync (assume plus list across many member accounts) can exceed API
        # Gateway's 29s limit and be cut off mid-scan. Invokes an async copy of this function and
        # returns 202; the UI polls the registry. Falls back to inline if the async invoke fails.
        self_fn = os.environ.get('AWS_LAMBDA_FUNCTION_NAME')
        try:
            boto3.client('lambda', region_name=os.environ.get('AWS_REGION', 'us-west-2')).invoke(
                FunctionName=self_fn,
                InvocationType='Event',
                Payload=json.dumps({'async_sync': True, 'platforms': platforms}).encode(),
            )
            return {'statusCode': 202, 'headers': headers, 'body': json.dumps({
                'status': 'started',
                'message': 'Discovery sync started; results appear in the registry shortly.',
            })}
        except Exception as e:
            logger.warning(f"async sync invoke failed, running inline: {e}")
            results = run_discovery(platforms)
            return {'statusCode': 200, 'headers': headers, 'body': json.dumps(results, default=decimal_default)}

    if http_method == 'GET' and '/status' in path:
        # Counts per platform from DynamoDB (entity rows only, sk='INFO').
        from boto3.dynamodb.conditions import Attr
        items = _scan_all(table, FilterExpression=Attr('sk').eq('INFO'))
        agents = [i for i in items if not i['agentId'].startswith(('compliance:', 'aop:', 'access:'))]
        summary = {}
        for a in agents:
            p = a.get('platform', 'native')
            if p not in summary:
                summary[p] = {'count': 0, 'active': 0, 'lastSynced': None}
            summary[p]['count'] += 1
            if a.get('status') == 'active':
                summary[p]['active'] += 1
            ls = a.get('lastSyncedAt')
            if ls and (not summary[p]['lastSynced'] or ls > summary[p]['lastSynced']):
                summary[p]['lastSynced'] = ls
        return {'statusCode': 200, 'headers': headers, 'body': json.dumps(summary, default=decimal_default)}

    if http_method == 'GET' and '/platforms' in path:
        # Demo connectors report 'available' when their data is gated off, so nothing claims an Okta
        # or MuleSoft integration that is not there.
        simulated_status = 'connected' if SEED_SAMPLE_DATA else 'available'
        # Foundry is a real connector, so its status reflects whether credentials are configured.
        foundry_status = (
            'connected' if load_connector_config('microsoft').get('secretArn') else 'available'
        )
        return {
            'statusCode': 200, 'headers': headers,
            'body': json.dumps([
                {'platform': 'native', 'name': 'Local FlowAMP Account', 'status': 'connected'},
                {'platform': 'aws-org', 'name': 'AWS Organization (cross-account)', 'status': 'connected'},
                {'platform': 'microsoft', 'name': 'Microsoft Foundry', 'status': foundry_status},
                {'platform': registry_source.PLATFORM, 'name': 'AWS Agent Registry',
                 'status': 'available' if DISCOVERY_MODE == 'scan' else 'connected'},
                {'platform': 'okta', 'name': 'Okta Secure AI', 'status': simulated_status},
                {'platform': 'mulesoft', 'name': 'MuleSoft Agent Fabric', 'status': simulated_status},
            ])
        }

    return {'statusCode': 404, 'headers': headers, 'body': json.dumps({'error': 'Not found'})}
