# Agent Chat

## Agent Chat

The **Agent Chat** page talks to the management harness. It answers from FlowAMP's own data
(operating status, compliance evidence, enforcement, cost and sources) through eight read-only tools
(`listAgents`, `getAgent`, `getFleetSummary`, `getCompliance`, `getAgentCompliance`, `getEnforcement`,
`getCosts`, `listSources`), and it cannot change anything: it explains, and points you to the page where you
make a change. The welcome panel suggests questions by topic, each answer can be copied, a failed
turn can be retried, and **New conversation** starts a fresh session.

**How a turn runs.** `POST /chat` stores a job and returns `202` with a `jobId`. An asynchronous
invocation of the chat Lambda calls `InvokeHarness` and, while the agent works, saves the partial
answer and the tools used so far, at most every 0.8 seconds when something changed. The page polls `GET /chat?jobId=`, shows
the answer as it is written and names the data being read. When the turn ends the job holds the
answer and its trace (tools called, token counts), or the error.

### Conversation history and memory

**What is stored.** Two places hold a conversation:

- **FlowAMP's table**, in a partition per user, `FLOWAMP_CHAT#<Cognito sub>`: a `CONV#<sessionId>`
  row per conversation (titled by its first question, with its last-updated time and turn count),
  and a `JOB#<jobId>` row per turn (the question, up to 4,000 characters, and the answer and trace).
  This is what the **History** panel lists, grouped by day.
- **The harness's managed AgentCore Memory**, which a harness provisions by default: the
  conversation's events, plus long-term records from its two strategies, semantic facts
  and a summary per session, both namespaced by `actorId`.
  FlowAMP passes the user's Cognito `sub` as the `actorId`, so the agent can recall facts from that
  user's earlier conversations, and from no one else's.

**Per-user isolation.** Every chat read and write builds its key from the `sub` that the API
Gateway Cognito authorizer verified, never from the request body. The harness session id is a hash
of that `sub` and the browser's conversation id, so one user cannot join, poll or reopen another
user's conversation: another user's job or conversation id returns nothing (`404` for a job).
Isolation is between FlowAMP users; anyone with read access to `AgentTable` or the memory resource in
your AWS account can still read them.

**Retention.** Chat rows carry a 30-day TTL, matching the managed memory's 30-day event expiry. A
turn expires 30 days after it was asked; a conversation's history entry expires 30 days after its
last turn. DynamoDB deletes expired items in the background, so removal is not instant.

**Reopening.** Choosing a conversation in **History** loads its turns
(`GET /chat?conversation=<sessionId>`) and continues in the same harness session, so the agent keeps
the conversation's context.

**Deleting.** `DELETE /chat?conversation=<sessionId>` (the delete control in **History**) removes the
conversation's `CONV#` row and every `JOB#` row of that conversation. It does **not** remove what the
harness memory holds: the events, the session summary and any facts extracted from it stay. The memory's
events expire after 30 days; the extracted facts and session summaries have no expiry unless one is
configured on the memory, so the agent can keep recalling them in the same user's other
conversations until they are deleted from the memory. FlowAMP does not delete memory records for you.

## How it works

**A turn is a job.** `assetsSrc/lambda/api-handler/index.py` (function `<stackName>-ChatHandler`,
180-second timeout, Lambda retries off so a question is never asked twice):

1. `POST /chat` stores a `JOB#<jobId>` row (prompt up to 4,000 characters), upserts the conversation's
   `CONV#<sessionId>` row (title: the first 80 characters of its first question), invokes the same
   function asynchronously, and returns `202` with the job id.
2. The asynchronous invocation calls `InvokeHarness` and parses the event stream. The answer is the
   plain text deltas that are not part of a tool-use or tool-result block (`contentBlockIndex` restarts
   at 0 on every message, so the tool-block map is cleared at each `messageStart`). At most every 0.8 seconds, when something changed, it
   saves the partial answer and the tools used so far on the job row.
3. `GET /chat?jobId=` returns the job: while running, `partial` and `toolCalls`; when done, the answer
   with a trace (tools called, token counts).

**Isolation.** Every row lives in the partition `FLOWAMP_CHAT#<sub>`, where `sub` is the Cognito user id
the API Gateway authorizer verified, and every read builds the key from the caller's own `sub`. The
harness session id is `fs-` plus a SHA-256 of the `sub` and the browser's conversation id (which also
meets AgentCore's 33-character minimum), and the harness `actorId` is the `sub`, so memory is per user
too. History lists the caller's 50 newest conversations. Rows expire after 30 days.

**Tools.** The harness reaches its tools through the AgentCore Gateway `flowamp-agent-management`
(target `agent-management`, IAM/SigV4 inbound auth). `allowedTools` is `["@agentManagement/*"]`: left
unset it defaults to every tool, including the harness's built-in shell and file tools. The tools are
`assetsSrc/lambda/agent-handler/index.py`: read-only table access, 512 MB, and a 30-second in-memory
cache so the several calls of one turn do not each rescan the table. Gateway tool names arrive as
`<target>___<tool>` (three underscores).

**Memory.** The harness's managed memory is on by default and keeps 30 days of events, with a semantic
strategy and a summary strategy, both namespaced by `actorId`. Their long-term records do not expire
unless the memory sets an expiry
([memory store](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/memory-create-a-memory-store.html)).
The harness role needs the memory event and retrieval actions on `memory/<harnessName>-` followed by
the ten-character id; without them the first turn fails on `ListEvents`.
