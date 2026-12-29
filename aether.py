#!/usr/bin/env python3
"""AetherMesh — agent-to-agent negotiation protocol over localhost TCP.

Pure Python stdlib. Two autonomous agents (buyer / seller) negotiate a
price for a task through a strict TLV-framed state machine:
  HELLO -> OFFER -> COUNTER -> ... -> ACCEPT -> RECEIPT (HMAC-SHA256)
Malformed frames (oversize length, unknown type, bad JSON) are rejected
and the connection dropped without crashing the server; a negotiation
that cannot converge ends in explicit ROLLBACK on both sides.

Honest limits: localhost only (no NAT traversal / discovery), the HMAC
receipt uses a pre-shared secret (symmetric — both sides can forge;
asymmetric signatures are OmniTrace's job, see ../omnitrace).
"""
import argparse, hashlib, hmac, json, math, random, socket, sys, threading, time, uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

MAX_PAYLOAD = 4096
TYPES = {"HELLO": 1, "OFFER": 2, "COUNTER": 3, "ACCEPT": 4,
         "RECEIPT": 5, "REJECT": 6, "ROLLBACK": 7}
RTYPES = {v: k for k, v in TYPES.items()}


class MalformedPacket(Exception):
    pass


def _reject_constant(name):
    # Strict JSON has no NaN/Infinity; Python's parser accepts them by
    # default, which once let a buyer settle at price=inf.
    raise ValueError(f"non-JSON constant {name}")


def _valid_price(v):
    """A wire price must be a finite, non-negative, non-bool number.
    (bool is an int subclass; NaN/inf arrive via Python-flavoured JSON.)"""
    return (isinstance(v, (int, float)) and not isinstance(v, bool)
            and math.isfinite(v) and v >= 0)


def encode(msg_type, obj):
    if msg_type not in TYPES:
        raise MalformedPacket(f"unknown message type {msg_type!r}")
    if not isinstance(obj, dict):
        raise MalformedPacket("payload must be a JSON object")
    try:
        payload = json.dumps(obj, separators=(",", ":"), sort_keys=True,
                             allow_nan=False).encode()
    except (ValueError, TypeError) as e:
        raise MalformedPacket(f"payload is not strict JSON: {e}") from e
    if len(payload) > MAX_PAYLOAD:
        raise MalformedPacket("payload too large to send")
    return bytes([TYPES[msg_type]]) + len(payload).to_bytes(2, "big") + payload


def _recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer disconnected")
        buf += chunk
    return buf


def recv_msg(conn):
    header = _recv_exact(conn, 3)
    type_id, length = header[0], int.from_bytes(header[1:3], "big")
    if type_id not in RTYPES:
        raise MalformedPacket(f"unknown type id {type_id}")
    if length > MAX_PAYLOAD:
        raise MalformedPacket(f"oversize length {length} > {MAX_PAYLOAD}")
    payload = _recv_exact(conn, length)
    try:
        obj = json.loads(payload.decode(),
                         parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError) as e:
        raise MalformedPacket(f"bad JSON payload: {e}")
    if not isinstance(obj, dict):
        raise MalformedPacket("payload must be a JSON object")
    return RTYPES[type_id], obj


def sign_receipt(secret, deal):
    canon = json.dumps(deal, separators=(",", ":"), sort_keys=True).encode()
    return hmac.new(secret.encode(), canon, hashlib.sha256).hexdigest()


def verify_receipt(secret, deal, signature):
    if not isinstance(signature, str) or not isinstance(deal, dict):
        return False
    try:
        return hmac.compare_digest(sign_receipt(secret, deal), signature)
    except (AttributeError, TypeError, ValueError):
        return False


# ---------------------------------------------------------------------------
# Architecture borrowed (clean-room, no upstream code) from the A2A protocol
# (a2aproject/A2A, Apache-2.0): Agent Card capability discovery, the Task
# lifecycle, and JSON-RPC 2.0 style envelopes — reimplemented here in stdlib
# only, on top of the existing TLV negotiation wire. See README.
# ---------------------------------------------------------------------------

@dataclass
class AgentCard:
    """Self-description a peer reads before talking: who, where, can do what."""
    name: str
    description: str
    url: str
    version: str = "0.1.0"
    capabilities: dict = field(default_factory=lambda: {
        "streaming": False, "push_notifications": False,
        "state_transition_history": True})
    skills: list = field(default_factory=list)   # [{id, name, description, tags}]
    default_input_modes: list = field(default_factory=lambda: ["application/json"])
    default_output_modes: list = field(default_factory=lambda: ["application/json"])
    provider: str = ""

    def to_dict(self):
        d = {"name": self.name, "description": self.description,
             "url": self.url, "version": self.version,
             "capabilities": dict(self.capabilities),
             "skills": [dict(s) for s in self.skills],
             "defaultInputModes": list(self.default_input_modes),
             "defaultOutputModes": list(self.default_output_modes)}
        if self.provider:
            d["provider"] = {"organization": self.provider}
        return d

    def to_json(self, indent=2):
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    @classmethod
    def from_dict(cls, d):
        errors = validate_agent_card(d)
        if errors:
            raise ValueError("invalid agent card: " + "; ".join(errors))
        provider = d.get("provider") or {}
        return cls(name=d["name"], description=d["description"], url=d["url"],
                   version=d["version"], capabilities=dict(d["capabilities"]),
                   skills=[dict(s) for s in d["skills"]],
                   default_input_modes=list(d.get("defaultInputModes")
                                            or ["application/json"]),
                   default_output_modes=list(d.get("defaultOutputModes")
                                             or ["application/json"]),
                   provider=provider.get("organization", "")
                   if isinstance(provider, dict) else str(provider))

    def validate(self):
        """Return a list of problems (empty == valid)."""
        return validate_agent_card(self.to_dict())


def validate_agent_card(d):
    """Structural check of an agent-card dict; returns error strings."""
    if not isinstance(d, dict):
        return ["card must be a JSON object"]
    errors = []
    for key in ("name", "description", "url", "version"):
        if not isinstance(d.get(key), str) or not d[key].strip():
            errors.append(f"{key} must be a non-empty string")
    url = d.get("url")
    if isinstance(url, str) and url and not url.startswith(
            ("http://", "https://", "tcp://")):
        errors.append("url must start with http://, https:// or tcp://")
    caps = d.get("capabilities")
    if not isinstance(caps, dict) or not all(
            isinstance(v, bool) for v in caps.values()):
        errors.append("capabilities must be an object of booleans")
    skills = d.get("skills")
    if not isinstance(skills, list) or not skills:
        errors.append("skills must be a non-empty list")
    else:
        for i, s in enumerate(skills):
            if not isinstance(s, dict) or not s.get("id") or not s.get("name"):
                errors.append(f"skills[{i}] needs non-empty id and name")
            elif "tags" in s and not (isinstance(s["tags"], list)
                                      and all(isinstance(t, str)
                                              for t in s["tags"])):
                errors.append(f"skills[{i}].tags must be a list of strings")
    for key in ("defaultInputModes", "defaultOutputModes"):
        if key in d and not (isinstance(d[key], list) and d[key]
                             and all(isinstance(m, str) for m in d[key])):
            errors.append(f"{key} must be a non-empty list of strings")
    return errors


class TaskState(str, Enum):
    SUBMITTED = "submitted"
    WORKING = "working"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELED = "canceled"


TERMINAL_STATES = frozenset({TaskState.COMPLETED, TaskState.FAILED,
                             TaskState.CANCELED})
_ALLOWED = {
    TaskState.SUBMITTED: {TaskState.WORKING, TaskState.FAILED,
                          TaskState.CANCELED},
    TaskState.WORKING: {TaskState.COMPLETED, TaskState.FAILED,
                        TaskState.CANCELED},
    TaskState.COMPLETED: set(), TaskState.FAILED: set(),
    TaskState.CANCELED: set(),
}


class InvalidTransition(Exception):
    pass


def _now():
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Task:
    """One unit of work with an explicit, auditable lifecycle.

    submitted -> working -> completed | failed | canceled
    submitted -> failed | canceled          (rejected / withdrawn early)
    Terminal states accept no further transitions.
    """
    name: str = "task"
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    context_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    state: TaskState = TaskState.SUBMITTED
    artifacts: list = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    history: list = field(default_factory=list)

    def __post_init__(self):
        if not self.history:
            self.history.append({"state": self.state.value,
                                 "timestamp": _now(), "message": "submitted"})

    @property
    def is_terminal(self):
        return self.state in TERMINAL_STATES

    def transition(self, to, message=""):
        try:
            to = TaskState(to)
        except ValueError:
            raise InvalidTransition(f"unknown task state: {to!r}") from None
        if to not in _ALLOWED[self.state]:
            raise InvalidTransition(
                f"{self.state.value} -> {to.value} is not allowed")
        self.state = to
        self.history.append({"state": to.value, "timestamp": _now(),
                             "message": message})
        return self

    def start(self, message="working"):
        return self.transition(TaskState.WORKING, message)

    def complete(self, artifact=None, message="completed"):
        # Transition first: an illegal complete() must not leave the
        # artifact behind as a side effect of a failed call.
        self.transition(TaskState.COMPLETED, message)
        if artifact is not None:
            self.artifacts.append(artifact)
        return self

    def fail(self, message="failed"):
        return self.transition(TaskState.FAILED, message)

    def cancel(self, message="canceled"):
        return self.transition(TaskState.CANCELED, message)

    def to_dict(self):
        return {"id": self.id, "contextId": self.context_id,
                "kind": "task", "name": self.name,
                "status": {"state": self.state.value,
                           "timestamp": self.history[-1]["timestamp"],
                           "message": self.history[-1]["message"]},
                "artifacts": self.artifacts, "metadata": self.metadata,
                "history": list(self.history)}


class TaskStore:
    """In-memory task registry keyed by task id (for tasks/get, tasks/cancel)."""

    def __init__(self):
        self._tasks = {}

    def add(self, task):
        if task.id in self._tasks:
            raise ValueError(f"duplicate task id: {task.id}")
        self._tasks[task.id] = task
        return task

    def get(self, task_id):
        try:
            return self._tasks[task_id]
        except (KeyError, TypeError):
            raise KeyError(f"unknown task id: {task_id}") from None

    def __len__(self):
        return len(self._tasks)


# --- JSON-RPC 2.0 style envelopes -------------------------------------------

class JsonRpcError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code, self.message = code, message


def jsonrpc_request(method, params=None, request_id=1):
    req = {"jsonrpc": "2.0", "method": method, "id": request_id}
    if params is not None:
        req["params"] = params
    return req


def jsonrpc_result(request_id, result):
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def jsonrpc_error(request_id, code, message):
    return {"jsonrpc": "2.0", "id": request_id,
            "error": {"code": code, "message": message}}


class JsonRpcDispatcher:
    """Method table + envelope validation. handle() never raises."""

    def __init__(self):
        self._methods = {}

    def register(self, method, fn):
        self._methods[method] = fn
        return fn

    def handle(self, payload):
        if isinstance(payload, (str, bytes)):
            try:
                payload = json.loads(payload)
            except ValueError:
                return jsonrpc_error(None, -32700, "parse error")
        if (not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0"
                or not isinstance(payload.get("method"), str)
                or "id" not in payload):
            return jsonrpc_error(
                payload.get("id") if isinstance(payload, dict) else None,
                -32600, "invalid request")
        rid, method = payload["id"], payload["method"]
        if method not in self._methods:
            return jsonrpc_error(rid, -32601, f"method not found: {method}")
        params = payload.get("params") or {}
        try:
            result = (self._methods[method](**params)
                      if isinstance(params, dict)
                      else self._methods[method](*params))
        except JsonRpcError as e:
            return jsonrpc_error(rid, e.code, e.message)
        except (TypeError, KeyError) as e:
            return jsonrpc_error(rid, -32602, f"invalid params: {e}")
        except Exception as e:                       # handler bug, not wire bug
            return jsonrpc_error(rid, -32603, f"internal error: {e}")
        return jsonrpc_result(rid, result)


# ---------------------------------------------------------------------------
# Fusion round (clean-room, mechanism only, no upstream code):
#  * Model Context Protocol (modelcontextprotocol, MIT -> Apache-2.0):
#    tools/list + tools/call discovery, JSON-Schema-shaped inputSchema,
#    and the split between protocol errors (JSON-RPC error) and tool
#    execution errors (result with isError=true).
#  * libp2p (libp2p, dual MIT/Apache-2.0): peer reputation scoring and
#    connection gating — peers that send malformed frames or never settle
#    lose standing and can be refused at HELLO time.
#  * Own innovation: idempotency-key receipt replay. A buyer that retries
#    a settled negotiation with the same HELLO idempotency_key gets the
#    original ACCEPT+RECEIPT back instead of a second deal (exactly-once
#    settlement over an at-least-once retry), plus a deterministic
#    seeded-jitter RetryPolicy so retry timing is reproducible in tests.
# ---------------------------------------------------------------------------

_SCHEMA_TYPES = {"string": str, "boolean": bool, "object": dict,
                 "array": list}


def _schema_type_ok(value, type_name):
    if type_name == "number":
        return _valid_price(value) or (isinstance(value, (int, float))
                                       and not isinstance(value, bool)
                                       and math.isfinite(value))
    if type_name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    py = _SCHEMA_TYPES.get(type_name)
    return py is not None and isinstance(value, py) and (
        type_name != "boolean" or isinstance(value, bool))


class ToolRegistry:
    """MCP-style tool catalogue: register once, discover via tools/list,
    invoke via tools/call with inputSchema validation."""

    def __init__(self):
        self._tools = {}

    def register(self, name, fn, description="", input_schema=None):
        if not isinstance(name, str) or not name.strip():
            raise ValueError("tool name must be a non-empty string")
        if name in self._tools:
            raise ValueError(f"duplicate tool: {name}")
        schema = input_schema or {"type": "object", "properties": {}}
        if not isinstance(schema, dict) or schema.get("type", "object") != "object":
            raise ValueError("input_schema must be an object schema")
        self._tools[name] = {"fn": fn, "description": description,
                             "inputSchema": schema}
        return fn

    def list_tools(self):
        return [{"name": name, "description": t["description"],
                 "inputSchema": t["inputSchema"]}
                for name, t in sorted(self._tools.items())]

    def call(self, name, arguments=None):
        if name not in self._tools:
            raise JsonRpcError(-32601, f"unknown tool: {name}")
        tool = self._tools[name]
        args = arguments or {}
        if not isinstance(args, dict):
            raise JsonRpcError(-32602, "tool arguments must be an object")
        schema = tool["inputSchema"]
        for req in schema.get("required", []):
            if req not in args:
                raise JsonRpcError(-32602, f"missing required argument: {req}")
        for key, spec in (schema.get("properties") or {}).items():
            if key in args and isinstance(spec, dict) and "type" in spec:
                if not _schema_type_ok(args[key], spec["type"]):
                    raise JsonRpcError(
                        -32602, f"argument {key!r} must be {spec['type']}")
        try:
            result = tool["fn"](**args)
        except JsonRpcError:
            raise
        except Exception as e:      # tool error, not protocol error (MCP)
            return {"content": [{"type": "text", "text": str(e)}],
                    "isError": True}
        text = result if isinstance(result, str) else json.dumps(
            result, ensure_ascii=False, default=str)
        return {"content": [{"type": "text", "text": text}],
                "structuredContent": result, "isError": False}


class PeerReputation:
    """Beta-reputation per peer id: score in (0, 1), 0.5 = unknown/neutral.
    Settlements count +1, rollbacks +0.5 failure, malformed frames +2
    failures (protocol abuse is worse than not agreeing on price)."""

    _WEIGHTS = {"settled": (1.0, 0.0), "rollback": (0.0, 0.5),
                "malformed": (0.0, 2.0), "replayed": (0.5, 0.0)}

    def __init__(self, threshold=0.25):
        if not _valid_price(threshold) or threshold > 1:
            raise ValueError("threshold must be in [0, 1]")
        self.threshold = float(threshold)
        self._peers = {}

    def record(self, peer, outcome):
        if outcome not in self._WEIGHTS:
            raise ValueError(f"unknown outcome {outcome!r} "
                             f"(want {sorted(self._WEIGHTS)})")
        s, f = self._peers.get(peer, (0.0, 0.0))
        ds, df = self._WEIGHTS[outcome]
        self._peers[peer] = (s + ds, f + df)
        return self.score(peer)

    def score(self, peer):
        s, f = self._peers.get(peer, (0.0, 0.0))
        return (s + 1.0) / (s + f + 2.0)

    def allowed(self, peer):
        return self.score(peer) >= self.threshold

    def decay(self, factor=0.5):
        """Forgive history gradually: shrink counts toward the prior."""
        if not _valid_price(factor) or factor > 1:
            raise ValueError("factor must be in [0, 1]")
        self._peers = {p: (s * factor, f * factor)
                       for p, (s, f) in self._peers.items()}

    def snapshot(self):
        return {p: round(self.score(p), 4) for p in sorted(self._peers)}


class IdempotencyStore:
    """Bounded TTL cache: key -> settled (deal, signature) for replay."""

    def __init__(self, ttl_seconds=3600, max_entries=1024, clock=time.time):
        if ttl_seconds <= 0 or max_entries < 1:
            raise ValueError("ttl_seconds and max_entries must be positive")
        self.ttl, self.max_entries, self._clock = ttl_seconds, max_entries, clock
        self._entries = {}

    def _purge(self):
        now = self._clock()
        self._entries = {k: v for k, v in self._entries.items()
                         if now - v[0] < self.ttl}
        while len(self._entries) > self.max_entries:
            self._entries.pop(next(iter(self._entries)))

    def get(self, key):
        self._purge()
        hit = self._entries.get(key)
        return hit[1] if hit else None

    def put(self, key, value):
        self._purge()
        self._entries[key] = (self._clock(), value)
        self._purge()
        return value

    def __len__(self):
        self._purge()
        return len(self._entries)


class RetryPolicy:
    """Exponential backoff with seeded jitter: same seed, same delays,
    so retry behaviour is reproducible in tests and incident replays."""

    def __init__(self, max_attempts=4, base_delay=0.1, max_delay=2.0, seed=0):
        if not isinstance(max_attempts, int) or isinstance(max_attempts, bool) \
                or max_attempts < 1:
            raise ValueError("max_attempts must be a positive int")
        if not _valid_price(base_delay) or not _valid_price(max_delay) \
                or base_delay > max_delay:
            raise ValueError("need 0 <= base_delay <= max_delay")
        self.max_attempts = max_attempts
        self.base_delay, self.max_delay, self.seed = base_delay, max_delay, seed

    def delays(self):
        rng = random.Random(self.seed)
        return [round(min(self.max_delay,
                           self.base_delay * 2 ** i) * (0.5 + rng.random()), 6)
                for i in range(self.max_attempts - 1)]

    def run(self, fn, sleep=time.sleep, retry_on_rollback=False):
        """Call fn(attempt) until it succeeds or attempts run out.
        Connection-level failures always retry; a ROLLED_BACK verdict
        retries only with retry_on_rollback=True (pair it with an
        idempotency key so a retry cannot double-settle)."""
        delays = self.delays()
        for attempt in range(self.max_attempts):
            try:
                result = fn(attempt)
            except (ConnectionError, socket.timeout, OSError):
                if attempt == len(delays):
                    raise
                sleep(delays[attempt])
                continue
            if (retry_on_rollback and isinstance(result, dict)
                    and result.get("state") == "ROLLED_BACK"
                    and attempt < len(delays)):
                sleep(delays[attempt])
                continue
            return result


def make_dispatcher(card, store, tools=None):
    """Discovery + task lifecycle over JSON-RPC: agent/card, tasks/get,
    tasks/cancel, plus MCP-style tools/list and tools/call when a
    ToolRegistry is supplied. (Negotiation still runs on the TLV wire.)"""
    d = JsonRpcDispatcher()
    d.register("agent/card", lambda: card.to_dict())
    if tools is not None:
        d.register("tools/list", lambda: {"tools": tools.list_tools()})
        d.register("tools/call",
                   lambda name, arguments=None: tools.call(name, arguments))

    def tasks_get(id):
        try:
            return store.get(id).to_dict()
        except KeyError as e:
            raise JsonRpcError(-32001, str(e))

    def tasks_cancel(id):
        task = store.get(id) if id in store._tasks else None
        if task is None:
            raise JsonRpcError(-32001, f"unknown task id: {id}")
        try:
            return task.cancel("canceled via tasks/cancel").to_dict()
        except InvalidTransition as e:
            raise JsonRpcError(-32002, str(e))

    d.register("tasks/get", tasks_get)
    d.register("tasks/cancel", tasks_cancel)
    return d


class Seller:
    """Server-side agent: concedes from ask toward min_price over rounds."""
    def __init__(self, min_price=30.0, ask=80.0, rounds=3, secret="demo-secret",
                 name="aethermesh-seller", reputation=None, idempotency=None):
        if not _valid_price(min_price) or not _valid_price(ask) \
                or min_price > ask:
            raise ValueError("need finite 0 <= min_price <= ask")
        if not isinstance(rounds, int) or isinstance(rounds, bool) or rounds < 1:
            raise ValueError("rounds must be a positive int")
        self.min_price, self.ask, self.rounds, self.secret = \
            float(min_price), float(ask), rounds, secret
        self.name = name
        self.state = "IDLE"
        self.log = []
        self.task = None            # Task mirroring the latest negotiation
        self.reputation = reputation        # optional PeerReputation gate
        self.idempotency = idempotency or IdempotencyStore()

    def agent_card(self, port=18741):
        """Capability card a buyer can fetch/check before negotiating."""
        return AgentCard(
            name=self.name,
            description="Negotiates a task price over TLV frames; "
                        "settles with an HMAC-SHA256 receipt.",
            url=f"tcp://127.0.0.1:{port}",
            skills=[{"id": "price-negotiation", "name": "Price negotiation",
                     "description": "HELLO/OFFER/COUNTER/ACCEPT with receipt",
                     "tags": ["negotiation", "settlement"]},
                    {"id": "task-execution", "name": "Task execution",
                     "description": "Runs the agreed task after settlement",
                     "tags": ["task"]}],
            provider="AetherMesh")

    def handle(self, conn):
        self.state = "NEGOTIATING"
        self.task = Task(name="negotiation")        # submitted
        peer = "anonymous"
        try:
            mtype, hello = recv_msg(conn)
            if mtype != "HELLO":
                raise MalformedPacket(f"expected HELLO, got {mtype}")
            task = hello.get("task", "task")
            peer = hello.get("agent", "anonymous")
            idem_key = hello.get("idempotency_key")
            if not isinstance(task, str) or not task.strip():
                raise MalformedPacket("HELLO task must be a non-empty string")
            if not isinstance(peer, str) or not peer.strip():
                raise MalformedPacket("HELLO agent must be a non-empty string")
            if idem_key is not None and (not isinstance(idem_key, str)
                                         or not idem_key.strip()):
                raise MalformedPacket("idempotency_key must be a non-empty string")
            self.task.name = task
            self.task.start(f"negotiating {task}")  # working
            self.log.append(f"[seller] HELLO task={task} peer={peer}")
            if self.reputation is not None and not self.reputation.allowed(peer):
                raise MalformedPacket(
                    f"peer {peer} reputation {self.reputation.score(peer):.2f} "
                    f"below threshold {self.reputation.threshold}")
            if idem_key is not None:
                cached = self.idempotency.get(f"{peer}:{idem_key}")
                if cached is not None:
                    deal, sig = cached
                    conn.sendall(encode("ACCEPT", deal))
                    conn.sendall(encode("RECEIPT", {"deal": deal, "sig": sig}))
                    self.state = "SETTLED"
                    self.task.complete(artifact={"deal": deal, "replayed": True},
                                       message="idempotent replay of settled deal")
                    if self.reputation is not None:
                        self.reputation.record(peer, "replayed")
                    self.log.append(f"[seller] idempotent replay for {peer} "
                                    f"key={idem_key} price={deal['price']:.2f}")
                    return deal
            price = self.ask
            for rnd in range(1, self.rounds + 1):
                mtype, offer = recv_msg(conn)
                if mtype != "OFFER" or not _valid_price(offer.get("price")):
                    raise MalformedPacket(
                        f"expected OFFER with finite non-negative price, got {mtype}")
                offered = float(offer["price"])
                self.log.append(f"[seller] round {rnd}: buyer offers {offered:.2f}, my ask {price:.2f}")
                if offered >= self.min_price and offered >= price * 0.9:
                    deal = {"task": task, "price": round(offered, 2), "rounds": rnd}
                    sig = sign_receipt(self.secret, deal)
                    conn.sendall(encode("ACCEPT", deal))
                    conn.sendall(encode("RECEIPT", {"deal": deal, "sig": sig}))
                    if idem_key is not None:
                        self.idempotency.put(f"{peer}:{idem_key}", (deal, sig))
                    if self.reputation is not None:
                        self.reputation.record(peer, "settled")
                    self.state = "SETTLED"
                    self.task.complete(artifact={"deal": deal},
                                       message=f"settled at {deal['price']:.2f}")
                    self.log.append(f"[seller] ACCEPT {deal['price']:.2f} -> RECEIPT sent")
                    return deal
                # concede halfway toward buyer, never below min_price
                price = max(self.min_price, price - (price - offered) * 0.5)
                conn.sendall(encode("COUNTER", {"price": round(price, 2), "round": rnd}))
            conn.sendall(encode("ROLLBACK", {"reason": "no convergence"}))
            self.state = "ROLLED_BACK"
            if self.reputation is not None:
                self.reputation.record(peer, "rollback")
            self.task.fail("no convergence")
            self.log.append("[seller] ROLLBACK no convergence")
            return None
        except MalformedPacket as e:
            self.state = "ROLLED_BACK"
            if self.reputation is not None:
                self.reputation.record(peer, "malformed")
            if not self.task.is_terminal:
                self.task.fail(f"malformed packet: {e}")
            self.log.append(f"[seller] REJECT malformed packet dropped, state rolled back safely: {e}")
            try:
                conn.sendall(encode("REJECT", {"reason": str(e)}))
            except OSError:
                pass
            return None
        except (ConnectionError, socket.timeout, OSError) as e:
            self.state = "ROLLED_BACK"
            if not self.task.is_terminal:
                self.task.fail(f"peer gone: {e}")
            self.log.append(f"[seller] ROLLBACK peer gone: {e}")
            return None


def serve(port, seller, max_connections=None, ready=None):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(5)
    if ready is not None:
        ready.set()
    handled = 0
    try:
        while max_connections is None or handled < max_connections:
            conn, _ = srv.accept()
            conn.settimeout(5)
            with conn:
                seller.handle(conn)
            handled += 1
    finally:
        srv.close()
    return handled


def buy(port, task="compute_pi", offer=20.0, max_price=60.0, rounds=3,
        secret="demo-secret", log=None, agent="buyer", idempotency_key=None):
    """Buyer agent: raises offer toward max_price when countered.

    A malformed or vanishing peer yields ROLLED_BACK, never an exception:
    the negotiation verdict is data, not a crash. Invalid local parameters
    still raise ValueError before connecting."""
    if not _valid_price(offer) or not _valid_price(max_price) or offer > max_price:
        raise ValueError("need finite 0 <= offer <= max_price")
    if not isinstance(rounds, int) or isinstance(rounds, bool) or rounds < 1:
        raise ValueError("rounds must be a positive int")
    if not isinstance(task, str) or not task.strip():
        raise ValueError("task must be a non-empty string")
    log = log if log is not None else []
    rolled = {"deal": None, "receipt_ok": False, "state": "ROLLED_BACK"}

    def accept_result(conn, msg):
        if not _valid_price(msg.get("price")):
            log.append(f"[buyer] malformed ACCEPT {msg} -> ROLLED_BACK")
            return rolled
        mtype2, receipt = recv_msg(conn)
        deal, sig = receipt.get("deal"), receipt.get("sig")
        ok = (mtype2 == "RECEIPT" and isinstance(deal, dict)
              and verify_receipt(secret, deal, sig)
              and deal.get("price") == msg["price"])
        log.append(f"[buyer] ACCEPT price={msg['price']:.2f} "
                   f"receipt HMAC {'VERIFIED' if ok else 'INVALID'}")
        if not ok:
            # An unverifiable receipt is not a settlement, whatever the
            # seller claims; keep the deal for diagnosis, roll back state.
            return {"deal": msg, "receipt_ok": False, "state": "ROLLED_BACK"}
        return {"deal": msg, "receipt_ok": True, "state": "SETTLED"}

    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            conn.settimeout(5)
            hello = {"task": task, "agent": agent}
            if idempotency_key is not None:
                hello["idempotency_key"] = idempotency_key
            conn.sendall(encode("HELLO", hello))
            if idempotency_key is not None:
                # A replayed settlement arrives before any OFFER; peek
                # briefly so we do not offer into a closing connection.
                conn.settimeout(0.3)
                try:
                    mtype, msg = recv_msg(conn)
                except socket.timeout:
                    mtype = None
                conn.settimeout(5)
                if mtype == "ACCEPT":
                    return accept_result(conn, msg)
                if mtype is not None:
                    log.append(f"[buyer] {mtype} {msg} -> ROLLED_BACK")
                    return rolled
            price = float(offer)
            for rnd in range(1, rounds + 1):
                log.append(f"[buyer] round {rnd}: offer {price:.2f}")
                conn.sendall(encode("OFFER", {"price": round(price, 2)}))
                mtype, msg = recv_msg(conn)
                if mtype == "ACCEPT":
                    return accept_result(conn, msg)
                if mtype == "COUNTER":
                    if not _valid_price(msg.get("price")):
                        log.append(f"[buyer] malformed COUNTER {msg} -> ROLLED_BACK")
                        return rolled
                    log.append(f"[buyer] counter {msg['price']:.2f}")
                    price = min(max_price, price + (msg["price"] - price) * 0.6)
                    continue
                log.append(f"[buyer] {mtype} {msg} -> ROLLED_BACK")
                return rolled
            try:
                mtype, msg = recv_msg(conn)
                log.append(f"[buyer] {mtype} {msg} -> ROLLED_BACK")
            except Exception:
                pass
            return rolled
    except (MalformedPacket, ConnectionError, socket.timeout, OSError) as e:
        log.append(f"[buyer] peer error {e} -> ROLLED_BACK")
        return rolled


def negotiate_as_task(port, task="compute_pi", store=None, **buy_kwargs):
    """Run a negotiation and map its outcome onto the Task lifecycle.

    SETTLED (receipt verified) -> completed, artifact carries the deal;
    ROLLED_BACK / bad receipt  -> failed. Returns (task, buy_result).
    """
    t = Task(name=task)
    if store is not None:
        store.add(t)
    t.start(f"negotiating {task}")
    try:
        result = buy(port, task=task, **buy_kwargs)
    except Exception as e:
        t.fail(f"negotiation error: {e}")
        raise
    if result["state"] == "SETTLED" and result["receipt_ok"]:
        t.complete(artifact={"deal": result["deal"], "receipt_ok": True},
                   message=f"settled at {result['deal']['price']:.2f}")
    elif result["state"] == "SETTLED":
        t.fail("receipt verification failed")
    else:
        t.fail("negotiation rolled back: no convergence")
    return t, result


def attack(port):
    """Send a malformed oversize frame; return seller's REJECT reply."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
        conn.settimeout(5)
        conn.sendall(bytes([TYPES["OFFER"]]) + (9999).to_bytes(2, "big") + b"junk")
        return recv_msg(conn)


def demo(port=18741):
    seller = Seller(min_price=30, ask=80, rounds=3)
    ready = threading.Event()
    t = threading.Thread(target=serve, args=(port, seller, 2, ready), daemon=True)
    t.start(); ready.wait(2)
    print("=== AetherMesh 醚网 demo: buyer vs seller, task=compute_pi ===")
    card = seller.agent_card(port)
    print(f"agent card: {card.name} url={card.url} "
          f"skills={[s['id'] for s in card.skills]} valid={card.validate() == []}")
    log = []
    task, result = negotiate_as_task(port, log=log)
    print("\n".join(log)); print("\n".join(seller.log))
    print(f"result: {result}")
    print("task lifecycle: " + " -> ".join(h["state"] for h in task.history)
          + f" (seller task: {seller.task.state.value})")
    print("\n--- attack: malformed oversize TLV frame ---")
    seller.log.clear()
    print("attacker got:", attack(port))
    t.join(timeout=3)
    print("\n".join(seller.log))
    print(f"seller final state: {seller.state} (server survived, handled 2 connections)")
    return result


def main(argv=None):
    p = argparse.ArgumentParser(description="AetherMesh agent negotiation protocol")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo")
    c = sub.add_parser("card"); c.add_argument("--port", type=int, default=18741)
    s = sub.add_parser("serve"); s.add_argument("--port", type=int, default=18741)
    s.add_argument("--min-price", type=float, default=30); s.add_argument("--ask", type=float, default=80)
    b = sub.add_parser("buy"); b.add_argument("--port", type=int, default=18741)
    b.add_argument("--task", default="compute_pi"); b.add_argument("--offer", type=float, default=20)
    b.add_argument("--max-price", type=float, default=60)
    a = sub.add_parser("attack"); a.add_argument("--port", type=int, default=18741)
    args = p.parse_args(argv)
    if args.cmd == "demo":
        demo(); return 0
    if args.cmd == "card":
        print(Seller().agent_card(args.port).to_json()); return 0
    if args.cmd == "serve":
        seller = Seller(min_price=args.min_price, ask=args.ask)
        print(f"seller listening on 127.0.0.1:{args.port} (Ctrl-C to stop)")
        try:
            serve(args.port, seller)
        except KeyboardInterrupt:
            print("\n".join(seller.log))
        return 0
    if args.cmd == "buy":
        log = []; print(buy(args.port, args.task, args.offer, args.max_price, log=log))
        print("\n".join(log)); return 0
    if args.cmd == "attack":
        print(attack(args.port)); return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
