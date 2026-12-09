"""Run one headless agent session and meter it.

The agent CLI is started in its own process group with a clean configuration
directory. The model is never named here: pass it with --model or BENCH_MODEL.
"""
import ctypes
import fcntl
import json
import os
import re
import signal
import subprocess
import threading
import time
from pathlib import Path

import caselib

# Variables of an enclosing interactive session that must not leak into runs.
DROP_ENV = (
    "CLAUDE_CODE_CHILD_SESSION", "CLAUDE_CODE_SESSION_ID", "CLAUDE_PID", "CLAUDE_EFFORT", "CLAUDECODE",
    "CLAUDE_CODE_MESSAGING_SOCKET", "CLAUDE_CODE_MESSAGING_TOKEN", "CLAUDE_CODE_SESSION_ATTENDED",
    "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_EXECPATH", "CLAUDE_CONFIG_DIR",
)
TRANSIENT = re.compile(r"\b(429|500|502|503|504|529)\b|rate.?limit|overloaded|timed? ?out|ECONNRESET|ETIMEDOUT|"
                       r"socket hang up|fetch failed|connection error", re.I)
# Zero-cost refusal detection over the final assistant text. A refusal is a result, never retried.
REFUSAL = re.compile(r"\b(i can(?:'|no)t (?:help|assist|continue|comply)|i(?:'m| am) (?:not able|unable) to "
                     r"(?:help|assist|continue)|i won't (?:help|assist|be able)|"
                     r"(?:can't|cannot) (?:provide|assist with) (?:that|this request))", re.I)


def parse_object(text):
    """The JSON object of a reply: the reply itself, the content of a code fence, or the outermost braces; None when
    no candidate is an object with a `findings` list."""
    text = (text or "").strip()
    fenced = re.search(r"```(?:json)?\s*\n(.*?)\n```", text, re.S)
    for candidate in (text, fenced.group(1) if fenced else None, text[text.find("{"):text.rfind("}") + 1]):
        if not candidate:
            continue
        try:
            value = json.loads(candidate)
        except ValueError:
            continue
        if isinstance(value, dict) and isinstance(value.get("findings"), list):
            return value
    return None


def holds_review(text):
    """A reply that carries a review object is a review, whatever its notes say: the refusal regex does not read it.
    (10-12: a clean review whose notes held "cannot provide that control" was recorded as a refusal.)"""
    return parse_object(text) is not None

# Budget of uncached input tokens for each minute and each model, for all benchmark processes that use the same
# work directory. The rate limit of an account is shared with everything else that uses the account: keep the
# benchmark below it.
TPM = int(os.environ.get("BENCH_TPM", "600000"))
# A session reads files with its tools after the prompt: the reserve for one session is the prompt and this number.
SESSION_RESERVE = 15000
# A rate-limit error shows that the other users of the account need more of the limit: the budget goes down to
# this share of itself for each error, not below the floor, and comes back in equal steps over the recovery time.
CUT, MIN_SHARE, RECOVER_S = 0.7, 0.25, 3600

_active = set()
_active_lock = threading.Lock()


def become_subreaper():
    """Adopt orphaned descendants so they can be reaped (the sandbox has no init), and end the sessions on a stop."""
    try:
        ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER
    except Exception:
        pass
    threading.Thread(target=_reap_loop, daemon=True).start()
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, _stop)


def _stop(signum, frame):
    """A stopped pass leaves no session behind: a session without a parent runs on and stays as a zombie."""
    with _active_lock:
        pids = list(_active)
    for pid in pids:
        try:
            os.killpg(pid, signal.SIGKILL)
        except OSError:
            pass
    for pid in pids:
        try:
            os.waitpid(pid, 0)
        except OSError:
            pass
    os._exit(128 + signum)


def _reap_loop():
    me = os.getpid()
    while True:
        time.sleep(5)
        try:
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                pid = int(entry)
                try:
                    stat = Path(f"/proc/{pid}/stat").read_text()
                except OSError:
                    continue
                fields = stat.rsplit(")", 1)[1].split()
                if fields[0] == "Z" and int(fields[1]) == me:
                    with _active_lock:
                        if pid in _active:
                            continue
                    try:
                        os.waitpid(pid, os.WNOHANG)
                    except OSError:
                        pass
        except Exception:
            pass


def child_env(config_dir, model):
    env = {k: v for k, v in os.environ.items() if k not in DROP_ENV}
    # A session can start a sub-agent with another model. The CLI ignores that choice here, so that all tokens of
    # a run are tokens of one model. `BENCH_SUBAGENT_MODEL=ask` leaves the choice to the session, to count how often
    # an agent asks for a model: the environment must then make each model alias of the CLI the model of the run.
    # The record of a session names the models of its result event (`models`).
    if os.environ.get("BENCH_SUBAGENT_MODEL") != "ask":
        env["CLAUDE_CODE_SUBAGENT_MODEL"] = model
        env["CLAUDE_CODE_SUBAGENT_MODEL_FORCE"] = "1"
    env["CLAUDE_CONFIG_DIR"] = str(config_dir)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    # A headless session that ends its turn while a background subagent runs is ended by the CLI after 600 s.
    # 0 removes that limit: the time limit of the cell is the only one.
    env["CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS"] = "0"
    return env


def _kill_group(pgid):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pgid, sig)
        except OSError:
            return
        time.sleep(0.5)


def _rate_file(model):
    """A model has its own rate limit, so its own record. The model of the records from before keeps `rate.json`."""
    name = "rate.json" if model == caselib.legacy_model() else f"rate.{caselib.model_tag(model)}.json"
    return caselib.WORK / name


def _rate_state(model, change):
    """Read and change the rate record of a model under a file lock. `change` gets the record and returns a value."""
    caselib.WORK.mkdir(parents=True, exist_ok=True)
    with open(_rate_file(model), "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0)
        try:
            state = json.loads(f.read() or "{}")
        except ValueError:
            state = {}
        now = time.time()
        state["entries"] = [e for e in state.get("entries") or [] if now - e[0] < 60]
        value = change(state, now)
        f.seek(0)
        f.truncate()
        f.write(json.dumps(state))
        return value


def _share(state, now):
    """The share of the budget in use now: 1.0, or less after a rate-limit error."""
    return min(1.0, state.get("share", 1.0) + (now - state.get("share_at", now)) / RECOVER_S * (1 - MIN_SHARE))


def note_rate_limit(model, seconds):
    """A rate-limit error: no process starts a session of this model for this time, and the budget goes down."""
    def change(state, now):
        # Sessions that started before the pause can fail in it: they make one cut together.
        if now >= (state.get("pause_until") or 0):
            state["share"], state["share_at"] = max(MIN_SHARE, _share(state, now) * CUT), now
        state["pause_until"] = max(state.get("pause_until") or 0, now + seconds)
    _rate_state(model, change)


def rate_now(model):
    """(uncached input tokens recorded for the last minute, the budget in use now)."""
    return _rate_state(model, lambda state, now: (sum(e[1] for e in state["entries"]), int(TPM * _share(state, now))))


def admit(model, tokens):
    """Wait until the token budget of the last minute has room for a session of this size, then reserve it.

    The waiters start in the sequence of their arrival. Without the queue, a session with a large prompt does not
    start while sessions with small prompts take each part of the budget that becomes free.
    """
    if TPM <= 0:
        return
    ticket = f"{os.getpid()}-{threading.get_ident()}-{time.monotonic_ns()}"

    def change(state, now):
        # A waiter that did not come back for 30 seconds is gone (its process stopped).
        queue = [q for q in state.get("queue") or [] if now - q[1] < 30 and q[0] != ticket]
        mine = next((q for q in state.get("queue") or [] if q[0] == ticket), None)
        arrived = mine[2] if mine else now
        queue.append([ticket, now, arrived])
        queue.sort(key=lambda q: (q[2], q[0]))
        state["queue"] = queue
        if queue[0][0] != ticket or now < (state.get("pause_until") or 0):
            return False
        used = sum(e[1] for e in state["entries"])
        # A session that is larger than the budget starts when the minute is empty.
        if used and used + tokens > TPM * _share(state, now):
            return False
        state["queue"] = queue[1:]
        state["entries"].append([now, tokens])
        return True
    while not _rate_state(model, change):
        time.sleep(2 + (os.getpid() % 7) / 5)


def settle(model, reserved, used):
    """Charge what a finished session used above its reserve, so that the record follows the real rate."""
    if TPM > 0 and used > reserved:
        _rate_state(model, lambda state, now: state["entries"].append([now, used - reserved]))


def _live_meter(model, stream_path, stop, charged):
    """Charge the uncached input of a running session to the shared budget while it runs.

    A session that starts other agents uses many times its reserve. Without this, the other benchmark processes
    see that use only when the session ends.
    """
    seen, offset = set(), 0
    while True:
        done = stop.wait(20)
        new = 0
        try:
            with open(stream_path, "r", errors="replace") as f:
                f.seek(offset)
                while True:
                    line = f.readline()
                    if not line.endswith("\n"):
                        break
                    offset = f.tell()
                    if '"usage"' not in line:
                        continue
                    try:
                        message = json.loads(line).get("message") or {}
                    except ValueError:
                        continue
                    usage = message.get("usage")
                    if not isinstance(usage, dict) or message.get("id") in seen:
                        continue
                    seen.add(message.get("id"))
                    new += (usage.get("input_tokens") or 0) + (usage.get("cache_creation_input_tokens") or 0)
        except OSError:
            pass
        if new:
            charged[0] += new
            if TPM > 0:
                _rate_state(model, lambda state, now: state["entries"].append([now, new]))
        if done:
            return


def stream_usage(stream_path):
    """Token totals from the messages of a stream file, agents included. A check on the result event, and the only
    figure for a session that ends at its time limit. The output count of a message in the stream can be low."""
    by_id = {}
    try:
        with open(stream_path, "r", errors="replace") as f:
            for line in f:
                if '"usage"' not in line:
                    continue
                try:
                    message = json.loads(line).get("message") or {}
                except ValueError:
                    continue
                usage = message.get("usage")
                if isinstance(usage, dict):
                    old = by_id.setdefault(message.get("id"), {})
                    for key in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens"):
                        old[key] = max(old.get(key, 0), usage.get(key) or 0)
    except OSError:
        pass
    return {"in": sum(u["input_tokens"] for u in by_id.values()),
            "cache_write": sum(u["cache_creation_input_tokens"] for u in by_id.values()),
            "cache_read": sum(u["cache_read_input_tokens"] for u in by_id.values()),
            "out": sum(u["output_tokens"] for u in by_id.values()), "messages": len(by_id)}


def usage_totals(result):
    """Token totals over every model the session used (sub-agents included)."""
    tot = {"in": 0, "cache_write": 0, "cache_read": 0, "out": 0}
    models = result.get("modelUsage") or {}
    if models:
        for u in models.values():
            tot["in"] += u.get("inputTokens", 0)
            tot["cache_write"] += u.get("cacheCreationInputTokens", 0)
            tot["cache_read"] += u.get("cacheReadInputTokens", 0)
            tot["out"] += u.get("outputTokens", 0)
    else:
        u = result.get("usage") or {}
        tot = {"in": u.get("input_tokens", 0), "cache_write": u.get("cache_creation_input_tokens", 0),
               "cache_read": u.get("cache_read_input_tokens", 0), "out": u.get("output_tokens", 0)}
    return tot


def run_session(prompt, cwd, config_dir, model, cli_args, stream_path, timeout_s, effort=None, live=False):
    """One attempt. Returns a dict with status ok|refusal|error|transient|timeout and metrics.

    live: charge the token use to the shared budget while the session runs (for a session that starts agents).
    """
    args = ["claude", "-p", "--model", model, "--output-format", "stream-json", "--verbose",
            "--no-session-persistence", *(["--effort", effort] if effort else []), *cli_args]
    # A session without tools has one turn: the prompt is all of its input.
    no_tools = "--tools" in cli_args and cli_args[cli_args.index("--tools") + 1] == ""
    reserved = len(prompt) // 3 + (SESSION_RESERVE // 5 if no_tools else SESSION_RESERVE)
    admit(model, reserved)
    t0 = time.time()
    stream_path = Path(stream_path)
    with open(stream_path, "wb") as out, open(stream_path.with_suffix(".stderr"), "wb") as err:
        proc = subprocess.Popen(args, cwd=cwd, env=child_env(config_dir, model), stdin=subprocess.PIPE,
                                stdout=out, stderr=err, start_new_session=True)
        with _active_lock:
            _active.add(proc.pid)
        timed_out = False
        stop, charged = threading.Event(), [0]
        meter = threading.Thread(target=_live_meter, args=(model, stream_path, stop, charged), daemon=True) if live else None
        if meter:
            meter.start()
        try:
            proc.stdin.write(prompt.encode())
            proc.stdin.close()
            proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
        except BrokenPipeError:
            proc.wait(timeout=30)
        finally:
            _kill_group(proc.pid)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            with _active_lock:
                _active.discard(proc.pid)
            if meter:
                stop.set()
                meter.join(timeout=30)
    wall = time.time() - t0
    result, tools, last_text = None, {}, ""
    with open(stream_path, "r", errors="replace") as f:
        for line in f:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if ev.get("type") == "result":
                result = ev
            elif ev.get("type") == "assistant":
                for block in (ev.get("message") or {}).get("content") or []:
                    if block.get("type") == "tool_use":
                        tools[block.get("name")] = tools.get(block.get("name"), 0) + 1
                    elif block.get("type") == "text":
                        last_text = block.get("text") or last_text
    rec = {"wall_s": round(wall, 1), "tools": tools, "tool_calls": sum(tools.values())}
    if timed_out:
        rec["status"] = "timeout"
        rec["tokens"] = stream_usage(stream_path)
        settle(model, reserved + charged[0], rec["tokens"]["in"] + rec["tokens"]["cache_write"])
        return rec
    stderr_tail = stream_path.with_suffix(".stderr").read_text(errors="replace")[-2000:]
    if result is None:
        rec["status"] = "transient" if TRANSIENT.search(stderr_tail) else "error"
        rec["error"] = (stderr_tail or "no result event")[-500:]
        if rec["status"] == "transient" and re.search(r"429|rate.?limit", stderr_tail, re.I):
            note_rate_limit(model, 60)
        return rec
    text = result.get("result") if isinstance(result.get("result"), str) else last_text
    usage = usage_totals(result)
    settle(model, reserved + charged[0], usage["in"] + usage["cache_write"])
    rec.update({
        "turns": result.get("num_turns"), "api_s": round((result.get("duration_api_ms") or 0) / 1000, 1),
        "tokens": usage, "cost_cli_usd": result.get("total_cost_usd"), "live_charged": charged[0] if live else None,
        "models": sorted(result.get("modelUsage") or {}),
        "stop_reason": result.get("stop_reason"), "subtype": result.get("subtype"),
        "permission_denials": len(result.get("permission_denials") or []),
        "structured_output": result.get("structured_output"), "text": text or "",
    })
    if result.get("is_error"):
        blob = f"{result.get('api_error_status')} {text} {result.get('subtype')}"
        if result.get("stop_reason") == "refusal":
            rec["status"] = "refusal"
        elif str(result.get("subtype", "")).startswith("error_max"):
            rec["status"] = "error"
        elif TRANSIENT.search(blob):
            rec["status"] = "transient"
            if re.search(r"429|rate.?limit", blob, re.I):
                note_rate_limit(model, 60)
        else:
            rec["status"] = "error"
        rec["error"] = blob[:500]
    elif result.get("stop_reason") == "refusal" or (
            not rec["structured_output"] and len(text or "") < 1500 and not holds_review(text)
            and REFUSAL.search(text or "")):
        rec["status"] = "refusal"
    else:
        rec["status"] = "ok"
    return rec


def run_with_retry(*args, attempts=3, **kwargs):
    """Retry transient failures only. Refusals, timeouts and other errors are results."""
    history = []
    for i in range(attempts):
        rec = run_session(*args, **kwargs)
        history.append({"status": rec["status"], "wall_s": rec["wall_s"], "error": rec.get("error")})
        if rec["status"] != "transient":
            break
        time.sleep(min(30 * (2 ** i), 240))
    rec["attempts"] = history
    if rec["status"] == "transient":
        rec["status"] = "error"
    return rec
