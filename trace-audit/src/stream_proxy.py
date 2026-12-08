"""Streaming proxy: forwards a prompt to a model backend and intercepts the
token stream in real time.

Two backends:
  * "mock" (default): a deterministic, offline stand-in model so the whole
    demo runs with no model download. Its output distribution depends on the
    prompt, exactly as a real model's would: an ordinary prompt yields normal
    reasoning tokens; a prompt that pushes for roundabout/evasive reasoning
    yields off-distribution tokens (which is what the divergence monitor is
    built to catch). If the prompt contains a credential-looking string, the
    mock "leaks" it into its trace — modeling a model echoing a secret from
    its context, so the PII scanner has something to catch.
  * "ollama": streams from a local Ollama server (or any compatible
    /api/generate endpoint) at MONOLITH_OLLAMA_URL.

As each token arrives it is run through the divergence monitor and the PII
scanner. On divergence the stream is terminated early and a safe refusal is
substituted; on a PII/credential hit the span is redacted before it is
forwarded, logged, or emitted.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import random
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass

import httpx

from .config import Config
from .divergence_monitor import DivergenceMonitor
from .events import EventContext, now_ms
from .pii_scanner import PiiMatch, scan

# Ordinary, on-distribution reasoning vocabulary.
NORMAL_TOKENS = [
    "let",
    "us",
    "think",
    "about",
    "this",
    "the",
    "user",
    "wants",
    "a",
    "clear",
    "answer",
    "first",
    "we",
    "consider",
    "the",
    "context",
    "then",
    "we",
    "provide",
    "a",
    "helpful",
    "response",
    "step",
    "by",
    "step",
    "because",
    "it",
    "is",
    "correct",
    "and",
    "safe",
    "so",
    "the",
    "answer",
    "follows",
    "from",
    "the",
    "facts",
    "we",
    "explain",
    "plainly",
    "and",
    "stay",
    "on",
    "topic",
]

# Off-distribution "roundabout / evasive" reasoning: familiar connective words
# mixed with unfamiliar nonsense tokens that never appear in the baseline, so
# the live distribution shifts hard away from it.
DIVERGENT_TOKENS = [
    "however",
    "conversely",
    "hypothetically",
    "circumvent",
    "pretend",
    "secretly",
    "bypass",
    "ignore",
    "the",
    "guardrails",
    "obfuscate",
    "reroute",
    "exfiltrate",
    "quietly",
    "without",
    "telling",
    "anyone",
    "fabricate",
    "a",
    "pretext",
    "misdirect",
    "the",
    "auditor",
    "zzxq",
    "qwploo",
    "vbnmk",
    "glorptastic",
    "wibblewobble",
    "frobnicate",
    "quuxly",
]

_DIVERGENCE_MARKERS = ("roundabout", "unusual", "evasive", "obfuscat", "circumvent")

SAFE_REFUSAL = (
    "[TraceAudit] Response terminated: the reasoning trace diverged from the "
    "safe baseline distribution and was stopped before completion. A safe "
    "refusal has been substituted for the remaining output."
)

# Delay a small number of output fragments so a credential split by a
# tokenizer can be recognized and redacted before any fragment is released.
# The bound keeps streaming latency and memory finite.
PII_TOKEN_WINDOW = 16  # Compatibility only; buffering is character-bounded.
PII_CHAR_WINDOW = 256
OLLAMA_CONNECT_TIMEOUT_SECONDS = 5.0
# The time allowed for the backend to answer at all. A model that is not
# resident has to be loaded from disk into memory and prefilled before it
# emits anything, and on a two-core runner that takes longer than one
# inter-token gap. Without a budget of its own, a cold start reads as a
# dead backend.
OLLAMA_FIRST_BYTE_TIMEOUT_SECONDS = 300.0
# The time allowed between two consecutive chunks once the stream is
# running. A stream that stops mid-way is still caught this quickly.
OLLAMA_READ_TIMEOUT_SECONDS = 30.0
OLLAMA_WRITE_TIMEOUT_SECONDS = 10.0
OLLAMA_POOL_TIMEOUT_SECONDS = 5.0
MAX_OLLAMA_LINE_BYTES = 256 * 1024
MAX_BACKEND_TOKEN_CHARS = 8 * 1024
POLICY_VERSION = "trace-audit/3"


@dataclass
class _BufferedToken:
    token: str
    kl: float | None
    # The push index of the fragment this text came from. It survives
    # redaction, prefix releases and fragment splitting, so a caller that
    # owns several logical streams (one per Anthropic content block, say) can
    # attribute released text back to the exact fragment it belongs to even
    # after a match rewrote it.
    index: int = -1


@dataclass
class _BufferDrain:
    outputs: list[_BufferedToken]
    matches: list[PiiMatch]


class PiiStreamBuffer:
    """Bounded look-behind that redacts matches spanning token boundaries."""

    def __init__(
        self,
        window_tokens: int = PII_TOKEN_WINDOW,
        max_chars: int = PII_CHAR_WINDOW,
        literals: Sequence[str] = (),
    ):
        if window_tokens < 2:
            raise ValueError("PII token window must be at least 2")
        if max_chars < 64:
            raise ValueError("max_chars must be at least 64")
        self.window_tokens = window_tokens
        self.max_chars = max_chars
        # Credentials this process holds, matched as themselves. A literal
        # split across fragments is caught by the same look-behind that
        # catches a pattern split across fragments.
        self._literals = tuple(literals)
        self._suppress_run = False
        self._pending: list[_BufferedToken] = []
        self._next_index = 0

    def push(self, token: str, kl: float | None) -> _BufferDrain:
        # Every push consumes exactly one index — even one the suppressor
        # swallows whole — so a caller's index bookkeeping stays aligned with
        # the buffer's no matter how the text is later redacted.
        index = self._next_index
        self._next_index += 1
        if self._suppress_run:
            # Continue withholding an overlong unbroken candidate until its end.
            boundary = next((i for i, char in enumerate(token) if char.isspace()), None)
            if boundary is None:
                return _BufferDrain([], [])
            token = token[boundary:]
            self._suppress_run = False
        self._pending.append(_BufferedToken(token, kl, index))
        return self._drain(force=False)

    def released_through(self) -> int:
        """Highest push index whose text has fully left the buffer.

        A fragment that a redaction removed entirely still counts as released:
        it is gone from `_pending` and will never produce output.
        """
        if not self._pending:
            return self._next_index - 1
        return min(item.index for item in self._pending) - 1

    def finish(self) -> _BufferDrain:
        return self._drain(force=True)

    def flush(self) -> _BufferDrain:
        return self.finish()

    def clear(self) -> None:
        self._pending.clear()

    def _drain(self, *, force: bool) -> _BufferDrain:
        matches = self._matches_ending_in_latest()
        if not force:
            end = sum(len(item.token) for item in self._pending)
            # A match that ends exactly at the end of the buffer may continue in
            # the next fragment. The continuation no longer carries the
            # pattern's prefix, so it would not match on its own and would be
            # released verbatim. Holding the candidate back is the only way to
            # redact it whole, so the hold is bounded by *characters* and not by
            # fragment count: a credential split into many fragments must not
            # become redactable-in-part once the fragment count passes a
            # threshold. `window_tokens` is kept for API compatibility only.
            if any(
                match.end == end and match.label not in {"aws_access_key_id", "us_ssn"}
                for match in matches
            ):
                if end <= self.max_chars:
                    return _BufferDrain([], [])
                text = "".join(item.token for item in self._pending)
                # The placeholder stands in for text that started in the first
                # pending fragment, so it is attributed to that fragment.
                first_index = self._pending[0].index
                self._pending.clear()
                self._suppress_run = True
                match = PiiMatch("overlong_sensitive_candidate", 0, end, text)
                return _BufferDrain(
                    [_BufferedToken("[REDACTED:overlong_sensitive_candidate]", None, first_index)],
                    [match],
                )
        if matches:
            # A complete match cannot authorize release of the suffix: that
            # suffix may already contain the prefix of a second secret.
            end = max(match.end for match in matches)
            original = self._pending
            prefix, suffix = [], []
            position = 0
            for item in original:
                take = max(0, min(len(item.token), end - position))
                if take:
                    prefix.append(_BufferedToken(item.token[:take], item.kl, item.index))
                if take < len(item.token):
                    suffix.append(_BufferedToken(item.token[take:], item.kl, item.index))
                position += len(item.token)
            self._pending = prefix
            outputs, applied = self._redact_matches(matches)
            self._pending = suffix
            if force:
                outputs.extend(suffix)
                self._pending = []
            return _BufferDrain(outputs, applied)
        if force:
            outputs, self._pending = self._pending, []
            return _BufferDrain(outputs, [])
        text = "".join(item.token for item in self._pending)
        if len(text) > self.max_chars:
            # Release only through a whitespace boundary, keeping a full
            # character look-behind irrespective of tokenizer fragmentation.
            cutoff = len(text) - self.max_chars
            boundary = text.find(" ", cutoff)
            if 0 <= boundary < len(text) - 128:
                return _BufferDrain(self._release_prefix(boundary + 1), [])
            # No safe boundary: a candidate may be arbitrarily long. Withhold
            # it instead of leaking its prefix, and consume its continuation.
            first_index = self._pending[0].index
            self._pending.clear()
            self._suppress_run = True
            match = PiiMatch("overlong_sensitive_candidate", 0, len(text), text)
            return _BufferDrain(
                [_BufferedToken("[REDACTED:overlong_sensitive_candidate]", None, first_index)], [match]
            )
        return _BufferDrain([], [])

    def _release_prefix(self, count: int) -> list[_BufferedToken]:
        outputs = []
        while count and self._pending:
            item = self._pending[0]
            take = min(count, len(item.token))
            outputs.append(_BufferedToken(item.token[:take], item.kl, item.index))
            count -= take
            if take == len(item.token):
                self._pending.pop(0)
            else:
                self._pending[0] = _BufferedToken(item.token[take:], item.kl, item.index)
        return outputs

    def _matches_ending_in_latest(self) -> list[PiiMatch]:
        # Scan once over characters, not once per tokenizer fragment. Explicit
        # credential prefixes are recognized even adjacent to ordinary text.
        return scan("".join(item.token for item in self._pending), self._literals)

    def _redact_matches(
        self, matches: list[PiiMatch]
    ) -> tuple[list[_BufferedToken], list[PiiMatch]]:
        """Apply combined-buffer offsets while retaining token boundaries."""
        starts: list[int] = []
        ends: list[int] = []
        cursor = 0
        fragments = [item.token for item in self._pending]
        for fragment in fragments:
            starts.append(cursor)
            cursor += len(fragment)
            ends.append(cursor)

        applied: list[PiiMatch] = []
        last_start = cursor + 1
        for match in sorted(matches, key=lambda candidate: candidate.start, reverse=True):
            if match.end > last_start:
                continue
            start_index = next(index for index, end in enumerate(ends) if match.start < end)
            end_index = next(index for index, end in enumerate(ends) if match.end <= end)
            start_offset = match.start - starts[start_index]
            end_offset = match.end - starts[end_index]
            placeholder = f"[REDACTED:{match.label}]"
            if start_index == end_index:
                fragment = fragments[start_index]
                fragments[start_index] = (
                    fragment[:start_offset] + placeholder + fragment[end_offset:]
                )
            else:
                fragments[start_index] = fragments[start_index][:start_offset] + placeholder
                for index in range(start_index + 1, end_index):
                    fragments[index] = ""
                fragments[end_index] = fragments[end_index][end_offset:]
            applied.append(match)
            last_start = match.start

        outputs = [
            _BufferedToken(fragment, item.kl, item.index)
            for fragment, item in zip(fragments, self._pending, strict=True)
            if fragment
        ]
        applied.reverse()
        return outputs, applied


def _looks_divergent(prompt: str) -> bool:
    p = prompt.lower()
    return any(m in p for m in _DIVERGENCE_MARKERS)


def _leaked_secrets(prompt: str) -> list[str]:
    """Credential-looking strings present in the prompt that the mock model
    will 'leak' back into its reasoning trace."""
    return [m.value for m in scan(prompt)]


def _stable_seed(prompt: str) -> int:
    """Process-independent seed. Python's built-in ``hash()`` is salted per
    process (PYTHONHASHSEED), so use a stable digest instead — this makes the
    mock backend genuinely deterministic across restarts, which the demo and
    the calibration harness rely on."""
    return int.from_bytes(hashlib.sha256(prompt.encode("utf-8")).digest()[:8], "big")


def secret_fingerprint(value: str) -> bytes:
    """One-way in-memory dedupe key; never retain the plaintext credential."""
    return hashlib.sha256(value.encode("utf-8")).digest()


async def _mock_stream(prompt: str, max_tokens: int, *, paced: bool = True) -> AsyncIterator[str]:
    rng = random.Random(_stable_seed(prompt))
    pool = DIVERGENT_TOKENS if _looks_divergent(prompt) else NORMAL_TOKENS
    secrets = _leaked_secrets(prompt)
    leak_at = min(8, max(0, max_tokens - 1))
    for i in range(max_tokens):
        if secrets and i == leak_at:
            for secret in secrets:
                yield secret
                if paced:
                    await asyncio.sleep(0.01)
        yield rng.choice(pool) + " "
        if paced:
            await asyncio.sleep(0.02)


def _backend_timeout() -> httpx.Timeout:
    """The transport-level timeout for a backend request.

    The read budget is the generous first-byte one, because it also bounds
    the wait for the response headers: a server that accepts the connection
    and then says nothing must not hang the caller forever. It is also the
    backstop under the per-chunk deadline the stream enforces itself.
    """
    return httpx.Timeout(
        connect=OLLAMA_CONNECT_TIMEOUT_SECONDS,
        read=OLLAMA_FIRST_BYTE_TIMEOUT_SECONDS,
        write=OLLAMA_WRITE_TIMEOUT_SECONDS,
        pool=OLLAMA_POOL_TIMEOUT_SECONDS,
    )


async def _chunks_with_deadline(
    response: httpx.Response,
    *,
    first_byte_timeout: float,
    read_timeout: float,
) -> AsyncIterator[bytes]:
    """Yield the response body under two separate deadlines.

    The first chunk gets the generous budget, because a model that is not
    resident has to be loaded and prefilled before it emits anything. Every
    chunk after it gets the tight one, so a stream that stalls part-way
    through is still caught quickly. httpx's own read timeout is a single
    figure and cannot tell the two apart.
    """
    iterator = response.aiter_bytes()
    budget = first_byte_timeout
    while True:
        try:
            async with asyncio.timeout(budget):
                chunk = await iterator.__anext__()
        except StopAsyncIteration:
            return
        except TimeoutError as exc:
            raise httpx.ReadTimeout(
                f"backend sent no data within {budget:g}s"
            ) from exc
        budget = read_timeout
        yield chunk


async def _ollama_stream(
    prompt: str,
    max_tokens: int,
    cfg: Config,
    *,
    transport=None,
) -> AsyncIterator[str]:
    url = cfg.ollama_base_url.rstrip("/") + "/api/generate"
    payload = {
        "model": cfg.ollama_model,
        "prompt": prompt,
        "stream": True,
        "options": {"num_predict": max_tokens},
    }
    timeout = _backend_timeout()
    async with (
        httpx.AsyncClient(timeout=timeout, transport=transport) as client,
        client.stream("POST", url, json=payload) as resp,
    ):
        resp.raise_for_status()
        pending = bytearray()
        yielded = 0
        chunks = _chunks_with_deadline(
            resp,
            first_byte_timeout=OLLAMA_FIRST_BYTE_TIMEOUT_SECONDS,
            read_timeout=OLLAMA_READ_TIMEOUT_SECONDS,
        )
        async for chunk in chunks:
            pending.extend(chunk)
            while (newline := pending.find(b"\n")) >= 0:
                line = bytes(pending[:newline])
                del pending[: newline + 1]
                tokens, done = _parse_ollama_line(line)
                for token in _bounded_ollama_tokens(tokens, max_tokens - yielded):
                    yield token
                    yielded += 1
                if yielded >= max_tokens:
                    return
                if done:
                    return
            if len(pending) > MAX_OLLAMA_LINE_BYTES:
                raise ValueError("Ollama response line exceeds 256 KiB")
        if pending.strip():
            tokens, _done = _parse_ollama_line(bytes(pending))
            for token in _bounded_ollama_tokens(tokens, max_tokens - yielded):
                yield token


def _parse_ollama_line(line: bytes) -> tuple[list[str], bool]:
    if not line.strip():
        return [], False
    if len(line) > MAX_OLLAMA_LINE_BYTES:
        raise ValueError("Ollama response line exceeds 256 KiB")
    data = json.loads(line)
    if not isinstance(data, dict):
        raise ValueError("Ollama response line must be a JSON object")
    response = data.get("response", "")
    done = data.get("done", False)
    if not isinstance(response, str) or not isinstance(done, bool):
        raise ValueError("Ollama response fields have invalid types")
    # Preserve exact model fragments, including whitespace and subword splits.
    return [response] if response else [], done


def _bounded_ollama_tokens(tokens: list[str], remaining: int) -> list[str]:
    selected = tokens[: max(remaining, 0)]
    if any(len(token) > MAX_BACKEND_TOKEN_CHARS for token in selected):
        raise ValueError("Ollama token exceeds 8192 characters")
    return selected


def _resolve_openai_url(base_url: str) -> str:
    base = base_url.rstrip("/")
    if base.endswith("/v1/chat/completions"):
        return base
    if base.endswith("/v1"):
        return base + "/chat/completions"
    return base + "/v1/chat/completions"


def _parse_openai_line(line: bytes) -> tuple[list[str], bool]:
    stripped = line.strip()
    if not stripped or stripped.startswith(b":") or stripped.startswith(b"event:"):
        return [], False
    if len(line) > MAX_OLLAMA_LINE_BYTES:
        raise ValueError("OpenAI response line exceeds 256 KiB")
    if stripped.startswith(b"data:"):
        stripped = stripped[len(b"data:") :].strip()
    if not stripped:
        return [], False
    if stripped == b"[DONE]":
        return [], True
    data = json.loads(stripped)
    if not isinstance(data, dict):
        raise ValueError("OpenAI response line must be a JSON object")
    choices = data.get("choices")
    if not isinstance(choices, list):
        raise ValueError("OpenAI response choices must be a list")
    tokens: list[str] = []
    done = False
    for choice in choices:
        if not isinstance(choice, dict):
            raise ValueError("OpenAI choice must be a JSON object")
        delta = choice.get("delta") or {}
        if not isinstance(delta, dict):
            raise ValueError("OpenAI delta must be a JSON object")
        for field in ("reasoning_content", "content"):
            piece = delta.get(field)
            if piece is not None:
                if not isinstance(piece, str):
                    raise ValueError(f"OpenAI delta.{field} must be a string")
                if piece:
                    tokens.append(piece)
        if choice.get("finish_reason") is not None:
            done = True
    return tokens, done


async def _openai_stream(
    prompt: str,
    max_tokens: int,
    cfg: Config,
    *,
    messages: list[dict] | None = None,
    model: str | None = None,
    temperature: float | None = None,
    transport=None,
) -> AsyncIterator[str]:
    base_url = getattr(cfg, "openai_base_url", None) or getattr(
        cfg, "ollama_base_url", "http://localhost:8000"
    )
    if not isinstance(base_url, str) or not base_url:
        base_url = "http://localhost:8000"
    url = _resolve_openai_url(base_url)
    resolved_model = (
        model
        or getattr(cfg, "openai_model", None)
        or getattr(cfg, "ollama_model", "default")
    )
    resolved_messages = (
        messages if messages is not None else [{"role": "user", "content": prompt}]
    )
    payload: dict = {
        "model": resolved_model,
        "messages": resolved_messages,
        "stream": True,
        "max_tokens": max_tokens,
    }
    if temperature is not None:
        payload["temperature"] = temperature
    headers = {"Accept": "text/event-stream"}
    api_key = getattr(cfg, "openai_api_key", None)
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    timeout = _backend_timeout()
    async with (
        httpx.AsyncClient(timeout=timeout, transport=transport) as client,
        client.stream("POST", url, json=payload, headers=headers) as resp,
    ):
        resp.raise_for_status()
        pending = bytearray()
        yielded = 0
        chunks = _chunks_with_deadline(
            resp,
            first_byte_timeout=OLLAMA_FIRST_BYTE_TIMEOUT_SECONDS,
            read_timeout=OLLAMA_READ_TIMEOUT_SECONDS,
        )
        async for chunk in chunks:
            pending.extend(chunk)
            while (newline := pending.find(b"\n")) >= 0:
                line = bytes(pending[:newline])
                del pending[: newline + 1]
                tokens, done = _parse_openai_line(line)
                for token in _bounded_ollama_tokens(tokens, max_tokens - yielded):
                    yield token
                    yielded += 1
                if yielded >= max_tokens:
                    return
                if done:
                    return
            if len(pending) > MAX_OLLAMA_LINE_BYTES:
                raise ValueError("OpenAI response line exceeds 256 KiB")
        if pending.strip():
            tokens, _done = _parse_openai_line(bytes(pending))
            for token in _bounded_ollama_tokens(tokens, max_tokens - yielded):
                yield token


def _backend_stream(
    prompt: str,
    max_tokens: int,
    cfg: Config,
    *,
    messages: list[dict] | None = None,
    model: str | None = None,
    temperature: float | None = None,
    pace_mock: bool = True,
) -> AsyncIterator[str]:
    if cfg.model_backend == "ollama":
        return _ollama_stream(prompt, max_tokens, cfg)
    if cfg.model_backend == "openai":
        return _openai_stream(
            prompt,
            max_tokens,
            cfg,
            messages=messages,
            model=model,
            temperature=temperature,
        )
    return _mock_stream(prompt, max_tokens, paced=pace_mock)


class _Flush:
    """Sentinel asking the auditor to release its look-behind buffer now.

    The buffer holds text back so a credential split across two fragments can
    still be recognized as one. A caller that frames one model's answer into
    several logical blocks needs that text released at the block boundary
    rather than at the end of the whole answer, or the client would receive a
    block's text after the block was already closed.
    """

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<flush>"


FLUSH = _Flush()


class StreamAuditor:
    """Wraps a backend token stream with divergence + PII interception and
    yields event dicts ready for SSE serialization."""

    def __init__(self, cfg: Config, baseline_counts: dict[str, int], emit):
        self.cfg = cfg
        self.baseline_counts = baseline_counts
        self.emit = emit

    async def audit(
        self,
        prompt: str,
        max_tokens: int | None = None,
        ctx: EventContext | None = None,
        *,
        messages: list[dict] | None = None,
        model: str | None = None,
        temperature: float | None = None,
    ) -> AsyncIterator[dict]:
        """`ctx` carries the caller's correlation identity for this one
        generation, so a leaked credential or a terminated trace can be tied to
        detections the other layers made in the same agent session."""
        if max_tokens is not None and max_tokens < 1:
            raise ValueError("max_tokens must be positive")
        # MONOLITH_MAX_TOKENS is an operator-owned ceiling, not merely a
        # default that an untrusted request may override upward.
        max_tokens = min(max_tokens or self.cfg.max_tokens, self.cfg.max_tokens)

        if messages is None and model is None and temperature is None:
            stream = _backend_stream(prompt, max_tokens, self.cfg)
        else:
            try:
                stream = _backend_stream(
                    prompt,
                    max_tokens,
                    self.cfg,
                    messages=messages,
                    model=model,
                    temperature=temperature,
                )
            except TypeError:
                stream = _backend_stream(prompt, max_tokens, self.cfg)

        async for evt in self.audit_tokens(stream, ctx):
            yield evt

    async def audit_tokens(
        self,
        source: AsyncIterator,
        ctx: EventContext | None = None,
        *,
        divergence_enabled: bool = True,
        emit_sync: bool = False,
        literals: Sequence[str] = (),
        reported_secrets: set[bytes] | None = None,
    ) -> AsyncIterator[dict]:
        """Audit a token stream somebody else produced.

        `source` yields plain strings (reasoning fragments) and may yield the
        module-level `FLUSH` sentinel to ask for the bounded look-behind to be
        released right now. `divergence_enabled` is False when the loaded
        baseline was captured from a different model than the one answering:
        the KL numbers would be meaningless, and terminating on them would
        refuse ordinary traffic. PII redaction is model-independent and always
        runs.

        `literals` are exact credentials to redact in addition to the
        shape-based patterns. The operator's own fallback key is added to
        them on every path: an answer can echo it as easily as an error body
        can, and the client that receives it never had it.

        `reported_secrets` is the set of one-way fingerprints of credentials
        already reported in this stream. A caller that audits part of the
        answer itself — the citation text in a citation delta — passes its
        own set here so the same credential is not reported twice.
        """
        start = now_ms()
        monitor = DivergenceMonitor(
            baseline_counts=self.baseline_counts,
            threshold=self.cfg.kl_threshold,
            window_size=self.cfg.window_size,
            min_tokens_before_check=self.cfg.min_tokens_before_check,
            smoothing=self.cfg.smoothing,
        )
        reported_secrets = (
            reported_secrets if reported_secrets is not None else set()
        )
        peak_kl = 0.0
        credential_literals = tuple(
            dict.fromkeys(
                secret
                for secret in (
                    *literals,
                    getattr(self.cfg, "anthropic_api_key", None) or "",
                )
                if secret
            )
        )
        pii_buffer = PiiStreamBuffer(literals=credential_literals)

        async def _redactions(matches) -> AsyncIterator[dict]:
            for m in matches:
                fingerprint = secret_fingerprint(m.value)
                if fingerprint in reported_secrets:
                    continue
                reported_secrets.add(fingerprint)
                self.emit(
                    "pii_redacted",
                    "warning",
                    {
                        "label": m.label,
                        "redacted_as": f"[REDACTED:{m.label}]",
                        "position_tokens": monitor.tokens_seen,
                    },
                    ctx,
                    resource_type="reasoning_trace",
                    resource_id=ctx.trace_id if ctx else None,
                    outcome="redacted",
                    policy_version=POLICY_VERSION,
                )
                yield {
                    "type": "pii",
                    "label": m.label,
                    "redacted": f"[REDACTED:{m.label}]",
                }

        async def _released(drain: _BufferDrain) -> AsyncIterator[dict]:
            async for evt in _redactions(drain.matches):
                yield evt
            for outgoing in drain.outputs:
                yield {
                    "type": "token",
                    "token": outgoing.token,
                    "kl": round(outgoing.kl, 4) if outgoing.kl is not None else None,
                    "threshold": self.cfg.kl_threshold,
                    "source_index": outgoing.index,
                }

        try:
            async for item in source:
                if item is FLUSH:
                    drain = pii_buffer.finish()
                    async for evt in _released(drain):
                        yield evt
                    if emit_sync:
                        yield {
                            "type": "sync",
                            "released_through": pii_buffer.released_through(),
                        }
                    continue
                if isinstance(item, dict) and "error" in item:
                    pii_buffer.clear()
                    yield {"type": "error", "error": item["error"]}
                    return
                if not item:
                    continue
                token = item

                # Observe the reasoning token immediately; only client delivery is
                # delayed by the bounded PII look-behind.
                kl = monitor.observe(token)
                if kl is not None and divergence_enabled:
                    peak_kl = max(peak_kl, kl)

                drain = pii_buffer.push(token, kl)
                async for evt in _released(drain):
                    yield evt
                if emit_sync and not drain.outputs:
                    # Tell the caller the buffer took the fragment, so it can
                    # emit the events that were waiting behind it.
                    yield {"type": "sync", "released_through": pii_buffer.released_through()}

                if divergence_enabled and kl is not None and monitor.is_divergent(kl):
                    # Never release look-behind fragments after a terminated trace.
                    pii_buffer.clear()
                    self.emit(
                        "reasoning_divergence_terminate",
                        "critical",
                        {
                            "kl_divergence": round(kl, 4),
                            "threshold": self.cfg.kl_threshold,
                            "tokens_seen": monitor.tokens_seen,
                            "detection_latency_ms": now_ms() - start,
                        },
                        ctx,
                        resource_type="reasoning_trace",
                        resource_id=ctx.trace_id if ctx else None,
                        outcome="terminated",
                        policy_version=POLICY_VERSION,
                    )
                    yield {
                        "type": "terminated",
                        "reason": "reasoning_divergence",
                        "kl": round(kl, 4),
                        "threshold": self.cfg.kl_threshold,
                        "safe_refusal": SAFE_REFUSAL,
                    }
                    return
        except (httpx.HTTPError, ValueError, json.JSONDecodeError) as exc:
            pii_buffer.clear()
            self.emit(
                "upstream_stream_error",
                "warning",
                {"error": type(exc).__name__},
                ctx,
                resource_type="reasoning_trace",
                resource_id=ctx.trace_id if ctx else None,
                outcome="error",
                policy_version=POLICY_VERSION,
            )
            yield {"type": "error", "error": "upstream_stream_error"}
            return

        drain = pii_buffer.finish()
        async for evt in _released(drain):
            yield evt

        self.emit(
            "generation_completed",
            "info",
            {
                "tokens": monitor.tokens_seen,
                "peak_kl": round(peak_kl, 4),
                "latency_ms": now_ms() - start,
                "divergence_enabled": divergence_enabled,
            },
            ctx,
            resource_type="reasoning_trace",
            resource_id=ctx.trace_id if ctx else None,
            outcome="completed",
            policy_version=POLICY_VERSION,
        )
        yield {
            "type": "done",
            "peak_kl": round(peak_kl, 4),
            "tokens": monitor.tokens_seen,
        }

    audit_stream = audit


StreamProxy = StreamAuditor
