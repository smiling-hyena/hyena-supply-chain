"""OpenAI-compatible adapter for the defensive LLM, local or remote.

Two servers speak this protocol with different spellings, and the difference is not
optional: llama.cpp takes ``repeat_penalty``/``repeat_last_n`` and a
``response_format`` of ``{"type": "json_object", "schema": ...}``, while vLLM takes
``repetition_penalty`` and ``{"type": "json_schema", ...}``. Sending one server the
other's spelling does not fail loudly -- an unknown sampling field is ignored and an
unknown ``response_format`` type is rejected or silently unconstrained -- so the
dialect is part of the configuration and part of ``config_hash``.

The endpoint check follows the same rule. A loopback address needs nothing; anything
else has to be turned on deliberately (``allow_remote_server``) and then carries
HTTPS and an API key, because the request body contains excerpts of the package under
analysis. Moving the model off this machine changes who sees that material, which is
a decision to make once and record, not a default to drift into.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from hyena_contracts import (
    LlmInput,
    ProducerInfo,
    SignalSeverity,
    Verdict,
    VerdictLabel,
)

from hyena_llm.probability import ProbabilityScore, score_verdict_logprobs
from hyena_llm.prompting import compact_model_input, visible_signal_ids
from hyena_llm.semantic import (
    ADJUDICATION_POLICY_VERSION,
    MAX_MODEL_INPUT_CHARS,
    PROMPT_VERSION,
    SEMANTIC_SYSTEM_PROMPT,
    apply_verified_adjudication,
    model_input,
)

# Fewer than 3 alternatives cannot cover all three verdict labels at one token position,
# but 3 is not enough: it depends on how far down the ranking a model's own spelling of
# each label falls. A value tuned for one model does not transfer -- if `Susp` or `sus`
# ranks below the cut, `suspicious` is never visible and every probability comes back
# `unavailable` (`candidate_tokens_incomplete`). 20 covers the supported models, and the
# same constant has to hold across legs or a comparison measures the constant instead of
# the model. Raising it costs only response size -- decoding is unchanged.
TOP_LOGPROBS = 20

RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "label": {
            "type": "string",
            "enum": [
                "benign",
                "suspicious",
                "malicious",
                "insufficient_evidence",
                "inconclusive",
            ],
        },
        "risk_score": {"type": "number", "minimum": 0, "maximum": 1},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "rationale": {"type": "string", "minLength": 1, "maxLength": 800},
        "evidence_signal_ids": {
            "type": "array",
            "items": {"type": "string", "format": "uuid"},
            # No `uniqueItems`. vLLM's structured-output grammar does not implement it
            # and rejects the whole request -- `Grammar error: Unimplemented keys:
            # ["uniqueItems"]`, HTTP 400 on *every* verdict. A logprobs probe cannot find
            # it, because it asks for a bare label and never sends this schema. Uniqueness
            # is not the server's job anyway: the parse deduplicates the ids it accepts.
            "maxItems": 12,
        },
    },
    "required": [
        "label",
        "risk_score",
        "confidence",
        "rationale",
        "evidence_signal_ids",
    ],
    "additionalProperties": False,
}


CITATION_REPAIR_NOTE = (
    "Your previous answer chose suspicious or malicious but cited no signal ID. "
    "Answer again for the same input. Cite in evidence_signal_ids every signal ID "
    "your reasoning actually relies on. If no supplied signal supports a suspicious "
    "or malicious verdict, answer insufficient_evidence instead. Do not invent an ID."
)


ABSTENTION_GROUNDING_NOTE = (
    "Your previous answer did not reach suspicious or malicious, and cited no signal ID, "
    "while the input contains at least one signal the static analyzer graded "
    "high-confidence. Answer again for the same input. Read those signals and cite in "
    "evidence_signal_ids every signal ID your reasoning relies on. If they genuinely do "
    "not support a suspicious or malicious verdict, keep your label and cite the signals "
    "you considered anyway, stating in the rationale why they do not. Do not change your "
    "label unless the evidence changes it. Do not invent an ID."
)

# Tier and severities the static analyzer uses for a finding that stands on its own.
# A verdict that dismisses one of these without naming it is what this challenge asks about.
_HIGH_CONFIDENCE_TIER = "high_confidence"
_STRONG_SEVERITIES = frozenset({SignalSeverity.CRITICAL, SignalSeverity.HIGH})

# Labels that decline to call the package suspicious or malicious. The exact complement of
# the set citation repair challenges, so every uncited verdict gets exactly one challenge.
_ABSTAINING_LABELS = frozenset(
    {VerdictLabel.BENIGN, VerdictLabel.INSUFFICIENT_EVIDENCE, VerdictLabel.INCONCLUSIVE}
)


def _is_context_overflow(detail: str) -> bool:
    """Whether a 400 says the prompt did not fit, in either server's wording."""

    lowered = detail.casefold()
    return (
        "maximum context length" in lowered  # vLLM
        or "exceeds the available context size" in lowered  # llama.cpp
        or "context length exceeded" in lowered
    )


class LocalLlmError(RuntimeError):
    """The configured local model could not produce a valid Hyena verdict."""


class LocalLlmTruncatedError(LocalLlmError):
    """The model's answer was cut off at the token budget before the JSON closed.

    Kept separate because it is the one failure a retry can actually fix, and only
    by changing something: retrying with a different seed and the same budget cuts
    the answer at the same place again. The diagnostic signature is
    ``finish_reason='length'`` with the JSON ending mid-string.
    """


class LocalLlmUnavailableError(LocalLlmError):
    """The model server did not answer, or answered that it is not serving.

    Not the package's failure, and not one a different seed fixes. While the server is
    unreachable its proxy may answer 404, and every analysis would spend its attempts on
    that and be dead-lettered. Kept apart so the
    worker can hold the job instead (``hyena_worker.analyze``).
    """


class LocalLlmContextOverflowError(LocalLlmError):
    """The request did not fit the model's context window.

    A retry with the same input fails the same way, every time: the server refuses it
    before generating anything. The plain retry path would re-run the whole analysis and
    could hold a worker for a long time. So this is kept apart: the client shrinks the
    input and asks again, and if the smallest input still does not fit, the failure is
    final.
    """


# A proxy in front of a stopped model answers 404 for the route; the rest are a server
# that is restarting, overloaded or behind a dead gateway.
_SERVER_UNAVAILABLE_STATUSES = frozenset({404, 408, 429, 500, 502, 503, 504})

# The smallest input the client will shrink to on a context overflow. Below this the
# model is no longer being shown the package's signals in any useful sense, and a
# verdict from it would look like a verdict without being one.
MIN_MODEL_INPUT_CHARS = 9_000

# How far the budget may grow across retries. The configured value is what almost
# every package needs; a handful of large ones (big bundlers and browser tooling)
# need more, and 4096 is the ceiling the config validator already enforces.
MAX_TOKEN_BUDGET = 4096

# Sent on every request to the model server. The default urllib agent can be blocked by a
# proxy in front of a hosted server, and a blocked request looks exactly like a model that
# refused to answer.
USER_AGENT = "hyena-llm/1.0"


# The two OpenAI-compatible servers this adapter targets. They differ in how a
# sampling penalty is named and in how a JSON schema is attached to a request.
DIALECT_LLAMA_CPP = "llama.cpp"
DIALECT_VLLM = "vllm"
SERVER_DIALECTS = frozenset({DIALECT_LLAMA_CPP, DIALECT_VLLM})

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

# The window llama.cpp applies the repetition penalty over. vLLM has no equivalent --
# its ``repetition_penalty`` applies to the whole context -- so the window is only
# meaningful in the llama.cpp dialect and must stay at this value in the other.
DEFAULT_REPETITION_WINDOW = 64


@dataclass(frozen=True, slots=True)
class LocalLlmConfig:
    """Connection and reproducibility settings for an OpenAI-compatible model server."""

    base_url: str
    model: str
    api_key: str | None = None
    model_revision: str | None = None
    timeout_seconds: float = 180.0
    max_tokens: int = 700
    temperature: float = 0.0
    seed: int = 42
    # Named for what it does rather than for the spelling either server happens to
    # use. The dialect decides which field name goes on the wire.
    repetition_penalty: float = 1.0
    repetition_window: int = DEFAULT_REPETITION_WINDOW
    server_dialect: str = DIALECT_LLAMA_CPP
    # A model server outside this machine sees the package excerpts in the request.
    # That is a change in who handles the analysis material, so it is refused unless
    # it was asked for.
    allow_remote_server: bool = False
    prompt_cache_enabled: bool = True
    prompt_cache_ram_mib: int = 2048
    chat_template_revision: str | None = None
    # A local model occasionally returns a body that is not a usable verdict at
    # all (truncated JSON, a wrong shape). Retrying that costs one more request;
    # not retrying costs the whole sample. The retry uses a different seed --
    # replaying the same seed at temperature 0 would just reproduce the same
    # broken output.
    max_attempts: int = 2
    # A suspicious or malicious verdict that cites no signal ID is downgraded to
    # insufficient_evidence by the deterministic policy. When enabled, the model
    # gets exactly one chance to supply the IDs it relied on before that happens.
    citation_repair_enabled: bool = True
    abstention_grounding_enabled: bool = True

    def __post_init__(self) -> None:
        parsed = urllib.parse.urlparse(self.base_url)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError("LLM server URL must be http or https")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("LLM server URL contains unsupported components")
        if parsed.hostname not in _LOOPBACK_HOSTS:
            if not self.allow_remote_server:
                raise ValueError(
                    "LLM server must use a loopback address unless allow_remote_server is set"
                )
            if parsed.scheme != "https":
                raise ValueError("a remote LLM server must be reached over HTTPS")
            if not self.api_key:
                raise ValueError("a remote LLM server must be authenticated with an API key")
        if self.server_dialect not in SERVER_DIALECTS:
            raise ValueError(f"LLM server dialect must be one of {sorted(SERVER_DIALECTS)}")
        if (
            self.server_dialect != DIALECT_LLAMA_CPP
            and self.repetition_window != DEFAULT_REPETITION_WINDOW
        ):
            # Accepting it would mean accepting a setting that never reaches the
            # server, and the run would look configured when it was not.
            raise ValueError("repetition_window applies only to the llama.cpp dialect")
        if not self.model.strip():
            raise ValueError("local LLM model name must not be empty")
        if self.timeout_seconds <= 0:
            raise ValueError("local LLM timeout must be positive")
        if not 1 <= self.max_tokens <= 4096:
            raise ValueError("local LLM max_tokens must be between 1 and 4096")
        if not 0 <= self.temperature <= 2:
            raise ValueError("local LLM temperature must be between 0 and 2")
        if not 1.0 <= self.repetition_penalty <= 2.0:
            raise ValueError("local LLM repetition_penalty must be between 1 and 2")
        if not 0 <= self.repetition_window <= 4096:
            raise ValueError("local LLM repetition_window must be between 0 and 4096")
        if not 128 <= self.prompt_cache_ram_mib <= 65536:
            raise ValueError("prompt cache RAM limit must be between 128 and 65536 MiB")
        if not 1 <= self.max_attempts <= 5:
            raise ValueError("local LLM max_attempts must be between 1 and 5")

    @classmethod
    def from_env(cls) -> LocalLlmConfig | None:
        """Return configuration when HYENA_LLM_BASE_URL is set, otherwise disable the runtime."""

        base_url = os.getenv("HYENA_LLM_BASE_URL")
        if not base_url:
            return None
        return cls(
            base_url=base_url,
            model=os.getenv("HYENA_LLM_MODEL", "cybersec-assistant-3b-q8_0"),
            api_key=os.getenv("HYENA_LLM_API_KEY"),
            model_revision=os.getenv("HYENA_LLM_MODEL_REVISION"),
            timeout_seconds=float(os.getenv("HYENA_LLM_TIMEOUT_SECONDS", "180")),
            max_tokens=int(os.getenv("HYENA_LLM_MAX_TOKENS", "700")),
            temperature=float(os.getenv("HYENA_LLM_TEMPERATURE", "0")),
            seed=int(os.getenv("HYENA_LLM_SEED", "42")),
            # The older llama.cpp-shaped names are still read, so a host configured
            # before the rename keeps the value it was set to instead of silently
            # falling back to the default.
            repetition_penalty=float(
                os.getenv("HYENA_LLM_REPETITION_PENALTY")
                or os.getenv("HYENA_LLM_REPEAT_PENALTY", "1")
            ),
            repetition_window=int(
                os.getenv("HYENA_LLM_REPETITION_WINDOW")
                or os.getenv("HYENA_LLM_REPEAT_LAST_N", str(DEFAULT_REPETITION_WINDOW))
            ),
            server_dialect=os.getenv("HYENA_LLM_SERVER_DIALECT", DIALECT_LLAMA_CPP),
            allow_remote_server=os.getenv("HYENA_LLM_ALLOW_REMOTE_SERVER", "0") != "0",
            prompt_cache_enabled=os.getenv("HYENA_LLM_PROMPT_CACHE", "1") != "0",
            prompt_cache_ram_mib=int(os.getenv("HYENA_LLM_PROMPT_CACHE_RAM_MIB", "2048")),
            chat_template_revision=os.getenv("HYENA_LLM_CHAT_TEMPLATE_REVISION"),
            max_attempts=int(os.getenv("HYENA_LLM_MAX_ATTEMPTS", "2")),
            citation_repair_enabled=os.getenv("HYENA_LLM_CITATION_REPAIR", "1") != "0",
            abstention_grounding_enabled=os.getenv("HYENA_LLM_ABSTENTION_GROUNDING", "1") != "0",
        )

    @property
    def normalized_base_url(self) -> str:
        # The server root. Requests append /v1/..., and OpenAI-style endpoints are
        # usually written with /v1 already on them (vLLM's docs, hosted proxy URLs):
        # kept, that would become /v1/v1/chat/completions and a 404 on every call.
        base = self.base_url.rstrip("/")
        return base.removesuffix("/v1") if base.endswith("/v1") else base

    @property
    def is_remote(self) -> bool:
        return urllib.parse.urlparse(self.base_url).hostname not in _LOOPBACK_HOSTS

    @property
    def config_hash(self) -> str:
        public_config = {
            "base_url": self.normalized_base_url,
            "model": self.model,
            "model_revision": self.model_revision,
            "timeout_seconds": self.timeout_seconds,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "seed": self.seed,
            "repetition_penalty": self.repetition_penalty,
            "repetition_window": self.repetition_window,
            "server_dialect": self.server_dialect,
            "prompt_cache_enabled": self.prompt_cache_enabled,
            "prompt_cache_ram_mib": self.prompt_cache_ram_mib,
            "chat_template_revision": self.chat_template_revision,
            "max_attempts": self.max_attempts,
            "citation_repair_enabled": self.citation_repair_enabled,
            "abstention_grounding_enabled": self.abstention_grounding_enabled,
            "prompt_version": PROMPT_VERSION,
            "adjudication_policy_version": ADJUDICATION_POLICY_VERSION,
        }
        encoded = json.dumps(public_config, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(encoded).hexdigest()


def _sampling_fields(config: LocalLlmConfig) -> dict[str, Any]:
    """The repetition penalty under the name the configured server reads.

    llama.cpp reads ``repeat_penalty`` with a ``repeat_last_n`` window; vLLM reads
    ``repetition_penalty`` over the whole context. Neither rejects the other name --
    an unknown sampling field is dropped -- so sending both, or the wrong one, would
    quietly run without the penalty rather than fail.
    """

    if config.server_dialect == DIALECT_VLLM:
        return {"repetition_penalty": config.repetition_penalty}
    return {
        "repeat_penalty": config.repetition_penalty,
        "repeat_last_n": config.repetition_window,
    }


def _schema_fields(config: LocalLlmConfig, response_schema: dict[str, Any]) -> dict[str, Any]:
    """The verdict schema attached the way the configured server accepts it.

    llama.cpp takes a ``schema`` alongside ``json_object``. vLLM takes OpenAI-shaped
    ``json_schema`` and ignores a ``schema`` key next to ``json_object``, which would
    leave the answer unconstrained -- the failure the citation and truncation paths
    were built to survive, arriving on every request instead of a few.
    """

    if config.server_dialect == DIALECT_VLLM:
        return {
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "hyena_verdict",
                    "schema": response_schema,
                    "strict": True,
                },
            }
        }
    return {"response_format": {"type": "json_object", "schema": response_schema}}


def _finish_reason(response: object) -> str | None:
    """Best-effort finish reason, for an error path that must not raise itself."""

    try:
        return response["choices"][0]["finish_reason"]  # type: ignore[index]
    except (KeyError, IndexError, TypeError):
        return None


def _content_length(response: object) -> int | None:
    try:
        return len(response["choices"][0]["message"]["content"])  # type: ignore[index]
    except (KeyError, IndexError, TypeError):
        return None


class LocalLlmClient:
    """Convert Hyena contracts to a structured local-model request and back."""

    def __init__(self, config: LocalLlmConfig) -> None:
        self.config = config
        # Lowered for this client only when the server says the input overflowed its
        # context. A client decides one package, so the lower ceiling never leaks to
        # the next one, and the repair requests that follow reuse what fitted.
        self._input_chars = MAX_MODEL_INPUT_CHARS
        # One entry per request of the verdict being decided on this thread: (seconds, prompt
        # tokens, completion tokens). Thread-local because a worker shares the client.
        self._requests = threading.local()

    def decide(self, value: LlmInput) -> Verdict:
        return apply_verified_adjudication(value, self.decide_raw(value))

    def decide_raw(self, value: LlmInput) -> Verdict:
        """Return the validated model decision before policy, with what its requests cost."""

        self._requests.log = []
        verdict = self._decide_raw(value)
        log = getattr(self._requests, "log", [])
        update: dict[str, Any] = {"request_seconds": round(sum(item[0] for item in log), 3)}
        for index, name in ((1, "prompt_tokens"), (2, "completion_tokens")):
            counted = [item[index] for item in log if item[index] is not None]
            if counted:
                update[name] = sum(counted)
        return verdict.model_copy(update=update)

    def _decide_raw(self, value: LlmInput) -> Verdict:
        """Return exactly the validated model decision before deterministic policy.

        A response the adapter cannot turn into a verdict is retried up to
        ``config.max_attempts`` times with a different seed, and a suspicious or
        malicious verdict that cites nothing gets one repair request. Both are
        recorded on the verdict (``request_attempts``, ``citation_repair_applied``)
        so a recovered decision is never reported as a clean single-shot one.
        """

        allowed_signal_ids = {
            signal.signal_id
            for bundle in (value.sast_signals, value.dast_signals)
            for signal in bundle.signals
        }
        attempts = 0
        last_error: LocalLlmError | None = None
        token_budget = self.config.max_tokens
        attempt = 0
        while attempt < self.config.max_attempts:
            attempts += 1
            try:
                verdict = self._single_decision(
                    value, allowed_signal_ids, seed_offset=attempt, max_tokens=token_budget
                )
            except LocalLlmContextOverflowError:
                # Not an attempt spent: the model never saw the request. Show it less of
                # the package and ask again, until the input is too small to be worth a
                # verdict -- then stop, because every further try fails identically.
                if self._input_chars <= MIN_MODEL_INPUT_CHARS:
                    raise
                self._input_chars = max(MIN_MODEL_INPUT_CHARS, self._input_chars // 2)
                continue
            except LocalLlmUnavailableError:
                # Another seed reaches the same absent server. Hand it to the caller now.
                raise
            except LocalLlmTruncatedError as exc:
                # A different seed will not make the same answer shorter. Give the
                # retry room to finish the JSON instead.
                last_error = exc
                token_budget = min(token_budget * 2, MAX_TOKEN_BUDGET)
                attempt += 1
                continue
            except LocalLlmError as exc:
                last_error = exc
                attempt += 1
                continue
            verdict = self._with_citation_repair(value, verdict, allowed_signal_ids, attempts)
            return self._with_abstention_grounding(value, verdict, allowed_signal_ids)
        assert last_error is not None
        raise last_error

    def _single_decision(
        self,
        value: LlmInput,
        allowed_signal_ids: set[UUID],
        *,
        seed_offset: int = 0,
        repair_note: str | None = None,
        max_tokens: int | None = None,
    ) -> Verdict:
        payload = self._request_payload(
            value, seed_offset=seed_offset, repair_note=repair_note, max_tokens=max_tokens
        )
        started = time.monotonic()
        try:
            response = self._post_json(payload)
        finally:
            # A request that timed out or failed still cost its seconds.
            self._record_request(time.monotonic() - started, None)
        usage = response.get("usage") if isinstance(response, dict) else None
        if isinstance(usage, dict):
            self._record_request(0.0, usage)
        try:
            choice = response["choices"][0]
            content = choice["message"]["content"]
            decision = json.loads(content)
        except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
            # Four very different failures used to share one message, so repeated
            # "local LLM returned an invalid chat completion" errors said nothing about
            # which one happened. The most likely is a response truncated at
            # max_tokens, which shows up as finish_reason "length" and a content
            # string that stops mid-JSON -- so name the cause, the finish reason and
            # the length. Never the content itself: it is model output about an
            # untrusted package and does not belong in an exception string.
            message = (
                "local LLM returned an invalid chat completion "
                f"({type(exc).__name__}: {exc}; "
                f"finish_reason={_finish_reason(response)!r}, "
                f"content_chars={_content_length(response)})"
            )
            if _finish_reason(response) == "length":
                raise LocalLlmTruncatedError(message) from exc
            raise LocalLlmError(message) from exc
        logprobs = choice.get("logprobs")
        token_logprobs = logprobs.get("content") if isinstance(logprobs, dict) else None
        probability = score_verdict_logprobs(token_logprobs)
        return self._to_verdict(value, decision, allowed_signal_ids, probability)

    def _with_citation_repair(
        self,
        value: LlmInput,
        verdict: Verdict,
        allowed_signal_ids: set[UUID],
        attempts: int,
    ) -> Verdict:
        """Ask once for the missing signal IDs before the policy downgrades the verdict."""

        needs_repair = (
            self.config.citation_repair_enabled
            and verdict.label in {VerdictLabel.SUSPICIOUS, VerdictLabel.MALICIOUS}
            and not verdict.evidence_signal_ids
            and bool(allowed_signal_ids)
        )
        if not needs_repair:
            return verdict.model_copy(update={"request_attempts": attempts})
        try:
            repaired = self._single_decision(
                value,
                allowed_signal_ids,
                seed_offset=self.config.max_attempts,
                repair_note=CITATION_REPAIR_NOTE,
            )
        except LocalLlmError:
            # The repair request is best effort. Keep the model's own first
            # verdict and let the deterministic policy handle the missing
            # citation, but still count the request that was spent.
            return verdict.model_copy(update={"request_attempts": attempts + 1})
        if not repaired.evidence_signal_ids:
            return verdict.model_copy(update={"request_attempts": attempts + 1})
        return repaired.model_copy(
            update={"request_attempts": attempts + 1, "citation_repair_applied": True}
        )

    def _record_request(self, seconds: float, usage: object) -> None:
        log = getattr(self._requests, "log", None)
        if log is None:
            return
        if isinstance(usage, dict):
            # The tokens belong to the request just logged.
            if log:
                prompt, completion = usage.get("prompt_tokens"), usage.get("completion_tokens")
                last = log[-1]
                log[-1] = (
                    last[0],
                    prompt if isinstance(prompt, int) else None,
                    completion if isinstance(completion, int) else None,
                )
            return
        log.append((seconds, None, None))

    @staticmethod
    def _high_confidence_signal_ids(value: LlmInput) -> set[UUID]:
        """Signal IDs the static analyzer graded as standing on their own."""

        found: set[UUID] = set()
        for bundle in (value.sast_signals, value.dast_signals):
            for signal in bundle.signals:
                payload = signal.payload if isinstance(signal.payload, dict) else {}
                if (
                    payload.get("tier") == _HIGH_CONFIDENCE_TIER
                    or signal.severity in _STRONG_SEVERITIES
                ):
                    found.add(signal.signal_id)
        return found

    def _with_abstention_grounding(
        self,
        value: LlmInput,
        verdict: Verdict,
        allowed_signal_ids: set[UUID],
    ) -> Verdict:
        """Ask once for the reasoning behind an abstention that cited nothing.

        Citation repair only challenges suspicious and malicious verdicts, so a model
        that answered insufficient_evidence with no citations was never asked anything --
        the one failure mode where the deterministic policy later has to override the
        model without the model ever having engaged with the evidence. This asks for
        grounding, not for a different label: the note keeps the model's own label
        unless the evidence moves it, so a genuine abstention survives the challenge
        and only gains its citations.
        """

        strong_signal_ids = self._high_confidence_signal_ids(value) & allowed_signal_ids
        needs_grounding = (
            self.config.abstention_grounding_enabled
            and verdict.label in _ABSTAINING_LABELS
            and not verdict.evidence_signal_ids
            and bool(strong_signal_ids)
        )
        if not needs_grounding:
            return verdict
        attempts = verdict.request_attempts + 1
        try:
            grounded = self._single_decision(
                value,
                allowed_signal_ids,
                seed_offset=self.config.max_attempts + 1,
                repair_note=ABSTENTION_GROUNDING_NOTE,
            )
        except LocalLlmError:
            # Best effort, like citation repair: keep the model's own verdict and let
            # the deterministic policy handle it, but still count the request spent.
            return verdict.model_copy(update={"request_attempts": attempts})
        if not grounded.evidence_signal_ids:
            return verdict.model_copy(update={"request_attempts": attempts})
        return grounded.model_copy(
            update={
                "request_attempts": attempts,
                "citation_repair_applied": verdict.citation_repair_applied,
                "abstention_challenge_applied": True,
            }
        )

    def _request_payload(
        self,
        value: LlmInput,
        *,
        seed_offset: int = 0,
        repair_note: str | None = None,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        prepared_input = model_input(value, max_chars=self._input_chars)
        allowed_signal_ids = sorted(visible_signal_ids(prepared_input))
        compact_input = compact_model_input(prepared_input)
        response_schema = copy.deepcopy(RESPONSE_SCHEMA)
        evidence_schema = response_schema["properties"]["evidence_signal_ids"]
        if allowed_signal_ids:
            evidence_schema["items"]["enum"] = allowed_signal_ids
        else:
            evidence_schema["maxItems"] = 0
        messages = [
            {"role": "system", "content": SEMANTIC_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    "<UNTRUSTED_HYENA_INPUT>\n"
                    + json.dumps(
                        compact_input,
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                    + "\n</UNTRUSTED_HYENA_INPUT>"
                ),
            },
        ]
        if repair_note:
            # A system-role note, not a user-role one: the analysis material is
            # untrusted input, and this instruction is ours.
            messages.append({"role": "system", "content": repair_note})
        return {
            "model": self.config.model,
            "messages": messages,
            "temperature": self.config.temperature,
            "seed": self.config.seed + seed_offset,
            "max_tokens": max_tokens or self.config.max_tokens,
            "stream": False,
            "logprobs": True,
            "top_logprobs": TOP_LOGPROBS,
            **_sampling_fields(self.config),
            **_schema_fields(self.config, response_schema),
        }

    def _post_json(self, payload: dict[str, Any]) -> dict[str, Any]:
        # Named, because a proxy in front of a hosted server may refuse the default urllib
        # agent with a 403 while the same call through curl succeeds.
        headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        request = urllib.request.Request(
            self.config.normalized_base_url + "/v1/chat/completions",
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.config.timeout_seconds) as response:
                result = json.load(response)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:500]
            if exc.code == 400 and _is_context_overflow(detail):
                raise LocalLlmContextOverflowError(
                    f"local LLM refused the input as longer than its context: {detail}"
                ) from exc
            if exc.code in _SERVER_UNAVAILABLE_STATUSES:
                raise LocalLlmUnavailableError(
                    f"local LLM is unavailable (HTTP {exc.code}): {detail}"
                ) from exc
            raise LocalLlmError(f"local LLM returned HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            raise LocalLlmUnavailableError(f"cannot reach the local LLM: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise LocalLlmError(f"cannot get a valid response from local LLM: {exc}") from exc
        if not isinstance(result, dict):
            raise LocalLlmError("local LLM response must be a JSON object")
        return result

    def _to_verdict(
        self,
        value: LlmInput,
        decision: object,
        allowed_signal_ids: set[UUID],
        probability: ProbabilityScore,
    ) -> Verdict:
        if not isinstance(decision, dict):
            raise LocalLlmError("local LLM decision must be a JSON object")
        expected_fields = {
            "label",
            "risk_score",
            "confidence",
            "rationale",
            "evidence_signal_ids",
        }
        if set(decision) != expected_fields:
            raise LocalLlmError("local LLM decision does not match the verdict schema")
        try:
            raw_evidence_ids = decision["evidence_signal_ids"]
            if not isinstance(raw_evidence_ids, list) or not all(
                isinstance(item, str) for item in raw_evidence_ids
            ):
                raise TypeError
            evidence_ids = list(dict.fromkeys(UUID(item) for item in raw_evidence_ids))
            unexpected = set(evidence_ids) - allowed_signal_ids
            if unexpected:
                raise LocalLlmError(
                    "local LLM cited unknown signal IDs: "
                    + ", ".join(sorted(str(item) for item in unexpected))
                )
            label = VerdictLabel(decision["label"])
            risk_score = float(decision["risk_score"])
            confidence = float(decision["confidence"])
            # The migrated CyberSec model was originally evaluated with
            # percentage scores. Keep the model's classification untouched,
            # but normalize that legacy wire representation to the shared
            # contract's 0..1 score scale. Treat both values as one scale so a
            # response such as risk=1/confidence=90 becomes 0.01/0.90.
            if max(risk_score, confidence) > 1:
                if not all(0 <= score <= 100 for score in (risk_score, confidence)):
                    raise LocalLlmError("local LLM percentage scores must be between 0 and 100")
                risk_score /= 100
                confidence /= 100
            rationale = decision["rationale"]
        except (KeyError, TypeError, ValueError) as exc:
            raise LocalLlmError("local LLM decision does not match the verdict schema") from exc
        if not isinstance(rationale, str) or not rationale.strip():
            raise LocalLlmError("local LLM rationale must not be empty")
        if not 0 <= risk_score <= 1 or not 0 <= confidence <= 1:
            raise LocalLlmError("local LLM scores must be between 0 and 1")
        producer = ProducerInfo(
            name="hyena-llm-local-openai",
            version="0.2.0",
            config_hash=self.config.config_hash,
        )
        return Verdict(
            artifact_id=value.artifact.artifact_id,
            label=label,
            risk_score=risk_score,
            confidence=confidence,
            rationale=rationale.strip(),
            evidence_signal_ids=evidence_ids,
            producer=producer,
            model_name=self.config.model,
            model_revision=self.config.model_revision,
            prompt_version=PROMPT_VERSION,
            probability_score=probability.score,
            probability_coverage=probability.coverage,
            probability_method=probability.method,
            probability_fallback_reason=probability.fallback_reason,
            probability_calibration_version=probability.calibration_version,
        )
