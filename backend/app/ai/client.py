"""Model clients. The rest of the app depends on the AIClient and EmbeddingClient
protocols, not on a vendor, so tests can swap in fakes and the provider is one setting.

- OpenAIClient: OpenAI's Responses API with structured outputs and store=False.
- ChatCompletionsClient: any OpenAI-compatible chat-completions endpoint with
  structured outputs. Used for Gemini, whose OpenAI-compatible API has no Responses API.
- OpenAICompatibleEmbedder: embeddings through the same SDK, for OpenAI or Gemini.
- HashingEmbedder: deterministic, offline embeddings for tests and keyless demos.
"""

import hashlib
import logging
import math
import re
from dataclasses import dataclass
from typing import Protocol, TypeVar

from pydantic import BaseModel

logger = logging.getLogger("sentinelai.ai")
T = TypeVar("T", bound=BaseModel)


class AIUnavailable(Exception):
    """The AI service failed or returned something unusable."""

    def __init__(self, message: str, *, rate_limited: bool = False):
        super().__init__(message)
        self.rate_limited = rate_limited  # the provider said "too many requests" (HTTP 429)


def _describe(exc: Exception) -> tuple[str, bool]:
    """A log line for a provider error: type, HTTP status and the provider's message.
    The SDK's messages carry no credentials; they're trimmed anyway."""
    status = getattr(exc, "status_code", None)
    message = str(getattr(exc, "message", None) or exc)
    # Gemini's OpenAI-compatible endpoint returns its error as a list, which the SDK
    # doesn't unpack, so the message is only "Error code: 429". The body says which
    # quota was hit (per minute or per day), which is what an operator needs to know.
    body = getattr(exc, "body", None)
    if isinstance(body, list) and body:
        body = body[0]
    if isinstance(body, dict):
        inner = body.get("error", body)
        if isinstance(inner, dict) and inner.get("message"):
            message = f"{message} - {inner['message']}"
    message = " ".join(message.split())[:300]
    detail = f"{type(exc).__name__}" + (f" (HTTP {status})" if status else "")
    return f"{detail}: {message}", status == 429


@dataclass
class Completion[T]:
    parsed: T
    model: str
    tokens_in: int | None
    tokens_out: int | None


class AIClient(Protocol):
    model: str

    def complete(self, *, instructions: str, user: str, schema: type[T]) -> Completion[T]:
        """Return the model's answer parsed into `schema`; raise AIUnavailable on failure."""


class EmbeddingClient(Protocol):
    model: str
    dimensions: int

    def embed(self, texts: list[str]) -> list[list[float]]:
        """Return one unit-length vector per text; raise AIUnavailable on failure."""


def _sdk(api_key: str, base_url: str | None, timeout_s: float, http_client, max_retries: int = 2):
    from openai import OpenAI

    # http_client is injectable so tests can exercise the real SDK without network.
    return OpenAI(
        api_key=api_key,
        base_url=base_url,
        timeout=timeout_s,
        max_retries=max_retries,
        http_client=http_client,
    )


def _unit(vector: list[float]) -> list[float]:
    norm = math.sqrt(sum(x * x for x in vector))
    return [x / norm for x in vector] if norm else vector


class OpenAIClient:
    def __init__(self, api_key: str, model: str, timeout_s: float = 60.0, http_client=None):
        self._client = _sdk(api_key, None, timeout_s, http_client)
        self.model = model

    def complete(self, *, instructions: str, user: str, schema: type[T]) -> Completion[T]:
        try:
            response = self._client.responses.parse(
                model=self.model,
                instructions=instructions,
                input=user,
                text_format=schema,  # structured outputs: the reply must match the schema
                store=False,  # don't retain log data on the provider side
            )
        except Exception as exc:  # network, auth, rate limit, refusal...
            detail, limited = _describe(exc)
            logger.warning("OpenAI request failed: %s", detail)
            raise AIUnavailable(
                "The AI service request failed. Try again shortly.", rate_limited=limited
            ) from exc

        parsed = response.output_parsed
        if parsed is None:
            raise AIUnavailable("The AI service returned no usable analysis.")
        usage = response.usage
        return Completion(
            parsed=schema.model_validate(parsed.model_dump()),  # re-validate before trusting
            model=getattr(response, "model", self.model) or self.model,
            tokens_in=getattr(usage, "input_tokens", None),
            tokens_out=getattr(usage, "output_tokens", None),
        )


# Models that rejected reasoning_effort, so later requests (each builds a new client)
# don't pay for the failed attempt again.
_NO_REASONING_EFFORT: set[str] = set()


class ChatCompletionsClient:
    """Structured output through an OpenAI-compatible chat-completions endpoint.

    Calls run inside a web request behind a proxy that gives up after about two minutes,
    and a non-streaming reply sends nothing until it's finished. So each attempt is
    capped (timeout_s) and retried at most once, and reasoning models are asked to think
    briefly (reasoning_effort): these are short, evidence-bound answers, and Gemini's
    default deep thinking made one take nearly two minutes.
    """

    def __init__(
        self,
        api_key: str,
        model: str,
        base_url: str,
        provider: str,
        timeout_s: float = 45.0,
        reasoning_effort: str | None = None,
        http_client=None,
    ):
        self._client = _sdk(api_key, base_url, timeout_s, http_client, max_retries=1)
        self.model = model
        self._provider = provider
        self._reasoning_effort = (
            None if f"{base_url}|{model}" in _NO_REASONING_EFFORT else reasoning_effort or None
        )
        self._model_key = f"{base_url}|{model}"

    def _parse(self, instructions: str, user: str, schema: type[T]):
        extra = {"reasoning_effort": self._reasoning_effort} if self._reasoning_effort else {}
        return self._client.chat.completions.parse(
            model=self.model,
            messages=[
                {"role": "system", "content": instructions},
                {"role": "user", "content": user},
            ],
            response_format=schema,  # structured outputs: the reply must match the schema
            **extra,
        )

    def complete(self, *, instructions: str, user: str, schema: type[T]) -> Completion[T]:
        from openai import BadRequestError

        try:
            try:
                response = self._parse(instructions, user, schema)
            except BadRequestError as exc:
                if not self._reasoning_effort or "reasoning" not in str(exc).lower():
                    raise
                # This model doesn't take the setting: drop it for this client's lifetime.
                logger.warning(
                    "%s rejected reasoning_effort=%s; retrying without it",
                    self._provider,
                    self._reasoning_effort,
                )
                self._reasoning_effort = None
                _NO_REASONING_EFFORT.add(self._model_key)
                response = self._parse(instructions, user, schema)
        except Exception as exc:
            detail, limited = _describe(exc)
            logger.warning("%s request failed: %s", self._provider, detail)
            raise AIUnavailable(
                "The AI service request failed. Try again shortly.", rate_limited=limited
            ) from exc

        message = response.choices[0].message if response.choices else None
        parsed = message.parsed if message else None
        if parsed is None:
            raise AIUnavailable("The AI service returned no usable analysis.")
        usage = response.usage
        return Completion(
            parsed=schema.model_validate(parsed.model_dump()),  # re-validate before trusting
            model=getattr(response, "model", None) or self.model,
            tokens_in=getattr(usage, "prompt_tokens", None),
            tokens_out=getattr(usage, "completion_tokens", None),
        )


class OpenAICompatibleEmbedder:
    """Embeddings from OpenAI or Gemini (OpenAI-compatible), shortened to `dimensions`."""

    def __init__(
        self,
        api_key: str,
        model: str,
        dimensions: int,
        base_url: str | None = None,
        timeout_s: float = 60.0,
        http_client=None,
    ):
        self._client = _sdk(api_key, base_url, timeout_s, http_client)
        self.model = model
        self.dimensions = dimensions

    def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        try:
            response = self._client.embeddings.create(
                model=self.model, input=texts, dimensions=self.dimensions
            )
        except Exception as exc:
            detail, limited = _describe(exc)
            logger.warning("Embedding request failed: %s", detail)
            raise AIUnavailable(
                "The embedding service request failed.", rate_limited=limited
            ) from exc
        items = list(response.data)
        # OpenAI numbers each result with the input's index; Gemini's compatible endpoint
        # leaves it empty and returns results in input order.
        if all(isinstance(getattr(item, "index", None), int) for item in items):
            items.sort(key=lambda item: item.index)
        vectors = [item.embedding for item in items]
        if len(vectors) != len(texts) or any(len(v) != self.dimensions for v in vectors):
            raise AIUnavailable("The embedding service returned vectors of the wrong shape.")
        # Shortened embeddings aren't unit length; normalize so scores are comparable.
        return [_unit(v) for v in vectors]


_TOKEN = re.compile(r"[a-z0-9]+(?:[.\-][a-z0-9]+)*")


class HashingEmbedder:
    """Deterministic bag-of-words embeddings via feature hashing. No network, no key.

    Not semantic: it matches shared words, not meaning. It exists so retrieval code
    and its tests run offline in CI with predictable results; it's labeled as such
    wherever it's used.
    """

    model = "hashing-test-embedder (not a real model)"

    def __init__(self, dimensions: int):
        self.dimensions = dimensions

    def embed(self, texts: list[str]) -> list[list[float]]:
        out = []
        for text in texts:
            vector = [0.0] * self.dimensions
            for token in _TOKEN.findall(text.lower()):
                digest = hashlib.blake2b(token.encode(), digest_size=8).digest()
                bucket = int.from_bytes(digest[:4], "big") % self.dimensions
                sign = 1.0 if digest[4] & 1 else -1.0
                vector[bucket] += sign
            out.append(_unit(vector))
        return out
