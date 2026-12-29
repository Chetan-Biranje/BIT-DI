"""Model-agnostic thin OpenAI-compatible HTTP adapter (supports local Ollama)."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
import json
import time
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from bitdi.models import canonical_json

DEFAULT_OLLAMA_ENDPOINT = "http://127.0.0.1:11434/v1/chat/completions"


@dataclass(frozen=True)
class LLMResult:
    ok: bool
    content: str
    provider: str
    model: str
    prompt_sha256: str
    latency_ms: float
    input_tokens: int | None = None
    output_tokens: int | None = None
    error: str | None = None


def _is_ip_restricted(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_endpoint_url(url: str, allow_private: frozenset[str] = frozenset()) -> tuple[bool, str]:
    """Validate LLM endpoint URL against schemes, cloud metadata, and unallowlisted private IPs."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False, f"blocked_scheme:{parsed.scheme}"
    host = parsed.hostname
    if not host:
        return False, "blocked_missing_host"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    host_port = f"{host}:{port}"

    # Cloud metadata is always blocked even if listed
    if host == "169.254.169.254" or host.startswith("169.254."):
        return False, "blocked_metadata_endpoint"

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None and _is_ip_restricted(ip):
        if host_port not in allow_private:
            return False, f"blocked_private_endpoint:{host_port}"
    return True, "ok"


class LLMClient:
    """Thin stdlib-only OpenAI-compatible chat client with SSRF check and reproducibility metadata."""

    def __init__(
        self,
        base_url: str = DEFAULT_OLLAMA_ENDPOINT,
        model: str = "llama3.2:3b",
        provider: str = "ollama",
        api_key: str | None = None,
        timeout_seconds: float = 15.0,
        allow_private: frozenset[str] = frozenset({"127.0.0.1:11434"}),
    ) -> None:
        self.base_url = base_url
        self.model = model
        self.provider = provider
        self._api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.allow_private = allow_private

    def chat(self, system_prompt: str, user_prompt: str, temperature: float = 0.0) -> LLMResult:
        prompt_obj = {"system": system_prompt, "user": user_prompt, "model": self.model, "temperature": temperature}
        prompt_hash = hashlib.sha256(canonical_json(prompt_obj)).hexdigest()
        t0 = time.monotonic()

        ok_url, reason = validate_endpoint_url(self.base_url, self.allow_private)
        if not ok_url:
            return LLMResult(
                ok=False,
                content="",
                provider=self.provider,
                model=self.model,
                prompt_sha256=prompt_hash,
                latency_ms=round((time.monotonic() - t0) * 1000.0, 2),
                error=reason,
            )

        body = {
            "model": self.model,
            "temperature": temperature,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        req = Request(self.base_url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        try:
            with urlopen(req, timeout=self.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            content = str(data["choices"][0]["message"]["content"])
            usage = data.get("usage") or {}
            return LLMResult(
                ok=True,
                content=content,
                provider=self.provider,
                model=self.model,
                prompt_sha256=prompt_hash,
                latency_ms=round((time.monotonic() - t0) * 1000.0, 2),
                input_tokens=usage.get("prompt_tokens"),
                output_tokens=usage.get("completion_tokens"),
            )
        except (URLError, TimeoutError, KeyError, IndexError, ValueError, OSError) as exc:
            return LLMResult(
                ok=False,
                content="",
                provider=self.provider,
                model=self.model,
                prompt_sha256=prompt_hash,
                latency_ms=round((time.monotonic() - t0) * 1000.0, 2),
                error=f"llm_request_failed:{type(exc).__name__}",
            )
