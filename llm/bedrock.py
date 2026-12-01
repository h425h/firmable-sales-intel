"""Minimal Bedrock client for narrow classification calls: bearer-token auth, retries, a disk cache,
and token/cost accounting so every LLM number in the write-up comes from a log.

Prices (USD per million tokens) for the US cross-region profiles used here. Bedrock lists Haiku 4.5 at
$1/$5 and Sonnet 4.6 at $3/$15; some sources quote ~10% more for `us.` profiles, so the higher figures are
used to stay conservative.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time

MODELS = {
    "haiku": "us.anthropic.claude-haiku-4-5-20251001-v1:0",
    "sonnet": "us.anthropic.claude-sonnet-4-6",
}
PRICE_PER_MTOK = {  # (input, output)
    "haiku": (1.10, 5.50),
    "sonnet": (3.30, 16.50),
}


def load_env(path: str = ".env") -> dict:
    env = {}
    if os.path.exists(path):
        for line in open(path):
            m = re.match(r'\s*([A-Z_][A-Z0-9_]*)\s*=\s*"?([^"\n]*)"?\s*$', line)
            if m:
                env[m.group(1)] = m.group(2)
    return env


class Bedrock:
    def __init__(self, model: str = "haiku", cache_path: str = "data/llm/cache.jsonl", client=None):
        self.model, self.model_id = model, MODELS[model]
        self.cache_path, self.lock = cache_path, threading.Lock()
        self.usage = {"calls": 0, "cached": 0, "input_tokens": 0, "output_tokens": 0, "errors": 0}
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)
        self.cache = {}
        if os.path.exists(cache_path):
            for line in open(cache_path):
                try:
                    r = json.loads(line); self.cache[r["key"]] = r
                except ValueError:
                    pass
        self.client = client or self._make_client()

    def _make_client(self):
        import boto3
        from botocore import UNSIGNED
        from botocore.config import Config
        env = {**load_env(), **os.environ}
        token = env.get("AWS_BEARER_TOKEN_BEDROCK")
        if not token:
            raise SystemExit("AWS_BEARER_TOKEN_BEDROCK missing from .env")
        c = boto3.client("bedrock-runtime", region_name=env.get("AWS_REGION", "us-east-1"),
                         config=Config(signature_version=UNSIGNED, retries={"max_attempts": 6, "mode": "adaptive"}))
        c.meta.events.register("before-send.bedrock-runtime.*",
                               lambda request, **k: request.headers.__setitem__("Authorization", f"Bearer {token}"))
        return c

    def complete(self, system: str, prompt: str, max_tokens: int = 200) -> dict:
        """Returns {"text", "input_tokens", "output_tokens", "cached"}; deterministic (temperature 0)."""
        key = hashlib.sha256(f"{self.model_id}\n{system}\n{prompt}".encode()).hexdigest()
        with self.lock:
            if key in self.cache:
                self.usage["cached"] += 1
                r = self.cache[key]
                return {**r, "cached": True}
        for attempt in range(4):
            try:
                resp = self.client.converse(
                    modelId=self.model_id, system=[{"text": system}],
                    messages=[{"role": "user", "content": [{"text": prompt}]}],
                    inferenceConfig={"maxTokens": max_tokens, "temperature": 0})
                break
            except Exception:
                if attempt == 3:
                    with self.lock:
                        self.usage["errors"] += 1
                    raise
                time.sleep(2 ** attempt)
        u = resp["usage"]
        r = {"key": key, "text": resp["output"]["message"]["content"][0]["text"],
             "input_tokens": u["inputTokens"], "output_tokens": u["outputTokens"]}
        with self.lock:
            self.usage["calls"] += 1
            self.usage["input_tokens"] += r["input_tokens"]; self.usage["output_tokens"] += r["output_tokens"]
            self.cache[key] = r
            with open(self.cache_path, "a") as fh:
                fh.write(json.dumps(r) + "\n")
        return {**r, "cached": False}

    def cost(self, input_tokens: int, output_tokens: int) -> float:
        pi, po = PRICE_PER_MTOK[self.model]
        return input_tokens / 1e6 * pi + output_tokens / 1e6 * po
