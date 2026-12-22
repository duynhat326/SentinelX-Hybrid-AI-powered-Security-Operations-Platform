import json
import time

import httpx


class OllamaError(RuntimeError):
    pass


class OllamaLLM:
    name = "ollama"

    def __init__(self, url: str, model: str, num_ctx: int, num_predict: int = 512, transport: httpx.BaseTransport | None = None) -> None:
        self._url = url.rstrip("/")
        self.model = model
        self._num_ctx = num_ctx
        self._num_predict = num_predict
        self._transport = transport

    def complete(self, system: str, user: str, timeout: float) -> str:
        deadline = time.monotonic() + timeout
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "stream": True,
            "format": "json",
            "options": {"temperature": 0, "num_ctx": self._num_ctx, "num_predict": self._num_predict},
        }
        parts: list[str] = []
        try:
            with (
                httpx.Client(transport=self._transport, follow_redirects=False) as client,
                client.stream("POST", f"{self._url}/api/chat", json=body, timeout=self._remaining(deadline)) as r,
            ):
                if r.status_code != 200:
                    raise OllamaError("ollama request failed")
                lines = r.iter_lines()
                while True:
                    self._remaining(deadline)
                    line = next(lines, None)
                    if line is None:
                        break
                    if time.monotonic() > deadline:
                        raise OllamaError("ollama request failed")
                    if not line.strip():
                        continue
                    chunk = json.loads(line)
                    content = chunk["message"]["content"]
                    if not isinstance(content, str):
                        raise OllamaError("ollama request failed")
                    parts.append(content)
                    if chunk.get("done") is True:
                        break
        except Exception:
            raise OllamaError("ollama request failed") from None
        text = "".join(parts)
        if not text.strip() or time.monotonic() > deadline:
            raise OllamaError("ollama request failed")
        return text

    @staticmethod
    def _remaining(deadline: float) -> float:
        left = deadline - time.monotonic()
        if left <= 0:
            raise OllamaError("ollama request failed")
        return left
