"""Timing for the response path, without logging report IDs or request contents."""

from __future__ import annotations

import logging
import time

from starlette.types import ASGIApp, Message, Receive, Scope, Send


class RequestTiming:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = time.perf_counter()
        metrics: dict[str, float] = {}
        scope.setdefault("state", {})["hyena_timings"] = metrics

        async def timed_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                elapsed = (time.perf_counter() - started) * 1000
                values = {"app": elapsed, **metrics}
                headers = list(message.get("headers", []))
                headers.append(
                    (
                        b"server-timing",
                        ", ".join(f"{key};dur={value:.1f}" for key, value in values.items()).encode(
                            "ascii"
                        ),
                    )
                )
                message = {**message, "headers": headers}
                if elapsed >= 500:
                    path = scope.get("path", "")
                    category = (
                        "assets"
                        if path.startswith("/assets/")
                        else "landing"
                        if path == "/"
                        else "api"
                        if path.startswith("/api/")
                        else "other"
                    )
                    logging.getLogger(__name__).info(
                        "response_kind=%s response_ms=%.1f auth_queue_ms=%.1f auth_ms=%.1f",
                        category,
                        elapsed,
                        metrics.get("auth_queue", 0),
                        metrics.get("auth", 0),
                    )
            await send(message)

        await self.app(scope, receive, timed_send)
