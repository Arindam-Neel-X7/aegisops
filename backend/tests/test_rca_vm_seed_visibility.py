"""Test the administrative fixture's import/flush/export ordering without services."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from uuid import UUID

import httpx
import pytest

import test_rca_context_integration as live

RUN = UUID("37cf0125-28e1-4149-824d-a5ec7f88c699")
START = datetime(2026, 7, 6, 10, 0, tzinfo=timezone.utc)


def _rows(count: int) -> list[dict[str, object]]:
    return [
        {
            "metric": {"__name__": "seed_visibility", "run_id": str(RUN), "id": str(i)},
            "values": [85.0],
            "timestamps": [int(START.timestamp() * 1000) + i],
        }
        for i in range(count)
    ]


def _export(rows: list[dict[str, object]]) -> bytes:
    return b"\n".join(json.dumps(row, separators=(",", ":")).encode() for row in rows)


async def _seed(client: httpx.AsyncClient, count: int) -> str:
    return await live._v1_seed_vm_bulk(
        client,
        vm_url="http://vm.test",
        run_id=RUN,
        rows=_rows(count),
        window_start=START,
        window_end=START + timedelta(minutes=10),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("count", [1, 1000, 1001])
async def test_seed_flushes_before_export_and_preserves_exact_rows(count: int) -> None:
    requests: list[httpx.Request] = []
    rows = _rows(count)

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.method == "POST"
        if request.url.path == "/api/v1/import":
            assert [json.loads(line) for line in request.content.splitlines()] == rows
            return httpx.Response(204)
        if request.url.path == "/internal/force_flush":
            assert [r.url.path for r in requests] == [
                "/api/v1/import",
                "/internal/force_flush",
            ]
            return httpx.Response(200)
        assert request.url.path == "/api/v1/export"
        assert [r.url.path for r in requests] == [
            "/api/v1/import",
            "/internal/force_flush",
            "/api/v1/export",
        ]
        assert str(RUN).encode() in request.content
        return httpx.Response(200, content=_export(rows))

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        digest = await _seed(client, count)
        assert not client.is_closed
    expected = b"\n".join(sorted(_export(rows).splitlines()))
    assert digest == hashlib.sha256(expected).hexdigest()


@pytest.mark.asyncio
async def test_seed_retains_bounded_polling_after_flush(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths: list[str] = []
    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        if request.url.path == "/api/v1/import":
            return httpx.Response(204)
        if request.url.path == "/internal/force_flush":
            return httpx.Response(200)
        assert request.url.path == "/api/v1/export"
        body = b"" if paths.count("/api/v1/export") == 1 else _export(_rows(1))
        return httpx.Response(200, content=body)

    monkeypatch.setattr(live.asyncio, "sleep", sleep)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        await _seed(client, 1)
    assert paths == [
        "/api/v1/import",
        "/internal/force_flush",
        "/api/v1/export",
        "/api/v1/export",
    ]
    assert sleeps == [0.25]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 404, 500])
async def test_seed_rejects_flush_failure_before_export(status: int) -> None:
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        if request.url.path == "/api/v1/import":
            return httpx.Response(204)
        assert request.url.path == "/internal/force_flush"
        return httpx.Response(status)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(
            AssertionError, match=f"fixture flush failed: HTTP {status}"
        ):
            await _seed(client, 1001)
    assert paths == ["/api/v1/import", "/internal/force_flush"]


@pytest.mark.asyncio
@pytest.mark.parametrize("observed", [0, 1000, 1002])
async def test_seed_still_rejects_wrong_exact_count_with_diagnostics(
    observed: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths: list[str] = []
    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        if request.url.path == "/api/v1/import":
            return httpx.Response(204)
        if request.url.path == "/internal/force_flush":
            return httpx.Response(200)
        assert request.url.path == "/api/v1/export"
        return httpx.Response(200, content=_export(_rows(observed)))

    monkeypatch.setattr(live.asyncio, "sleep", sleep)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(
            AssertionError, match=f"last_export_rows={observed} after 40 attempts"
        ):
            await _seed(client, 1001)
    assert paths[:2] == ["/api/v1/import", "/internal/force_flush"]
    assert paths.count("/api/v1/export") == 40
    assert sleeps == [0.25] * 40


@pytest.mark.asyncio
async def test_seed_rejects_import_failure_without_flush_or_export() -> None:
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        return httpx.Response(500)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(AssertionError):
            await _seed(client, 1001)
    assert paths == ["/api/v1/import"]


@pytest.mark.asyncio
async def test_seed_rejects_export_failure_after_flush() -> None:
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        return httpx.Response(
            {
                "/api/v1/import": 204,
                "/internal/force_flush": 200,
                "/api/v1/export": 500,
            }[request.url.path]
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(AssertionError):
            await _seed(client, 1001)
    assert paths == ["/api/v1/import", "/internal/force_flush", "/api/v1/export"]
