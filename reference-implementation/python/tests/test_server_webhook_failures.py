"""Webhook failures and retries do not corrupt a terminal negotiation."""

from unittest.mock import AsyncMock

import httpx
import pytest
import respx

from a2cn.crypto import hash_bytes, verify_jws
from a2cn.session import A2CNError, SessionState
from tests.test_authority_security import _strict_session


@pytest.mark.asyncio
async def test_webhook_retry_keeps_the_signed_body_and_succeeds(test_client, monkeypatch):
    import a2cn.server as server

    url = "https://receiver.example/webhook"
    sleep = AsyncMock()
    monkeypatch.setattr(server.asyncio, "sleep", sleep)
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(url).mock(side_effect=[httpx.Response(503), httpx.Response(204)])
        await server.deliver_webhook(url, "session.completed", "s-1", {"outcome": "completed"}, {"max_retries": 2})
    assert route.call_count == 2
    first, second = (call.request for call in route.calls)
    assert first.content == second.content
    assert first.headers["x-a2cn-body-sha256"] == hash_bytes(first.content)
    public_key = server._responder_config["private_key"].public_key()
    assert verify_jws(first.headers["x-a2cn-signature"], public_key) == hash_bytes(first.content)
    sleep.assert_awaited_once_with(1)


@pytest.mark.asyncio
async def test_webhook_exhausted_retries_are_nonfatal(test_client, monkeypatch, caplog):
    import a2cn.server as server

    monkeypatch.setattr(server.asyncio, "sleep", AsyncMock())
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post("https://receiver.example/webhook").mock(side_effect=httpx.ConnectError("offline"))
        await server.deliver_webhook("https://receiver.example/webhook", "session.error", "s-1", {}, {"max_retries": 2})
    assert route.call_count == 2
    assert "failed after 2 attempts" in caplog.text


@pytest.mark.asyncio
async def test_webhook_requires_signing_material(monkeypatch, caplog):
    import a2cn.server as server

    monkeypatch.setattr(server, "_responder_config", {})
    await server.deliver_webhook("https://receiver.example/webhook", "session.error", "s-1", {})
    assert "signing material is not configured" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("record_error", [False, True])
async def test_terminal_webhook_survives_record_generation_errors(monkeypatch, record_error):
    import a2cn.server as server

    _, session, _ = _strict_session()
    session.state = SessionState.COMPLETED
    def record(_session):
        if record_error:
            raise ValueError("record unavailable")
        return {"record_hash": "hash-1"}
    monkeypatch.setattr(server, "generate_transaction_record", record)
    deliver = AsyncMock()
    monkeypatch.setattr(server, "deliver_webhook", deliver)
    await server._fire_terminal_webhook(session, "https://receiver.example/webhook")
    args = deliver.await_args.args
    assert args[1] == "session.completed"
    assert args[2] == session.session_id
    assert args[3].get("record_hash", "") == ("" if record_error else "hash-1")


@pytest.mark.asyncio
async def test_invalid_json_is_reported_as_a_protocol_error():
    from a2cn.server import _parse_body

    class Request:
        async def json(self):
            raise ValueError("invalid json")

    with pytest.raises(A2CNError) as error:
        await _parse_body(Request())
    assert error.value.code == "INTERNAL_ERROR"
