"""Regression anchor: channel ``stop()`` must not block the event loop on SDK teardown.

``stop()`` runs on the Gateway event loop, both at shutdown and from
``POST /api/channels/{name}/restart``, so a blocking teardown call there stalls
every run, stream and channel the Gateway serves:

- Slack: ``SocketModeClient.close()`` joins the SDK's message-processor thread
  and waits for in-flight listeners.
- Feishu / DingTalk: ``stop()`` asks the SDK thread's private event loop to
  shut down, then joins that thread with a 5s timeout.
- Discord: ``stop()`` joins the client thread with a 10s timeout, which a
  timed-out client close or a slow ``_run_client()`` drain can use up.

Each test drives the real ``stop()`` (and, for Slack, a real slack-sdk client).
If a join or close regresses back onto the event loop, the strict Blockbuster
gate raises ``BlockingError`` from the thread-join lock wait.
"""

from __future__ import annotations

import asyncio
import json
import threading

import lark_oapi as lark
import pytest
import requests

from app.channels.base import ChannelStopTimeout
from app.channels.dingtalk import DingTalkChannel
from app.channels.discord import DiscordChannel
from app.channels.feishu import FeishuChannel
from app.channels.message_bus import MessageBus
from app.channels.slack import SlackChannel
from app.channels.telegram import TelegramChannel

pytestmark = pytest.mark.asyncio


@pytest.fixture
def feishu_receipt_channel() -> FeishuChannel:
    """在同步准备阶段加载网关认证模块和 SDK，使检测覆盖卡片请求及通道关闭。"""
    channel = FeishuChannel(MessageBus(), {})
    channel._lark = lark
    channel._api_client = lark.Client.builder().app_id("cli_offline_receipt").app_secret("offline").build()
    return channel


async def test_feishu_stop_releases_exclusive_card_update_worker(monkeypatch, feishu_receipt_channel) -> None:
    """通过 SDK 实际构造独享卡更新请求，验证网络操作在工作线程执行，停止时释放线程池。"""
    channel = feishu_receipt_channel
    deliveries = []

    def capture_request(_session, request, **kwargs):
        """只在传输层替代鉴权和更新响应，保留 SDK 的请求序列化与返回值解析。"""
        if request.url.endswith("/auth/v3/tenant_access_token/internal"):
            result = {"code": 0, "tenant_access_token": "offline", "expire": 7200}
        else:
            deliveries.append((threading.get_ident(), request.url, json.loads(request.body)))
            result = {"code": 0}
        response = requests.Response()
        response.status_code = 200
        response.headers["Content-Type"] = "application/json"
        response._content = json.dumps(result).encode()
        return response

    monkeypatch.setattr(requests.Session, "send", capture_request)
    try:
        await channel._finish_haier_exclusive_card("ou_reader", "c-offline")
        (delivery,) = deliveries
        worker, url, body = delivery
        assert worker != threading.get_ident()
        assert url.endswith("/interactive/v1/card/update")
        assert body["token"] == "c-offline" and body["card"]["open_ids"] == ["ou_reader"]
        assert channel._feishu_api_executor is not None
    finally:
        await channel.stop()
    assert channel._feishu_api_executor is None


async def test_slack_stop_closes_real_socket_mode_client_off_loop() -> None:
    from slack_sdk.socket_mode import SocketModeClient

    # Never connected: construction alone starts the SDK's worker threads,
    # which is what close() has to join.
    socket_client = SocketModeClient(app_token="xapp-test")
    channel = SlackChannel(bus=MessageBus(), config={})
    channel._socket_client = socket_client
    channel._running = True

    await channel.stop()

    assert socket_client.closed is True
    assert channel._socket_client is None


async def test_slack_stop_keeps_connect_cleanup_off_loop(monkeypatch) -> None:
    started, release = threading.Event(), threading.Event()
    loop_thread = threading.get_ident()
    close_threads = []

    class SocketClient:
        def connect(self):
            started.set()
            release.wait(5)

        def close(self):
            close_threads.append(threading.get_ident())

    monkeypatch.setattr("app.channels.slack.SLACK_STOP_TIMEOUT_SECONDS", 0.02)
    channel = SlackChannel(MessageBus(), {})
    client = SocketClient()
    channel._socket_client = client
    channel._running = True
    future = asyncio.get_running_loop().run_in_executor(None, channel._connect_socket_mode, client)
    channel._socket_connect_future = future
    try:
        assert await asyncio.to_thread(started.wait, 2)
        with pytest.raises(ChannelStopTimeout):
            await channel.stop()
        assert not future.cancelled()
        assert close_threads == []
        release.set()
        await asyncio.wait_for(asyncio.shield(channel._socket_close_task), 2)
        await channel.stop()
        assert len(close_threads) == 1
        assert close_threads[0] != loop_thread
        assert channel._socket_client is None
    finally:
        release.set()
        await asyncio.wait_for(asyncio.shield(future), 5)
        monkeypatch.setattr("app.channels.slack.SLACK_STOP_TIMEOUT_SECONDS", 3)
        await channel.stop()


@pytest.mark.parametrize("channel_cls", [FeishuChannel, DingTalkChannel, DiscordChannel, TelegramChannel])
async def test_stop_joins_sdk_thread_off_loop(channel_cls) -> None:
    release = threading.Event()
    sdk_thread = threading.Thread(target=release.wait, daemon=True)
    sdk_thread.start()
    channel = channel_cls(MessageBus(), {})
    channel._thread = sdk_thread
    channel._running = True
    release.set()

    await channel.stop()

    assert not sdk_thread.is_alive()
    assert channel._thread is None


@pytest.mark.parametrize(
    ("channel_cls", "loop_attr"),
    [(FeishuChannel, "_ws_loop"), (DingTalkChannel, "_stream_loop")],
)
async def test_stop_ends_live_sdk_loop_off_loop(channel_cls, loop_attr) -> None:
    sdk_loop = asyncio.new_event_loop()
    ready = threading.Event()

    def run_sdk_loop() -> None:
        asyncio.set_event_loop(sdk_loop)
        sdk_loop.call_soon(ready.set)
        try:
            sdk_loop.run_forever()
        finally:
            sdk_loop.close()

    sdk_thread = threading.Thread(target=run_sdk_loop, daemon=True)
    sdk_thread.start()
    assert await asyncio.to_thread(ready.wait, 5)
    channel = channel_cls(MessageBus(), {})
    channel._thread = sdk_thread
    channel._running = True
    setattr(channel, loop_attr, sdk_loop)

    await channel.stop()

    assert not sdk_thread.is_alive()
    assert sdk_loop.is_closed()
    assert channel._thread is None
    assert getattr(channel, loop_attr) is None
