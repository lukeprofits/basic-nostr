"""publish() and listen(), against a small relay running in this process.

No internet: the relay here speaks just enough NIP-01 (EVENT, REQ, CLOSE) to
carry an event from one client to another, and can be told to misbehave.

Run with:  python -m pytest tests -v
"""

import asyncio
import json
import threading
import time

import pytest
import websockets

from basic_nostr import NostrClient, make_keys, verify_event


class Relay:
    """A relay on 127.0.0.1. `url` is where; `inject(event)` sends anything."""

    def __init__(self):
        self.subs = {}  # websocket -> {sub id: filter}
        self.kept = []  # events a REQ is answered with
        self.told = []  # the User-Agent of each that connected
        self.ok_delay = 0.0  # seconds before answering OK: a relay far away
        self.loop = asyncio.new_event_loop()
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        assert self.ready.wait(10)

    def _run(self):
        asyncio.set_event_loop(self.loop)

        async def start():
            self.server = await websockets.serve(self._client, "127.0.0.1", 0)
            port = self.server.sockets[0].getsockname()[1]
            self.url = f"ws://127.0.0.1:{port}"
            self.ready.set()

        self.loop.run_until_complete(start())
        self.loop.run_forever()

    @staticmethod
    def _fits(event, filt):
        if "kinds" in filt and event["kind"] not in filt["kinds"]:
            return False
        for key, wanted in filt.items():
            if key.startswith("#"):
                have = {t[1] for t in event["tags"] if t[0] == key[1:]}
                if not have.intersection(wanted):
                    return False
        return True

    async def _client(self, ws):
        self.subs[ws] = {}
        self.told.append(ws.request.headers.get("User-Agent"))
        try:
            async for raw in ws:
                msg = json.loads(raw)
                if msg[0] == "REQ":
                    self.subs[ws][msg[1]] = msg[2]
                    for event in self.kept:
                        if self._fits(event, msg[2]):
                            await ws.send(json.dumps(["EVENT", msg[1], event]))
                    await ws.send(json.dumps(["EOSE", msg[1]]))
                elif msg[0] == "CLOSE":
                    self.subs[ws].pop(msg[1], None)
                elif msg[0] == "EVENT":
                    if self.ok_delay:
                        await asyncio.sleep(self.ok_delay)
                    await ws.send(json.dumps(["OK", msg[1]["id"], True, ""]))
                    await self._fan_out(msg[1], honest=True)
        finally:
            self.subs.pop(ws, None)

    async def _fan_out(self, event, honest):
        for ws, subs in list(self.subs.items()):
            for sub_id, filt in subs.items():
                if not honest or self._fits(event, filt):
                    try:
                        await ws.send(json.dumps(["EVENT", sub_id, event]))
                    except Exception:
                        pass

    def inject(self, event):
        """Send `event` to every subscriber, whether or not it fits."""
        asyncio.run_coroutine_threadsafe(
            self._fan_out(event, honest=False), self.loop
        ).result(10)

    def listeners(self):
        return sum(len(s) for s in self.subs.values())

    def drop_everyone(self):
        async def drop():
            for ws in list(self.subs):
                await ws.close()

        asyncio.run_coroutine_threadsafe(drop(), self.loop).result(10)

    def stop(self):
        async def shut():
            self.server.close(close_connections=True)
            await self.server.wait_closed()

        asyncio.run_coroutine_threadsafe(shut(), self.loop).result(10)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(10)


def until(condition, seconds=10.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.02)
    return False


@pytest.fixture
def relays():
    made = [Relay(), Relay()]
    yield made
    for relay in made:
        relay.stop()


@pytest.fixture
def pair(relays):
    urls = [r.url for r in relays]
    _, nsec = make_keys()
    speaker = NostrClient(nsec, relay_urls=urls)
    hearer = NostrClient(relay_urls=urls)
    yield speaker, hearer
    speaker.close()
    hearer.close()


def test_what_one_publishes_another_hears_once(relays, pair):
    speaker, hearer = pair
    heard = []
    hearer.listen(heard.append, kinds=[20078], tag_filters={"t": ["weather"]})
    assert until(lambda: all(r.listeners() == 1 for r in relays))
    event, responses = speaker.publish(20078, "rain", tags=[["t", "weather"]])
    assert all(r[1][0] == "OK" for r in responses)
    assert until(lambda: heard)
    time.sleep(0.2)  # both relays have sent it by now
    assert heard == [event]
    assert verify_event(heard[0]) and heard[0]["kind"] == 20078


def test_other_kinds_and_tags_are_not_heard(relays, pair):
    speaker, hearer = pair
    heard = []
    hearer.listen(heard.append, kinds=[20078], tag_filters={"t": ["weather"]})
    assert until(lambda: all(r.listeners() == 1 for r in relays))
    speaker.publish(20078, "no", tags=[["t", "sport"]])
    speaker.publish(1, "no", tags=[["t", "weather"]])
    speaker.publish(20078, "yes", tags=[["t", "weather"]])
    assert until(lambda: heard)
    time.sleep(0.2)
    assert [e["content"] for e in heard] == ["yes"]


def test_a_relay_that_lies_is_not_believed(relays, pair):
    speaker, hearer = pair
    heard = []
    hearer.listen(heard.append, kinds=[20078], tag_filters={"t": ["weather"]})
    assert until(lambda: all(r.listeners() == 1 for r in relays))
    real, _ = speaker.publish(20078, "rain", tags=[["t", "weather"]])
    assert until(lambda: heard)
    forged = dict(real, content="sun")  # a real id and signature, other words
    wrong_kind, _ = speaker.publish(1, "a note", tags=[["t", "weather"]])
    relays[0].inject(forged)
    relays[0].inject(wrong_kind)
    relays[0].inject("not an event")
    relays[0].inject({"id": "00"})
    after, _ = speaker.publish(20078, "still rain", tags=[["t", "weather"]])
    assert until(lambda: len(heard) == 2)
    assert heard == [real, after]


def test_stop_stops_and_close_stops_the_rest(relays, pair):
    speaker, hearer = pair
    first, second = [], []
    stop = hearer.listen(first.append, kinds=[20078])
    hearer.listen(second.append, kinds=[20078])
    assert until(lambda: all(r.listeners() == 2 for r in relays))
    stop()
    stop()  # twice is fine
    assert until(lambda: all(r.listeners() == 1 for r in relays))
    speaker.publish(20078, "one")
    assert until(lambda: second)
    assert first == []
    hearer.close()
    assert until(lambda: all(r.listeners() == 0 for r in relays))


def test_a_dropped_relay_is_joined_again(relays, pair):
    speaker, hearer = pair
    heard = []
    hearer.listen(heard.append, kinds=[20078])
    assert until(lambda: all(r.listeners() == 1 for r in relays))
    for relay in relays:
        relay.drop_everyone()
    assert until(lambda: all(r.listeners() == 1 for r in relays), 15)
    # the speaker's connections were dropped too, and it makes new ones
    _, responses = speaker.publish(20078, "back")
    assert all(r[1][0] == "OK" for r in responses)
    assert until(lambda: heard)


def test_publishing_without_waiting_is_heard_all_the_same(relays, pair):
    speaker, hearer = pair
    heard = []
    hearer.listen(heard.append, kinds=[20078])
    assert until(lambda: all(r.listeners() == 1 for r in relays))
    started = time.time()
    for n in range(40):
        _, responses = speaker.publish(20078, str(n), wait=False)
        assert all(r[1] == ["SENT"] for r in responses)
    assert time.time() - started < 5
    assert until(lambda: len(heard) == 40)
    # and the connection is still good for a call that does wait
    _, responses = speaker.publish(20078, "last")
    assert all(r[1][0] == "OK" for r in responses)


def test_reading_after_the_relays_dropped_connects_again(relays, pair):
    speaker, hearer = pair
    kept, _ = speaker.publish(30078, "kept", tags=[["d", "x"]])
    for relay in relays:
        relay.kept = [kept]
    assert [e["id"] for e in hearer.read_events(kinds=[30078])] == [kept["id"]]
    for relay in relays:
        relay.drop_everyone()
    assert until(lambda: all(ws.close_code is not None for _, ws in hearer._relays))
    assert [e["id"] for e in hearer.read_events(kinds=[30078])] == [kept["id"]]


def test_the_callback_may_take_its_time_and_use_the_client(relays, pair):
    speaker, hearer = pair
    _, nsec = make_keys()
    answerer = NostrClient(nsec, relay_urls=[r.url for r in relays])
    replies = []
    hearer.listen(replies.append, kinds=[20079])

    def answer(event):
        time.sleep(0.1)
        answerer.publish(20079, "re:" + event["content"])

    answerer.listen(answer, kinds=[20078])
    assert until(lambda: all(r.listeners() == 2 for r in relays))
    speaker.publish(20078, "ping")
    assert until(lambda: replies)
    assert replies[0]["content"] == "re:ping"
    answerer.close()


def test_a_callback_that_raises_does_not_end_the_listening(relays, pair):
    speaker, hearer = pair
    heard = []

    def fussy(event):
        if event["content"] == "bad":
            raise ValueError("no")
        heard.append(event["content"])

    hearer.listen(fussy, kinds=[20078])
    assert until(lambda: all(r.listeners() == 1 for r in relays))
    speaker.publish(20078, "bad")
    speaker.publish(20078, "good")
    assert until(lambda: heard == ["good"])


def test_nothing_is_written_to_the_programs_output(relays, pair, capsys, caplog):
    import logging

    a, _b = pair
    caplog.set_level(logging.INFO, logger="basic_nostr")
    stop = a.listen(lambda event: None, kinds=[1])
    a.publish(1, "hello")
    stop()
    out = capsys.readouterr()
    assert out.out == "" and out.err == ""
    assert any("connected to" in r.getMessage() for r in caplog.records)


def test_shutting_down_the_loop_ends_listeners_quietly():
    """A program that exits with a listener open is not told about it."""
    import subprocess
    import sys
    import textwrap

    script = textwrap.dedent(
        """
        import asyncio, threading, websockets
        from basic_nostr import NostrClient, make_keys

        async def relay(ws):
            async for _ in ws:
                pass

        ready = threading.Event()
        def serve():
            async def main():
                async with websockets.serve(relay, "127.0.0.1", 0) as server:
                    global port
                    port = server.sockets[0].getsockname()[1]
                    ready.set()
                    await asyncio.Future()
            asyncio.run(main())
        threading.Thread(target=serve, daemon=True).start()
        ready.wait(10)
        _, nsec = make_keys()
        client = NostrClient(nsec, relay_urls=[f"ws://127.0.0.1:{port}"])
        client.listen(lambda event: None, kinds=[1], ready_s=0.5)  # this relay sends no EOSE
        """
    )
    import os

    env = dict(os.environ, PYTHONPATH=os.path.join(os.path.dirname(__file__), "..", "src"))
    done = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=60, env=env
    )
    assert done.returncode == 0, done.stderr
    assert "Task was destroyed" not in done.stderr
    assert "Event loop is closed" not in done.stderr
    assert "no running event loop" not in done.stderr


def test_an_answer_to_an_earlier_event_is_not_taken_for_this_ones(relays, pair):
    speaker, _ = pair
    for relay in relays:
        relay.ok_delay = 0.1  # the OK for what was sent unwaited comes late
    speaker.publish(1, "sent without waiting", wait=False)
    time.sleep(0.3)
    second, responses = speaker.publish(1, "waited for")
    third, later = speaker.publish(1, "and again")
    assert all(r[0] == "OK" and r[1] == second["id"] for _, r in responses)
    assert all(r[0] == "OK" and r[1] == third["id"] for _, r in later)


def test_listen_returns_once_the_relays_have_the_subscription(relays, pair):
    speaker, hearer = pair
    heard = []
    hearer.listen(heard.append, kinds=[1], tag_filters={"t": ["now"]})
    assert any(r.listeners() >= 1 for r in relays)  # no waiting needed
    event, _ = speaker.publish(1, "straight after", tags=[["t", "now"]])
    assert until(lambda: heard)
    assert heard[0]["id"] == event["id"]


def test_a_filter_that_cannot_be_used_raises_from_listen(relays, pair):
    _, hearer = pair
    with pytest.raises(ValueError):
        hearer.listen(lambda e: None, authors=["npub1notakey"])


def test_two_threads_publishing_at_once_each_get_their_own_answer(relays, pair):
    speaker, _ = pair
    for relay in relays:
        relay.ok_delay = 0.05
    results = {}

    def send(n):
        event, responses = speaker.publish(1, f"thread {n}")
        results[n] = (event["id"], responses)

    threads = [threading.Thread(target=send, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert len(results) == 4
    for eid, responses in results.values():
        assert all(r[0] == "OK" and r[1] == eid for _, r in responses)


class DeafRelay:
    """Shakes hands, and then never reads another byte: what is sent to it
    fills up on the way, and a send with no limit never returns."""

    def __init__(self):
        import base64
        import hashlib
        import socket

        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen()
        self.url = f"ws://127.0.0.1:{self.server.getsockname()[1]}"
        self.kept = []

        def shake():
            while True:
                try:
                    conn, _ = self.server.accept()
                except OSError:
                    return
                self.kept.append(conn)
                asked = b""
                while b"\r\n\r\n" not in asked:
                    asked += conn.recv(4096)
                key = next(
                    line.split(b": ")[1]
                    for line in asked.split(b"\r\n")
                    if line.lower().startswith(b"sec-websocket-key")
                )
                magic = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                answer = base64.b64encode(hashlib.sha1(key + magic).digest())
                conn.sendall(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                    b"Connection: Upgrade\r\nSec-WebSocket-Accept: "
                    + answer
                    + b"\r\n\r\n"
                )

        threading.Thread(target=shake, daemon=True).start()

    def close(self):
        self.server.close()
        for conn in self.kept:
            conn.close()


def test_a_relay_that_stops_reading_holds_nobody_up(monkeypatch):
    from basic_nostr import basic_nostr as inner

    monkeypatch.setattr(inner, "SEND_TIMEOUT_S", 0.5)
    deaf = DeafRelay()
    client = NostrClient(make_keys()[1], relay_urls=[deaf.url])
    slowest, connections = 0.0, 0
    ended = time.monotonic() + 30
    try:
        # until it has been given up on, and joined anew, more than once
        while len(deaf.kept) < 3 and time.monotonic() < ended:
            began = time.monotonic()
            client.publish(20078, "x" * 60_000, wait=False)
            slowest = max(slowest, time.monotonic() - began)
        connections = len(deaf.kept)
    finally:
        client.close()
        deaf.close()
    assert connections >= 3
    assert slowest < 10


def test_a_relay_that_never_stops_sending_is_not_listened_to_for_ever(monkeypatch):
    """One relay could hold a reader, and fill its memory, for good."""
    from basic_nostr import basic_nostr as inner

    monkeypatch.setattr(inner, "READ_TIMEOUT_S", 2.0)
    sent = {"junk": 0}
    ready, url = threading.Event(), []
    loop = asyncio.new_event_loop()

    async def flood(ws, what):
        sub = json.loads(await ws.recv())[1]
        n = 0
        while True:
            n += 1
            await ws.send(json.dumps(["EVENT", sub, what(n)]))
            sent["junk"] += 1

    def of_events(n):
        return {"id": f"{n:064x}", "created_at": n, "kind": 1, "tags": []}

    async def serve(what):
        async def client(ws):
            try:
                await flood(ws, what)
            except websockets.ConnectionClosed:
                pass

        server = await websockets.serve(client, "127.0.0.1", 0)
        url.append(f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}")

    async def both():
        await serve(of_events)
        await serve(lambda n: ["no event", None, {"id": 1}, {"id": "a"}][n % 4])
        ready.set()

    loop.create_task(both())
    threading.Thread(target=loop.run_forever, daemon=True).start()
    assert ready.wait(10)
    try:
        for where, most in ((url[0], 50), (url[1], 0)):
            client = NostrClient(make_keys()[1], relay_urls=[where])
            began = time.monotonic()
            assert len(client.read_events(kinds=[1], limit=50)) == most
            assert time.monotonic() - began < 8
            client.close()
    finally:
        loop.call_soon_threadsafe(loop.stop)
    assert sent["junk"] > 50


def test_connecting_again_leaves_nothing_open(relays, pair):
    client, _ = pair
    client.connect()
    first = client._relays
    client.connect()
    assert client._relays is not first
    assert all(ws.close_code is not None for _, ws in first)
    assert client.read_events(kinds=[1]) == []


def test_a_relay_is_told_nothing_of_the_machine(relays, pair):
    """Not which Python or websockets runs here, which tells one program from another:
    not where it posts and reads, nor where it listens."""
    client, _ = pair
    client.connect()
    client.listen(lambda event: None, kinds=[1], ready_s=5)
    told = [name for relay in relays for name in relay.told]
    assert len(told) >= 2 * len(relays)
    assert set(told) == {"basic-nostr"}
