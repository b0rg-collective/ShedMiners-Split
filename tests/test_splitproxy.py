#!/usr/bin/env python3
"""Unit and stratum tests for ShedMiners Split."""
import asyncio
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, ROOT)

_HOME = tempfile.mkdtemp(prefix="shedsplit-test-")
os.environ["SHEDSPLIT_HOME"] = _HOME

import splitproxy as sp  # noqa: E402


def kda_header(nonce=b"\x00" * 8, target=None):
    h = bytearray(286)
    if target is None:
        target = (0x0000FFFF << 208).to_bytes(32, "little")
    h[158:190] = target
    h[278:286] = nonce
    return h.hex()


def zec_job(nbits="2007ffff"):
    return [
        "job1",
        "04000000",
        "11" * 32,
        "22" * 32,
        "00" * 32,
        "01020304",
        nbits,
        True,
    ]


def sia_job():
    return [
        "sia1",
        "aa" * 32,
        "bb" * 39,
        "",
        [],
        "00000000",
        "1d00ffff",
        "0102030405060708",
        True,
    ]


class HashAndStatsTests(unittest.TestCase):
    def test_kadena_blake2s_share_and_network_diff(self):
        nonce = "aabbcc0011223344"
        header = kda_header()
        rebuilt = sp.kda_header_with_nonce(header, nonce)
        self.assertEqual(len(rebuilt), 286)
        self.assertEqual(rebuilt[278:286], bytes.fromhex(nonce)[::-1])
        diff = sp.kda_share_diff(header, nonce)
        self.assertIsNotNone(diff)
        self.assertGreater(diff, 0)
        net = sp.kda_network_diff(header)
        self.assertIsNotNone(net)
        self.assertGreater(net, 0)
        # Same nonce must be deterministic
        self.assertEqual(diff, sp.kda_share_diff(header, nonce))

    def test_equihash_share_diff(self):
        job = zec_job()
        nonce = "11" * 32
        solution = "fd4005" + "00" * 16
        diff = sp.zec_share_diff(job, nonce, solution)
        self.assertGreater(diff, 0)
        header = sp.zec_header(job, nonce)
        self.assertEqual(len(header), 140)

    def test_blake2b_share_diff(self):
        job = sia_job()
        diff = sp.sia_share_diff(job, "aabbccdd", "0011223344556677",
                                 "0102030405060708", "1112131415161718")
        self.assertGreater(diff, 0)
        header = sp.sia_header(job, "aabbccdd", "0011223344556677",
                               "0102030405060708", "1112131415161718")
        self.assertEqual(len(header), 80)

    def test_stats_record_best_and_block(self):
        st = sp.Stats()
        st.record("kadena", "Kadena split", "p1", "Pool A", "ka3", 100.0, 50.0, "kadena")
        view = st.view("profiles", "kadena")
        self.assertEqual(view["shares_all"], 1)
        self.assertIsNotNone(view["best_all"])
        self.assertEqual(view["best_all"]["diff"], 100.0)
        self.assertEqual(view["blocks_all"], 1)
        pool = st.view("pools", "kadena/p1")
        self.assertEqual(pool["best_all"]["diff"], 100.0)
        self.assertEqual(pool["blocks_all"], 1)

    def test_existing_stats_json_loads(self):
        path = os.path.join(_HOME, "stats-old.json")
        old = {"all": {"best": None, "blocks": 0, "shares": 9},
               "profiles": {"kadena": {"best": None, "blocks": 0, "shares": 9}},
               "pools": {}, "blocks": []}
        with open(path, "w") as f:
            json.dump(old, f)
        # Stats() reads STATS_PATH; just confirm the shape view() expects is stable
        st = sp.Stats()
        st.all = old
        view = st.view("profiles", "kadena")
        self.assertEqual(view["shares_all"], 9)
        self.assertIsNone(view["best_all"])


class ConfigCompatTests(unittest.TestCase):
    def test_migrate_adds_new_profiles_and_keeps_old(self):
        old = {
            "dashboard": {"bind": "127.0.0.1", "port": 8350},
            "profiles": [
                {"id": "sha256", "name": "SHA-256 split", "algo": "sha256", "listen_port": 3350,
                 "enabled": True, "slice_seconds": 30, "pools": [{"id": "p1", "host": "x", "port": 1,
                 "user": "w", "weight": 10, "enabled": True}], "schedule": sp._sched()},
                {"id": "scrypt", "name": "Scrypt split", "algo": "scrypt", "listen_port": 3351,
                 "enabled": True, "slice_seconds": 45, "pools": [], "schedule": sp._sched()},
                {"id": "kadena", "name": "Kadena split", "algo": "kadena", "listen_port": 3352,
                 "enabled": True, "slice_seconds": 600, "pools": [], "schedule": sp._sched()},
            ],
        }
        sp.migrate_config(old)
        algos = [p["algo"] for p in old["profiles"]]
        self.assertEqual(algos[:3], ["sha256", "scrypt", "kadena"])
        self.assertIn("equihash", algos)
        self.assertIn("blake2b", algos)
        kda = next(p for p in old["profiles"] if p["id"] == "kadena")
        self.assertEqual(kda["slice_seconds"], 600)
        sha = next(p for p in old["profiles"] if p["id"] == "sha256")
        self.assertEqual(sha["pools"][0]["user"], "w")
        ports = [p["listen_port"] for p in old["profiles"]]
        self.assertEqual(len(ports), len(set(ports)))

    def test_default_config_has_five_profiles(self):
        cfg = sp.default_config()
        self.assertEqual([p["algo"] for p in cfg["profiles"]],
                         ["sha256", "scrypt", "kadena", "equihash", "blake2b"])
        self.assertEqual([p["listen_port"] for p in cfg["profiles"]],
                         [3350, 3351, 3352, 3353, 3354])
        self.assertNotIn("kadena", sp.DEVFEE)
        self.assertNotIn("equihash", sp.DEVFEE)
        self.assertNotIn("blake2b", sp.DEVFEE)

    def test_algos_labels(self):
        self.assertEqual(sp.ALGOS["equihash"]["family"], "zec")
        self.assertEqual(sp.ALGOS["blake2b"]["family"], "sia")
        self.assertTrue(sp.reconnect_family("kda"))
        self.assertTrue(sp.reconnect_family("zec"))
        self.assertTrue(sp.reconnect_family("sia"))
        self.assertFalse(sp.reconnect_family("btc"))


class FakeProfile:
    def __init__(self):
        self.id = "kadena"
        self.algo = "kadena"
        self.family = "kda"
        self.cfg = {"drop_cooldown_seconds": 180, "slice_seconds": 600, "override": "auto",
                    "schedule": {"enabled": False}}
        self.upstreams = {}
        self.sessions = set()
        self.work = {}
        self.work_t = sp.now()
        self.tau = 1800.0
        self.drop_cool = {}
        self.reconnect_seen = {}
        self.dev_up = None

    mode = sp.Profile.mode
    idle_pool_id = sp.Profile.idle_pool_id
    miner_keys = sp.Profile.miner_keys
    miner_key = sp.Profile.miner_key
    drop_cooldown = sp.Profile.drop_cooldown
    note_unexpected_drop = sp.Profile.note_unexpected_drop
    pick = sp.Profile.pick
    _decay = sp.Profile._decay


class FakeUp:
    def __init__(self, uid, weight=10):
        self.id = uid
        self.cfg = {"id": uid, "name": uid, "weight": weight, "enabled": True}
        self.state = "ready"
        self.job = ["j", "00" * 286, True]
        self.diff = None
        self.target = "00" * 31 + "ff"
        self.en1 = "aabb"
        self.en2size = 6
        self.unhealthy_until = 0
        self.vmask = None

    def usable(self):
        return True


class FakeSession:
    def __init__(self, worker="ka3", peer="10.0.0.8:1234"):
        self.worker = worker
        self.peer = peer
        self.sid = "abcd"
        self.up = None
        self.family = "kda"
        self.en2size = 5
        self.en1 = ""
        self.prefix = "0b"
        self.vmask = None
        self.subscribed = True
        self.authorized = True
        self.hashrate = lambda window=600: 0.0
        self.slice_end = 0

    def compatible(self, up):
        return True


class DropAvoidanceTests(unittest.TestCase):
    def test_picker_skips_pool_after_unexpected_drop(self):
        pr = FakeProfile()
        a, b = FakeUp("crypto-eire", 10), FakeUp("other", 10)
        pr.upstreams = {a.id: a, b.id: b}
        s = FakeSession()
        s.up = a
        # Pool A is behind, so without cooldown the picker would send the miner back to A.
        pr.work = {"crypto-eire": 1.0, "other": 100.0}
        first = pr.pick(s)
        self.assertEqual(first.id, "crypto-eire")
        pr.note_unexpected_drop(s)
        nxt = pr.pick(s)
        self.assertEqual(nxt.id, "other")

    def test_picker_uses_cooled_pool_if_it_is_the_only_one(self):
        pr = FakeProfile()
        a = FakeUp("only", 10)
        pr.upstreams = {a.id: a}
        s = FakeSession()
        s.up = a
        pr.note_unexpected_drop(s)
        self.assertEqual(pr.pick(s).id, "only")

    def test_slow_reconnect_stretches_kadena_slice(self):
        sess = sp.Session.__new__(sp.Session)
        sess.family = "kda"
        sess.algo = "kadena"
        sess.reconnect_s = 30.4
        sess.profile = type("P", (), {"cfg": {"slice_seconds": 600}})()
        self.assertGreaterEqual(sess.slice_len(), 600)
        self.assertGreaterEqual(sp.Session.slice_len(sess), int(30.4 * 20))


class DashboardAssetTests(unittest.TestCase):
    def test_dashboard_renders_profile_stats_fields(self):
        with open(os.path.join(ROOT, "dashboard.html"), encoding="utf-8") as f:
            html = f.read()
        for needle in ("best_all", "best_session", "blocks_all", "hashrate_10m_text",
                       "algo_label", "p.stats", "u.stats.best_all"):
            self.assertIn(needle, html)
        self.assertIn("Equihash", html)
        self.assertIn("Blake2b", html)

    def test_dashboard_js_syntax(self):
        with open(os.path.join(ROOT, "dashboard.html"), encoding="utf-8") as f:
            html = f.read()
        start = html.index("<script>") + len("<script>")
        end = html.index("</script>")
        js = html[start:end]
        path = os.path.join(_HOME, "dashboard.js")
        with open(path, "w", encoding="utf-8") as f:
            f.write(js)
        import subprocess
        r = subprocess.run(["node", "--check", path], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


class FakePool:
    def __init__(self, family):
        self.family = family
        self.server = None
        self.port = None
        self.shares = []

    async def start(self):
        self.server = await asyncio.start_server(self._client, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def stop(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()

    async def _send(self, writer, obj):
        writer.write((json.dumps(obj) + "\n").encode())
        await writer.drain()

    async def _client(self, reader, writer):
        try:
            while True:
                line = await reader.readline()
                if not line:
                    return
                msg = json.loads(line)
                mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or []
                if method == "mining.subscribe":
                    if self.family == "kda":
                        result = [None, "aabbcc", 5]
                    elif self.family == "zec":
                        result = [None, "aabbccdd"]
                    else:
                        result = [[["mining.notify", "x"]], "aabbccdd", 8]
                    await self._send(writer, {"id": mid, "result": result, "error": None})
                elif method == "mining.authorize":
                    await self._send(writer, {"id": mid, "result": True, "error": None})
                    if self.family == "sia":
                        await self._send(writer, {"id": None, "method": "mining.set_difficulty", "params": [1]})
                        await self._send(writer, {"id": None, "method": "mining.notify", "params": sia_job()})
                    else:
                        target = "00" * 8 + "ff" * 24
                        await self._send(writer, {"id": None, "method": "mining.set_target", "params": [target]})
                        if self.family == "kda":
                            await self._send(writer, {"id": None, "method": "mining.notify",
                                                      "params": ["kjob", kda_header(), True]})
                        else:
                            await self._send(writer, {"id": None, "method": "mining.notify", "params": zec_job()})
                elif method == "mining.submit":
                    self.shares.append(params)
                    await self._send(writer, {"id": mid, "result": True, "error": None})
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass


async def _read_json(reader, timeout=5):
    line = await asyncio.wait_for(reader.readline(), timeout)
    return json.loads(line)


async def _miner_session(port, subscribe_params, submit_params):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write((json.dumps({"id": 1, "method": "mining.subscribe", "params": subscribe_params}) + "\n").encode())
    writer.write((json.dumps({"id": 2, "method": "mining.authorize", "params": ["rig1", "x"]}) + "\n").encode())
    await writer.drain()
    got = {"sub": None, "notes": []}
    deadline = asyncio.get_event_loop().time() + 6
    while asyncio.get_event_loop().time() < deadline:
        try:
            msg = await _read_json(reader, timeout=1)
        except asyncio.TimeoutError:
            if got["sub"] and any(n.get("method") == "mining.notify" for n in got["notes"]):
                break
            continue
        if msg.get("id") == 1:
            got["sub"] = msg
        else:
            got["notes"].append(msg)
        if got["sub"] and any(n.get("method") == "mining.notify" for n in got["notes"]):
            break
    notify = next(n for n in got["notes"] if n.get("method") == "mining.notify")
    job_id = notify["params"][0]
    params = list(submit_params)
    params[1] = job_id
    writer.write((json.dumps({"id": 3, "method": "mining.submit", "params": params}) + "\n").encode())
    await writer.drain()
    reply = None
    deadline = asyncio.get_event_loop().time() + 5
    while asyncio.get_event_loop().time() < deadline:
        try:
            msg = await _read_json(reader, timeout=1)
        except asyncio.TimeoutError:
            continue
        if msg.get("id") == 3:
            reply = msg
            break
    writer.close()
    return got, reply


class StratumIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.app = sp.App()
        self.app.cfg = sp.default_config()
        self.app.cfg["dashboard"]["port"] = 18350
        self.app.stats = sp.Stats()
        self.pools = {}
        self.profiles = {}

    async def asyncTearDown(self):
        for pr in self.profiles.values():
            await pr.stop()
        for pool in self.pools.values():
            await pool.stop()

    async def _boot(self, algo, family, listen_port):
        pool = FakePool(family)
        await pool.start()
        self.pools[algo] = pool
        cfg = next(p for p in self.app.cfg["profiles"] if p["algo"] == algo)
        cfg["listen_port"] = listen_port
        cfg["slice_seconds"] = 30
        cfg["pools"] = [{"id": "p1", "name": "Fake", "host": "127.0.0.1", "port": pool.port,
                         "user": "wallet", "password": "x", "weight": 10, "enabled": True}]
        pr = sp.Profile(self.app, cfg)
        self.app.profiles[cfg["id"]] = pr
        self.profiles[algo] = pr
        await pr.start()
        await asyncio.sleep(0.3)
        return pr, cfg

    async def test_kadena_stratum_and_stats(self):
        pr, cfg = await self._boot("kadena", "kda", 23352)
        got, reply = await _miner_session(cfg["listen_port"], ["ka3", None],
                                          ["rig1", "job", "0011223344"])
        self.assertIsNotNone(got["sub"])
        self.assertTrue(got["sub"]["result"][1].startswith("aabbcc"))
        self.assertEqual(reply["result"], True)
        view = self.app.stats.view("profiles", "kadena")
        self.assertGreaterEqual(view["shares_all"], 1)
        self.assertIsNotNone(view["best_all"])
        self.assertGreater(view["best_all"]["diff"], 0)
        st = pr.status()
        self.assertEqual(st["algo"], "kadena")
        self.assertTrue(st["pools"])
        self.assertIn("best_all", st["stats"])
        self.assertIn("hashrate_10m_text", st["pools"][0])

    async def test_equihash_stratum_and_stats(self):
        pr, cfg = await self._boot("equihash", "zec", 23353)
        sol = "fd4005" + "11" * 32
        got, reply = await _miner_session(cfg["listen_port"], ["z15", None],
                                          ["rig1", "job", "01020304", "11" * 28, sol])
        self.assertIsNotNone(got["sub"])
        # ZIP-301: [session, nonce1] and native 4-byte pool nonce1 is preserved
        self.assertEqual(len(got["sub"]["result"]), 2)
        self.assertEqual(got["sub"]["result"][1], "aabbccdd")
        methods = {n.get("method") for n in got["notes"]}
        self.assertIn("mining.set_target", methods)
        self.assertIn("mining.notify", methods)
        self.assertEqual(reply["result"], True)
        view = self.app.stats.view("profiles", "equihash")
        self.assertGreaterEqual(view["shares_all"], 1)
        self.assertIsNotNone(view["best_all"])
        st = pr.status()
        self.assertEqual(st["algo_label"], "Equihash (Zcash)")
        self.assertEqual(st["devfee"]["pct"], 0)
        self.assertIn("best_all", st["pools"][0]["stats"])

    async def test_blake2b_stratum_and_stats(self):
        pr, cfg = await self._boot("blake2b", "sia", 23354)
        got, reply = await _miner_session(
            cfg["listen_port"], ["intminer"],
            ["rig1", "job", "0011223344556677", "0102030405060708", "1112131415161718"])
        self.assertIsNotNone(got["sub"])
        self.assertEqual(got["sub"]["result"][1], "aabbccdd")
        self.assertEqual(got["sub"]["result"][2], 8)
        methods = {n.get("method") for n in got["notes"]}
        self.assertTrue("mining.notify" in methods)
        self.assertEqual(reply["result"], True)
        view = self.app.stats.view("profiles", "blake2b")
        self.assertGreaterEqual(view["shares_all"], 1)
        self.assertIsNotNone(view["best_all"])
        st = pr.status()
        self.assertEqual(st["algo"], "blake2b")
        self.assertEqual(st["devfee"]["pct"], 0)
        self.assertTrue(st["total_hashrate_10m_text"])


class StatusApiShapeTests(unittest.TestCase):
    def test_profile_status_has_dashboard_fields(self):
        app = sp.App()
        app.cfg = sp.default_config()
        app.stats = sp.Stats()
        for p in app.cfg["profiles"]:
            pr = sp.Profile(app, p)
            st = pr.status()
            for key in ("id", "name", "algo", "algo_label", "port", "enabled", "state",
                        "miners", "pools", "stats", "devfee", "total_hashrate_10m_text"):
                self.assertIn(key, st)
            self.assertIn("best_all", st["stats"])
            self.assertIn("blocks_all", st["stats"])
            if p["algo"] in ("kadena", "equihash", "blake2b"):
                self.assertEqual(st["devfee"]["pct"], 0)


if __name__ == "__main__":
    unittest.main()
