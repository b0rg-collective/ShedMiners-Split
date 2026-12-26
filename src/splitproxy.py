#!/usr/bin/env python3
"""
ShedMiners Split  (public release)
==================================
https://shed-p00l.com

DEV FEE (open and visible): 2% of each miner's hashrate goes to the ShedMiners dev pool
(36 seconds in every 30 minutes) on SHA-256 and Scrypt profiles. Kadena, Equihash and
Blake2b have no dev fee.
See DEVFEE below, the dashboard footer, the installer and README.txt.

ShedMiners Split Proxy
======================
Stratum v1 proxy that splits one miner's hashrate across several pools by weight,
with an on/off schedule per profile and a small password-protected web dashboard.

Algorithms (see ALGOS):
  sha256   - Bitcoin-style stratum, mining.configure version rolling (ASICBoost)
  scrypt   - Bitcoin-style stratum (LTC/DOGE)
  kadena   - Kadena stratum (Blake2s: Goldshell KD, Antminer KA3)
  equihash - Zcash-style stratum ZIP-301 (Equihash 200,9: Antminer Z15 / Z15J / Z15 Pro,
             Innosilicon A9 / A9+ / A9++ ZMaster)
  blake2b  - Siacoin / Blake2b-Sia stratum (Goldshell HS5 / HS6, Innosilicon S11 SiaMaster)
Adding another algorithm = add an ALGOS entry and, if its stratum dialect is new,
a "family" handler next to the "btc", "kda", "zec" and "sia" ones below.

How the split works
  * Miners connect to one local port per profile.
  * The proxy keeps ONE upstream connection per pool (shared by all miners of the profile).
    Kadena miners get a private pass-through pool connection so subscribe, notify, target
    and submit bytes stay exactly as the pool and miner sent them. Equihash and Blake2b
    miners also get a private pool connection so nonce / extranonce sizes stay native.
  * Every miner gets its own 1-byte extranonce prefix carved out of each pool's extranonce2
    space, and the pool's extranonce1 is folded into coinbase1, so the miner never needs
    to be told about a pool change (works with any miner, no set_extranonce needed).
  * Each miner works on one pool for a time slice; at the end of the slice the pool with
    the biggest deficit (target weight vs. accepted work in the last ~hour) gets the next
    slice. Dead/unhealthy pools are skipped, so their weight is shared by the rest.
  * Kadena, Equihash and Blake2b-Sia put the pool's nonce / extranonce1 inside the work
    the miner hashes, so those miners are switched by closing the connection; they
    reconnect and get the next pool. Slow reconnectors (Antminer KA3 ~30s) get a longer
    slice so the outage stays a small fraction of hashing time. A miner that drops
    unexpectedly is not sent straight back to the same pool.
"""
import asyncio, json, os, sys, time, logging, logging.handlers, hashlib, secrets, math
import datetime, hmac, copy, re, socket, random, base64, tempfile, subprocess, urllib.request
from collections import deque
from zoneinfo import ZoneInfo
from urllib.parse import parse_qs

VERSION = "1.2.1"
APP_NAME = "ShedMiners Split"
SITE = "https://shed-p00l.com"
DEFAULT_UPDATE_URL = "https://shed-p00l.com/split/version.json"
IS_WIN = os.name == "nt"
REUSE = None if IS_WIN else True   # on Windows SO_REUSEADDR would let two programs share a port

def _data_dir():
    d = os.environ.get("SHEDSPLIT_HOME") or os.environ.get("SPLITPROXY_HOME")
    if d:
        return d
    if IS_WIN:
        return os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "ShedMinersSplit")
    return os.path.join(os.path.expanduser("~"), ".shedminers-split")

# User data (settings, password, stats, logs) lives here, NOT in Program Files, so updates keep it.
BASE = _data_dir()
ASSET_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
CONFIG_PATH = os.path.join(BASE, "config.json")
PASS_PATH = os.path.join(BASE, "dashboard.pass")
STATS_PATH = os.path.join(BASE, "stats.json")
TOKEN_PATH = os.path.join(BASE, "control.token")
LOG_DIR = os.path.join(BASE, "logs")

# ---------------------------------------------------------------------------------------
# DEV FEE. 2% of hashrate time (FEE_SLICE seconds out of every DEVFEE_CYCLE seconds, per miner).
# It is not a setting; it is part of the program and is shown everywhere. To add a Kadena dev
# wallet later, add a "kadena" entry below (host, port, user, password).
# If the dev pool is unreachable the miner simply stays on the user's own pools.
# ---------------------------------------------------------------------------------------
DEVFEE_PCT = 2
DEVFEE_CYCLE = 1800
FEE_SLICE = DEVFEE_CYCLE * DEVFEE_PCT // 100          # 36 s
USER_SECS = DEVFEE_CYCLE - FEE_SLICE                   # 1764 s on the user's pools between fee slices
DEVFEE = {
    "sha256": {"name": "ShedMiners dev fee (shed-p00l BCH PROP)", "host": "174.138.71.205", "port": 3334,
               "user": "bitcoincash:qrzksmpjhtydhahnr0sdjpdr8sf2klw7cqg4uykpa5", "password": "x"},
    "scrypt": {"name": "ShedMiners dev fee (shed-p00l LTC+DOGE PROP)", "host": "174.138.71.205", "port": 3336,
               "user": "LVfvJaRPpLjYLKPVvJjq5TuqxGE4miveDh", "password": "doge=D8rgb9Wz11Y9AyiTZwCaT1dZx5JY26DsCZ"},
}

log = logging.getLogger("splitproxy")

def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()

def scrypt_hash(b):
    return hashlib.scrypt(b, salt=b, n=1024, r=1, p=1, dklen=32)

def blake2s_256(b):
    return hashlib.blake2s(b, digest_size=32).digest()

def blake2b_256(b):
    return hashlib.blake2b(b, digest_size=32).digest()

# Families whose miner is bound to one pool for the life of the TCP session
# (nonce1 / extranonce1 comes from that pool at subscribe). Pool change = reconnect.
RECONNECT_FAMILIES = ("kda", "zec", "sia")

ALGOS = {
    "sha256": {"family": "btc", "label": "SHA-256 (BTC/BCH)", "diff1": 0xffff << 208,
               "hashes_per_diff": 2**32, "vroll": True, "hash": sha256d, "slice": 60},
    "scrypt": {"family": "btc", "label": "Scrypt (LTC/DOGE)", "diff1": 0xffff << 224,
               "hashes_per_diff": 2**16, "vroll": False, "hash": scrypt_hash, "slice": 60},
    "kadena": {"family": "kda", "label": "Kadena (Blake2s)", "diff1": 2**256,
               "hashes_per_diff": 2**32, "vroll": False, "hash": blake2s_256, "slice": 1800,
               "drop_cooldown": 180},
    "equihash": {"family": "zec", "label": "Equihash (Zcash: Z15 / A9)", "diff1": 0x7ffff << 208,
                 "hashes_per_diff": 2**32, "vroll": False, "hash": sha256d, "slice": 120,
                 "drop_cooldown": 180},
    "blake2b": {"family": "sia", "label": "Blake2b (Siacoin: HS5 / S11)", "diff1": 2**256,
                "hashes_per_diff": 2**32, "vroll": False, "hash": blake2b_256, "slice": 60,
                "drop_cooldown": 120},
}

def now():
    return time.time()

def swap32_hex(h):
    """prevhash in stratum is 8 words, each word byte-swapped."""
    b = bytes.fromhex(h)
    return b"".join(b[i:i+4][::-1] for i in range(0, len(b), 4))

def btc_header(job_params, en1, en2, ntime, nonce, vbits, vmask):
    _jid, prevhash, coinb1, coinb2, branch, version, nbits = job_params[:7]
    coinbase = bytes.fromhex(coinb1 + en1 + en2 + coinb2)
    root = sha256d(coinbase)
    for h in branch:
        root = sha256d(root + bytes.fromhex(h))
    ver = int(version, 16)
    if vbits is not None and vmask:
        ver = (ver & ~vmask) | (int(vbits, 16) & vmask)
    return (ver.to_bytes(4, "little") + swap32_hex(prevhash) + root +
            int(ntime, 16).to_bytes(4, "little") + int(nbits, 16).to_bytes(4, "little") +
            int(nonce, 16).to_bytes(4, "little"))

def btc_share_diff(algo, job_params, en1, en2, ntime, nonce, vbits, vmask):
    """Share difficulty in pool convention for a BTC-family share."""
    a = ALGOS[algo]
    header = btc_header(job_params, en1, en2, ntime, nonce, vbits, vmask)
    hv = int.from_bytes(a["hash"](header), "little")
    return a["diff1"] / max(hv, 1)

def kda_work_from_target(target_hex):
    return (2**256) / max(int(target_hex, 16), 1)

def kda_header_with_nonce(header_hex, nonce_hex):
    """Rebuild a 286-byte Kadena work header with the composed nonce.

    Stratum sends nonce1+nonce2 as big-endian hex. The work header stores the
    nonce in the last 8 bytes (offsets 278-285) in little-endian byte order.
    """
    header = bytearray(bytes.fromhex(header_hex))
    nonce = bytes.fromhex(nonce_hex)
    if len(header) != 286 or len(nonce) != 8:
        raise ValueError("kadena header/nonce size")
    header[278:286] = nonce[::-1]
    return bytes(header)

def kda_share_diff(header_hex, nonce_hex):
    """Share difficulty from Blake2s-256 of the work header (little-endian hash)."""
    header = kda_header_with_nonce(header_hex, nonce_hex)
    hv = int.from_bytes(blake2s_256(header), "little")
    return ALGOS["kadena"]["diff1"] / max(hv, 1)

def kda_full_nonce(en1, submitted, en2size=None):
    """Compose the 8-byte Kadena nonce from a miner submit, for stats only.

    Pools expect nonce2. Some miners send the already-combined nonce1+nonce2.
    """
    n = str(submitted or "").strip()
    prefix = str(en1 or "").strip()
    if len(n) == 16:
        return n
    if prefix and (en2size is None or len(n) == int(en2size) * 2 or not n.lower().startswith(prefix.lower())):
        return prefix + n
    return n

def kda_network_diff(header_hex):
    """Network difficulty from the target field at header bytes 158-189 (LE)."""
    header = bytes.fromhex(header_hex)
    if len(header) != 286:
        return None
    tv = int.from_bytes(header[158:190], "little")
    return ALGOS["kadena"]["diff1"] / tv if tv > 0 else None

def hex_norm(h):
    return str(h or "").strip().lower()

def compact_size(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xffffffff:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")

def zec_solution_bytes(solution_hex):
    """Equihash solution as hashed in the block header (compactSize + solution).

    ZIP-301 and Innosilicon A9 / Antminer Z15 send the compact-size prefix
    (fd4005 for 200,9). Some stacks send the raw 1344-byte solution; add the
    prefix so the SHA256d matches the pool.
    """
    raw = bytes.fromhex(hex_norm(solution_hex))
    if not raw:
        raise ValueError("empty equihash solution")
    # Already prefixed: compactSize 0xfd + 2-byte length, or a short 1-byte size.
    if raw[0] == 0xfd and len(raw) >= 3:
        n = int.from_bytes(raw[1:3], "little")
        if n and len(raw) == 3 + n:
            return raw
    if raw[0] < 0xfd and len(raw) == 1 + raw[0]:
        return raw
    return compact_size(len(raw)) + raw

def zec_header(job_params, nonce_hex):
    """140-byte Zcash header from a ZIP-301 mining.notify job plus the full nonce."""
    _jid, version, prevhash, merkleroot, reserved, ntime, nbits = job_params[:7]
    nonce = bytes.fromhex(hex_norm(nonce_hex))
    if len(nonce) != 32:
        raise ValueError("equihash nonce size")
    return (bytes.fromhex(hex_norm(version)) + bytes.fromhex(hex_norm(prevhash)) +
            bytes.fromhex(hex_norm(merkleroot)) + bytes.fromhex(hex_norm(reserved)) +
            bytes.fromhex(hex_norm(ntime)) + bytes.fromhex(hex_norm(nbits)) + nonce)

def zec_share_diff(job_params, nonce_hex, solution_hex):
    """Share difficulty: SHA256d(header || solution), little-endian, Zcash diff-1."""
    header = zec_header(job_params, nonce_hex)
    sol = zec_solution_bytes(solution_hex)
    hv = int.from_bytes(sha256d(header + sol), "little")
    return ALGOS["equihash"]["diff1"] / max(hv, 1)

def zec_split_submit(params, nonce2_hex_len, job_ntime=None):
    """Return (ntime, nonce2, solution) from a miner submit, tolerating field swaps."""
    if len(params) < 5:
        raise ValueError("short equihash submit")
    a, b, sol = hex_norm(params[2]), hex_norm(params[3]), params[4]
    # Standard ZIP-301: ntime (8 hex), nonce2, solution.
    if len(a) == 8 and (not nonce2_hex_len or len(b) == nonce2_hex_len):
        return a, b, sol
    # Some cgminer builds have been seen swapping ntime and nonce2.
    if len(b) == 8 and (not nonce2_hex_len or len(a) == nonce2_hex_len):
        return b, a, sol
    if job_ntime and hex_norm(job_ntime) == b and len(a) != 8:
        return b, a, sol
    return a, b, sol

def sia_work_root(coinb1, en1, en2, coinb2, merkle):
    """Sia merkle root: BLAKE2b(0x00||coinb1||en1||en2||coinb2), then 0x01||branch||root.

    Matches SiaMining/Stratum and Innosilicon S11 / Goldshell HS5 firmware.
    Empty merkle + 39-byte coinb1 is the ASIC dialect; classic pools add branches.
    """
    leaf = bytes.fromhex(hex_norm(coinb1) + hex_norm(en1) + hex_norm(en2) + hex_norm(coinb2 or ""))
    root = blake2b_256(b"\x00" + leaf)
    for h in merkle or []:
        root = blake2b_256(b"\x01" + bytes.fromhex(hex_norm(h)) + root)
    return root

def sia_header(job_params, en1, en2, ntime, nonce):
    """80-byte Sia header: prevhash || nonce(8) || ntime(8) || merkle root."""
    _jid, prevhash, coinb1, coinb2, merkle = job_params[:5]
    root = sia_work_root(coinb1, en1, en2, coinb2, merkle or [])
    nt = bytes.fromhex(hex_norm(ntime))
    nn = bytes.fromhex(hex_norm(nonce))
    if len(nt) == 4:
        nt = nt + b"\x00" * 4
    if len(nn) == 4:
        nn = nn + b"\x00" * 4
    if len(nt) != 8 or len(nn) != 8:
        raise ValueError("sia ntime/nonce size")
    return bytes.fromhex(hex_norm(prevhash)) + nn + nt + root

def sia_share_diff(job_params, en1, en2, ntime, nonce):
    """Share difficulty from Blake2b-256 of the 80-byte header (big-endian, Sia convention)."""
    hv = int.from_bytes(blake2b_256(sia_header(job_params, en1, en2, ntime, nonce)), "big")
    return ALGOS["blake2b"]["diff1"] / max(hv, 1)

def target_share_diff(algo, target_hex):
    """Share difficulty from a 256-bit big-endian target."""
    t = int(target_hex, 16)
    return ALGOS[algo]["diff1"] / t if t > 0 else None

def reconnect_family(family):
    return family in RECONNECT_FAMILIES

def diff_to_target_hex(algo, difficulty):
    """256-bit big-endian target for a stratum difficulty."""
    d = float(difficulty) if difficulty else 0.0
    if d <= 0:
        return None
    # SiaMining Stratum difficulty 1 is the Bitcoin target; Equihash uses ALGOS diff1.
    one = (0xffff << 208) if algo == "blake2b" else ALGOS[algo]["diff1"]
    t = int(one / d)
    t = max(1, min(t, 2**256 - 1))
    return "%064x" % t

def target_to_diff(algo, target_hex):
    t = int(hex_norm(target_hex), 16)
    if t <= 0:
        return None
    one = (0xffff << 208) if algo == "blake2b" else ALGOS[algo]["diff1"]
    return one / t

def parse_subscribe_result(family, res):
    """Read nonce1 / extranonce2 size from ZIP-301, Bitcoin-style, or short pool replies."""
    if not isinstance(res, (list, tuple)) or not res:
        raise ConnectionError("subscribe failed: empty result")
    en1, en2 = "", None
    if family == "zec":
        # ZIP-301 [session, nonce1]; some pools send Bitcoin-style [subs, nonce1, n2];
        # older Slush Zcash used [nonce1, session].
        if len(res) >= 3 and res[1] and res[2] is not None:
            en1, en2 = str(res[1]), int(res[2])
        elif len(res) >= 2 and res[1]:
            en1 = str(res[1])
        elif res[0] and isinstance(res[0], str) and all(c in "0123456789abcdefABCDEF" for c in res[0]):
            en1 = str(res[0])
        n1 = len(en1) // 2
        if n1 < 1 or n1 >= 32:
            raise ConnectionError(f"bad equihash nonce1 length {n1}")
        en2 = 32 - n1 if en2 is None else en2
        return en1, int(en2)
    # Bitcoin / Sia: [subs, en1, en2size] or [en1, en2size]
    if len(res) >= 3 and res[1] is not None and res[2] is not None:
        en1, en2 = str(res[1] or ""), int(res[2])
    elif len(res) >= 2 and isinstance(res[0], str) and not isinstance(res[0], list):
        en1, en2 = str(res[0]), int(res[1])
    else:
        raise ConnectionError(f"subscribe failed: {res!r}")
    # Keep the pool's original hex case. Lowercasing extranonce1 changes the bytes a
    # miner hashes and is enough for SHA-256 / Scrypt / Sia pools to reject shares.
    return en1, int(en2)

def normalize_sia_job(params):
    """Canonical 9-field Sia/Blake2b notify from common pool layouts."""
    p = list(params or [])
    if len(p) >= 9:
        job = p[:9]
    elif len(p) == 8 and isinstance(p[7], bool):
        # missing ntime
        job = p[:7] + ["0000000000000000", p[7]]
    elif len(p) >= 4 and isinstance(p[2], str) and len(p[2]) == 64 and not isinstance(p[3], str):
        # rare [job, prevhash, merkle_root, clean] GPU layout: expose root as coinb1
        job = [p[0], p[1], p[2], "", [], "", "", "0000000000000000", bool(p[3]) if len(p) > 3 else True]
    else:
        while len(p) < 9:
            p.append("" if len(p) != 4 else [])
        job = p[:9]
    if not isinstance(job[4], list):
        job[4] = []
    if job[5] in ("", None):
        job[5] = "00000000"   # SiaMining leaves version empty; S11/cgminer want 8 hex chars
    ntime = hex_norm(job[7] if not isinstance(job[7], bool) else "")
    if isinstance(job[7], bool):
        job[8] = job[7]
        ntime = "0000000000000000"
    if len(ntime) == 8:
        ntime = ntime + "00000000"
    if len(ntime) != 16:
        ntime = (ntime + "0" * 16)[:16]
    job[7] = ntime
    job[8] = bool(job[8])
    return job

def sia_split_submit(params, job_ntime=None):
    """Return (en2, ntime, nonce). Accept swapped ntime/nonce from some Sia stacks."""
    if len(params) < 5:
        raise ValueError("short sia submit")
    en2, a, b = params[2], hex_norm(params[3]), hex_norm(params[4])
    jt = hex_norm(job_ntime) if job_ntime else ""
    if jt and a != jt and b == jt:
        return en2, b, a
    if len(a) == 8 and len(b) == 16:
        return en2, a + "00000000", b
    if len(a) == 16 and len(b) == 8:
        return en2, a, b + "00000000"
    return en2, a, b

def fmt_rate(hs):
    if hs is None:
        return "-"
    for unit in ["H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s"]:
        if hs < 1000:
            return f"{hs:.2f} {unit}"
        hs /= 1000.0
    return f"{hs:.2f} ZH/s"

def fmt_diff(d):
    if d is None:
        return "-"
    d = float(d)
    for unit in ["", "K", "M", "G", "T", "P", "E"]:
        if abs(d) < 1000:
            return ("%.2f" % d).rstrip("0").rstrip(".") + unit
        d /= 1000.0
    return "%.2fZ" % d

def nbits_target(nbits_hex):
    n = int(nbits_hex, 16)
    return (n & 0xffffff) * (1 << (8 * ((n >> 24) - 3)))

def net_share_diff(algo, nbits_hex):
    """Network difficulty in the same units as share difficulty (pool convention)."""
    t = nbits_target(nbits_hex)
    return ALGOS[algo]["diff1"] / t if t > 0 else None

def net_diff_display(algo, share_units):
    """Network difficulty the way block explorers show it."""
    if not share_units:
        return None
    hpd = ALGOS.get(algo, {}).get("hashes_per_diff") or 2**32
    return share_units * hpd / 2**32

def hash_pw(pw, salt=None, iters=200000):
    salt = salt or secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, iters)
    return "pbkdf2$%d$%s$%s" % (iters, base64.b64encode(salt).decode(), base64.b64encode(h).decode())

def check_pw(pw, stored):
    stored = (stored or "").strip()
    if not stored:
        return False
    if stored.startswith("pbkdf2$"):
        try:
            _, it, salt, h = stored.split("$")
            calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), base64.b64decode(salt), int(it))
            return hmac.compare_digest(calc, base64.b64decode(h))
        except Exception:
            return False
    return hmac.compare_digest(pw.encode(), stored.encode())

def atomic_write(path, data, mode=0o600):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)

class Stats:
    """Best shares and blocks found. Saved in the user data folder (stats.json), so they survive
    restarts and updates. 'all' = all time, 'sess' = since this start. Dev fee shares are never counted here."""
    @staticmethod
    def _blank():
        return {"best": None, "blocks": 0, "shares": 0}

    def __init__(self):
        self.all = {"all": self._blank(), "profiles": {}, "pools": {}, "blocks": []}
        self.sess = {"all": self._blank(), "profiles": {}, "pools": {}, "blocks": []}
        self.dirty = False
        self.last_save = 0
        try:
            with open(STATS_PATH, encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict) and "all" in d:
                self.all = d
        except Exception:
            pass

    @staticmethod
    def _scope(data, kind, key):
        if kind == "all":
            return data["all"]
        return data[kind].setdefault(key, Stats._blank())

    def record(self, profile_id, profile_name, pool_id, pool_name, worker, diff, net_units, algo):
        t = now()
        block = diff is not None and net_units is not None and diff >= net_units
        for data in (self.all, self.sess):
            for kind, key in (("all", None), ("profiles", profile_id), ("pools", profile_id + "/" + pool_id)):
                sc = self._scope(data, kind, key)
                sc["shares"] += 1
                if diff is not None and (sc["best"] is None or diff > sc["best"]["diff"]):
                    sc["best"] = {"diff": diff, "time": t, "pool": pool_name, "worker": worker, "profile": profile_name}
                if block:
                    sc["blocks"] += 1
            if block:
                ev = {"time": t, "profile": profile_name, "pool": pool_name, "worker": worker, "diff": diff,
                      "net_diff": net_diff_display(algo, net_units)}
                data["blocks"].append(ev)
                del data["blocks"][:-200]
        self.dirty = True
        if block:
            log.info("BLOCK FOUND? share diff %s >= network diff %s (profile %s, pool %s, worker %s)",
                     fmt_diff(diff), fmt_diff(net_units), profile_name, pool_name, worker)
            self.save()

    def view(self, kind, key=None):
        a = self._scope(self.all, kind, key) if kind == "all" or key in self.all[kind] else self._blank()
        s = self._scope(self.sess, kind, key) if kind == "all" or key in self.sess[kind] else self._blank()
        return {"best_all": a["best"], "best_session": s["best"], "blocks_all": a["blocks"],
                "blocks_session": s["blocks"], "shares_all": a["shares"], "shares_session": s["shares"]}

    def save(self):
        self.dirty = False
        self.last_save = now()
        try:
            atomic_write(STATS_PATH, json.dumps(self.all))
        except Exception as e:
            log.warning("could not save stats: %s", e)

    def maybe_save(self):
        if self.dirty and now() - self.last_save >= 15:
            self.save()

def _sched():
    return {"enabled": False, "windows": [{"days": [0, 1, 2, 3, 4, 5, 6], "start": "06:00", "end": "22:00"}],
            "idle_action": "stop", "idle_pool": "", "sleep_hook": {"type": "none", "enabled": False, "miners": []}}

def default_config():
    """Empty profile per algorithm: the user adds their own pools and wallets."""
    return {
        "dashboard": {"bind": "127.0.0.1", "port": 8350},
        "timezone": "local",
        "update_check": True,
        "update_url": DEFAULT_UPDATE_URL,
        "profiles": [
            {"id": "sha256", "name": "SHA-256 split", "algo": "sha256", "listen_port": 3350,
             "enabled": True, "slice_seconds": 30, "local_share_check": True, "override": "auto",
             "pools": [], "schedule": _sched()},
            {"id": "scrypt", "name": "Scrypt split", "algo": "scrypt", "listen_port": 3351,
             "enabled": True, "slice_seconds": 30, "local_share_check": True, "override": "auto",
             "pools": [], "schedule": _sched()},
            {"id": "kadena", "name": "Kadena split", "algo": "kadena", "listen_port": 3352,
             "enabled": True, "slice_seconds": 1800, "local_share_check": True, "override": "auto",
             "drop_cooldown_seconds": 180, "pools": [], "schedule": _sched()},
            {"id": "equihash", "name": "Equihash split", "algo": "equihash", "listen_port": 3353,
             "enabled": True, "slice_seconds": 120, "local_share_check": False, "override": "auto",
             "drop_cooldown_seconds": 180, "pools": [], "schedule": _sched()},
            {"id": "blake2b", "name": "Blake2b split", "algo": "blake2b", "listen_port": 3354,
             "enabled": True, "slice_seconds": 60, "local_share_check": True, "override": "auto",
             "drop_cooldown_seconds": 120, "pools": [], "schedule": _sched()},
        ],
    }

def migrate_config(cfg):
    """Add missing algorithm profiles without touching existing settings or pool lists.
    Existing SHA-256 / Scrypt / Kadena profiles keep their ids, ports, slices and pools."""
    if not isinstance(cfg, dict):
        return cfg
    profiles = cfg.setdefault("profiles", [])
    if not isinstance(profiles, list):
        return cfg
    have_algo = {p.get("algo") for p in profiles if isinstance(p, dict)}
    have_id = {p.get("id") for p in profiles if isinstance(p, dict)}
    used_ports = set()
    for p in profiles:
        try:
            used_ports.add(int(p.get("listen_port")))
        except Exception:
            pass
    dash = 8350
    try:
        dash = int((cfg.get("dashboard") or {}).get("port", 8350))
    except Exception:
        pass
    for tmpl in default_config()["profiles"]:
        if tmpl["algo"] in have_algo or tmpl["id"] in have_id:
            continue
        port = int(tmpl["listen_port"])
        while port in used_ports or port == dash:
            port += 1
            if port > 65535:
                break
        added = copy.deepcopy(tmpl)
        added["listen_port"] = port
        profiles.append(added)
        have_algo.add(added["algo"])
        have_id.add(added["id"])
        used_ports.add(port)
    return cfg

# ----------------------------------------------------------------------------------------
# Sleep hooks: real power-saving sleep through the miner's own API.
# ALL DISABLED until each brand's API is verified on a real miner. They never log in today.
# ----------------------------------------------------------------------------------------
class SleepHook:
    def __init__(self, cfg):
        self.cfg = cfg
    def sleep(self, miner):
        return "not implemented"
    def wake(self, miner):
        return "not implemented"

class ElphapexHook(SleepHook):
    """Elphapex DG1 / DG1+ / DG Home (firmware V1.0.x). Verified on a DG1+ (Dec 2026).
    Plain HTTP on the LAN, no login needed for these two calls:
      GET  /cgi-bin/luci/getworkmode.cgi                    -> {"mode": -200}
      POST /cgi-bin/luci/setworkmode.cgi {"workmode":"-1000"}  (-1000 = Sleep, -200 = the DG1+ low-power mode it was
                                                              mining in, 0 = normal, 100 = high)
    The miner restarts its mining service when the mode changes, so the POST often hangs for ~20s and times out
    even though the change took. So: send, then confirm with getworkmode.cgi. Wake takes about 3 minutes until
    the first accepted share (miner boots its boards again)."""
    VERIFIED = True
    SLEEP_MODE = -1000
    WAKE_MODE = -200
    _busy = set()

    @staticmethod
    def _get_mode(ip, timeout=6):
        import urllib.request
        with urllib.request.urlopen("http://%s/cgi-bin/luci/getworkmode.cgi" % ip, timeout=timeout) as r:
            return int(json.loads(r.read().decode("utf-8", "replace"))["mode"])

    @staticmethod
    def _post_mode(ip, mode):
        import urllib.request
        req = urllib.request.Request("http://%s/cgi-bin/luci/setworkmode.cgi" % ip,
                                     data=json.dumps({"workmode": str(mode)}).encode(),
                                     headers={"Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.read().decode("utf-8", "replace")[:80]
        except Exception as e:
            return "no reply (%s) - normal, the miner restarts" % type(e).__name__

    def _modes(self, miner):
        def iv(v, dflt):
            try:
                return int(v)
            except Exception:
                return dflt
        return iv(miner.get("sleep_mode"), self.SLEEP_MODE), iv(miner.get("wake_mode"), self.WAKE_MODE)

    def _ensure(self, miner, want):
        ip = str(miner.get("ip", "")).strip()
        if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
            return "bad miner ip"
        if ip in self._busy:
            return "busy - another change in progress"
        sleep_mode, wake_mode = self._modes(miner)
        self._busy.add(ip)
        try:
            try:
                cur = self._get_mode(ip)
            except Exception as e:
                return "cannot read work mode (%s) - nothing sent" % type(e).__name__
            if want == "sleep" and cur == sleep_mode:
                return "already asleep"
            if want == "wake" and cur != sleep_mode:
                return "already awake (mode %s) - left alone" % cur
            target = sleep_mode if want == "sleep" else wake_mode
            res = self._post_mode(ip, target)
            for _ in range(12):
                time.sleep(5)
                try:
                    if self._get_mode(ip) == target:
                        return "mode now %s (%s); reply: %s" % (target, want, res)
                except Exception:
                    pass
            return "sent mode %s but could not confirm it; reply: %s" % (target, res)
        finally:
            self._busy.discard(ip)

    def sleep(self, miner):
        return self._ensure(miner, "sleep")
    def wake(self, miner):
        return self._ensure(miner, "wake")

class AntminerHook(SleepHook):
    """Stub: Bitmain stock firmware 'Sleep' work mode. Nothing is sent."""
    def sleep(self, miner):
        return "antminer hook is a stub - nothing sent"
    wake = sleep

class BraiinsHook(SleepHook):
    """Stub: Braiins OS pause/resume via its API. Nothing is sent."""
    def sleep(self, miner):
        return "braiins hook is a stub - nothing sent"
    wake = sleep

HOOKS = {"elphapex": ElphapexHook, "antminer": AntminerHook, "braiins": BraiinsHook}

# ----------------------------------------------------------------------------------------
# Upstream: one connection to one pool
# ----------------------------------------------------------------------------------------
class Upstream:
    def __init__(self, profile, cfg):
        self.profile = profile
        self.cfg = cfg
        self.id = cfg["id"]
        self.algo = profile.algo
        self.family = ALGOS[self.algo]["family"]
        self.state = "stopped"
        self.task = None
        self.writer = None
        self.reqid = 1
        self.pending = {}
        self.en1 = ""
        self.en2size = 0
        self.diff = None
        self.target = None
        self.vmask = None
        self.job = None
        self.backoff = 2
        self.last_error = ""
        self.connected_since = None
        self.reconnects = 0
        self.accepted = 0
        self.rejected = 0
        self.acc_work = 0.0
        self.window = deque()
        self.recent = deque(maxlen=20)
        self.unhealthy_until = 0
        self.last_share = None
        self.last_job_time = None
        self.latency_ms = None

    def start(self):
        if self.task is None or self.task.done():
            self.task = asyncio.ensure_future(self.run())

    async def stop(self):
        t, self.task = self.task, None
        if t:
            t.cancel()
            try:
                await t
            except BaseException:
                pass
        self._drop("stopped")
        self.state = "stopped"

    def usable(self):
        if self.state != "ready" or self.job is None or now() < self.unhealthy_until:
            return False
        if self.diff is not None or self.target is not None:
            return True
        # Some Sia / Equihash pools send the job before (or without) set_difficulty / set_target.
        return self.family in ("sia", "zec")

    def hashrate(self, window=600):
        t = now()
        while self.window and self.window[0][0] < t - 3600:
            self.window.popleft()
        return sum(h for ts, h in self.window if ts >= t - window) / window

    async def submit(self, params):
        if self.state != "ready":
            return False, [21, "Pool not connected", None]
        t0 = now()
        try:
            res, err = await self.request("mining.submit", params, timeout=15)
        except Exception as e:
            return False, [20, f"Pool timeout: {e}", None]
        self.latency_ms = int((now() - t0) * 1000)
        return (bool(res) and not err), err

    def record(self, ok, work):
        self.recent.append(ok)
        if ok:
            self.accepted += 1
            self.acc_work += work
            self.window.append((now(), work))
            self.last_share = now()
        else:
            self.rejected += 1
            if len(self.recent) >= 20 and sum(self.recent) <= 2:
                log.warning("[%s/%s] almost all recent shares rejected - skipping this pool for 5 minutes",
                            self.profile.id, self.id)
                self.unhealthy_until = now() + 300
                self.recent.clear()
                self.profile.on_upstream_down(self)

    def _drop(self, why):
        for fut in self.pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError(why))
        self.pending.clear()
        if self.writer:
            try:
                self.writer.close()
            except Exception:
                pass
        self.writer = None
        self.job = None

    async def send(self, obj):
        if not self.writer:
            raise ConnectionError("not connected")
        self.writer.write((json.dumps(obj) + "\n").encode())
        await self.writer.drain()

    async def request(self, method, params, timeout=15):
        rid = self.reqid
        self.reqid += 1
        fut = asyncio.get_running_loop().create_future()
        self.pending[rid] = fut
        try:
            await self.send({"id": rid, "method": method, "params": params})
            return await asyncio.wait_for(fut, timeout)
        finally:
            self.pending.pop(rid, None)

    async def run(self):
        while True:
            reader_task = None
            try:
                self.state = "connecting"
                host, port = self.cfg["host"], int(self.cfg["port"])
                reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), 10)
                self.writer = writer
                sock = writer.get_extra_info("socket")
                if sock:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                reader_task = asyncio.ensure_future(self._reader(reader))
                await self._handshake()
                self.state = "ready"
                self.connected_since = now()
                self.backoff = 2
                self.last_error = ""
                log.info("[%s/%s] connected to %s:%s en1=%s en2size=%s vmask=%s", self.profile.id, self.id,
                         host, port, self.en1, self.en2size, None if self.vmask is None else "%08x" % self.vmask)
                await reader_task
                raise ConnectionError("pool closed the connection")
            except asyncio.CancelledError:
                if reader_task:
                    reader_task.cancel()
                raise
            except Exception as e:
                if reader_task:
                    reader_task.cancel()
                self.last_error = str(e) or e.__class__.__name__
                self._drop(self.last_error)
                self.state = "down"
                self.reconnects += 1
                log.warning("[%s/%s] pool connection problem: %s (retry in %ss)", self.profile.id, self.id,
                            self.last_error, self.backoff)
                self.profile.on_upstream_down(self)
                await asyncio.sleep(self.backoff)
                self.backoff = min(60, self.backoff * 2)

    async def _handshake(self):
        agent = f"shedminers-splitproxy/{VERSION}"
        if self.family == "btc":
            self.vmask = None
            if ALGOS[self.algo]["vroll"]:
                try:
                    res, err = await self.request("mining.configure", [["version-rolling"],
                        {"version-rolling.mask": "1fffe000", "version-rolling.min-bit-count": 2}], timeout=8)
                    if isinstance(res, dict) and res.get("version-rolling"):
                        self.vmask = int(res.get("version-rolling.mask", "1fffe000"), 16)
                except asyncio.TimeoutError:
                    pass
            res, err = await self.request("mining.subscribe", [agent], timeout=15)
        elif self.family == "sia":
            # Siacoin / Blake2b-Sia: Bitcoin-like subscribe, some pools want a session id.
            try:
                res, err = await self.request("mining.subscribe", [agent], timeout=15)
            except Exception:
                res, err = None, "subscribe failed"
            if err or not res:
                res, err = await self.request("mining.subscribe", [agent, None], timeout=15)
        elif self.family == "zec":
            res, err = await self.request("mining.subscribe", [agent, None], timeout=15)
        else:
            res, err = await self.request("mining.subscribe", [agent, None], timeout=15)
        if err or not res:
            raise ConnectionError(f"subscribe failed: {err}")
        self.en1, self.en2size = parse_subscribe_result(self.family, res)
        res, err = await self.request("mining.authorize", [self.cfg["user"], self.cfg.get("password", "x")], timeout=15)
        if not res:
            raise ConnectionError(f"login refused by pool: {err}")

    async def _reader(self, reader):
        while True:
            line = await reader.readline()
            if not line:
                return
            try:
                msg = json.loads(line)
            except Exception:
                continue
            if not isinstance(msg, dict):
                continue
            mid = msg.get("id")
            method = msg.get("method")
            if method is None and mid in self.pending:
                fut = self.pending.get(mid)
                if fut and not fut.done():
                    fut.set_result((msg.get("result"), msg.get("error")))
                continue
            if method:
                if method == "client.reconnect":
                    raise ConnectionError("pool asked us to reconnect")
                try:
                    await self._on_method(method, msg.get("params") or [], mid)
                except Exception as e:
                    log.exception("[%s/%s] error handling %s: %s", self.profile.id, self.id, method, e)

    async def _on_method(self, method, params, mid):
        if method == "mining.notify":
            job = normalize_sia_job(params) if self.family == "sia" else list(params)
            self.job = job
            self.last_job_time = now()
            clean = bool(job[-1]) if job and isinstance(job[-1], (bool, int)) else False
            self.profile.on_upstream_job(self, clean)
        elif method == "mining.set_difficulty":
            self.diff = float(params[0])
            if not self.target:
                self.target = diff_to_target_hex(self.algo, self.diff)
            self.profile.on_upstream_diff(self)
        elif method == "mining.set_target":
            self.target = hex_norm(params[0])
            if self.diff is None:
                self.diff = target_to_diff(self.algo, self.target)
            self.profile.on_upstream_diff(self)
        elif method == "mining.set_extranonce":
            self.en1 = params[0]
            if len(params) > 1:
                self.en2size = int(params[1])
            log.info("[%s/%s] pool changed extranonce to %s/%s", self.profile.id, self.id, self.en1, self.en2size)
        elif method == "mining.set_version_mask":
            self.vmask = int(params[0], 16)
        elif method == "client.get_version":
            await self.send({"id": mid, "result": f"shedminers-splitproxy/{VERSION}", "error": None})
        elif method == "client.show_message":
            log.info("[%s/%s] pool message: %s", self.profile.id, self.id, params)
        elif mid is not None:
            await self.send({"id": mid, "result": None, "error": [20, "Not supported", None]})

    def net_units(self):
        """Network difficulty (share units) from the current job, or None."""
        try:
            if not self.job:
                return None
            if self.family == "btc":
                return net_share_diff(self.algo, self.job[6])
            if self.family == "kda" and len(self.job) > 1:
                return kda_network_diff(self.job[1])
            if self.family == "zec" and len(self.job) > 6:
                return net_share_diff(self.algo, self.job[6])
            if self.family == "sia" and len(self.job) > 6:
                nbits = self.job[6]
                if isinstance(nbits, str) and len(nbits) == 8:
                    return net_share_diff(self.algo, nbits)
                if isinstance(nbits, str) and len(nbits) == 64:
                    return target_share_diff(self.algo, nbits)
        except Exception:
            pass
        return None

    def status(self):
        tot = self.accepted + self.rejected
        st = self.state
        if st == "ready" and now() < self.unhealthy_until:
            st = "skipped (too many rejects)"
        return {
            "id": self.id, "name": self.cfg.get("name", self.id),
            "address": f'{self.cfg["host"]}:{self.cfg["port"]}', "user": self.cfg.get("user", ""),
            "weight": self.cfg.get("weight", 0), "enabled": self.cfg.get("enabled", True),
            "state": st, "last_error": self.last_error, "accepted": self.accepted, "rejected": self.rejected,
            "reject_pct": round(100.0 * self.rejected / tot, 2) if tot else 0.0,
            "hashrate_10m": self.hashrate(600), "hashrate_1h": self.hashrate(3600),
            "hashrate_10m_text": fmt_rate(self.hashrate(600)), "hashrate_1h_text": fmt_rate(self.hashrate(3600)),
            "difficulty": self.diff if self.diff is not None else self.target,
            "last_share_ago": None if self.last_share is None else int(now() - self.last_share),
            "latency_ms": self.latency_ms, "reconnects": self.reconnects,
            "net_diff": net_diff_display(self.algo, self.net_units()),
        }

# ----------------------------------------------------------------------------------------
# Miner session
# ----------------------------------------------------------------------------------------
class Job:
    __slots__ = ("up", "up_jid", "pad", "params", "work_diff", "target", "t")

class Session:
    seq = 0
    def __init__(self, profile, reader, writer):
        Session.seq += 1
        self.sid = "%08x" % (Session.seq & 0xffffffff)
        self.profile = profile
        self.algo = profile.algo
        self.family = ALGOS[self.algo]["family"]
        self.reader = reader
        self.writer = writer
        peer = writer.get_extra_info("peername") or ("?", 0)
        self.peer = f"{peer[0]}:{peer[1]}"
        self.worker = ""
        self.prefix = None
        self.en1 = ""
        self.en2size = None
        self.vmask = None
        self.subscribed = False
        self.authorized = False
        self.up = None
        self.slice_end = 0
        self.jobs = {}
        self.job_order = deque()
        self.jobctr = 0
        self.accepted = 0
        self.rejected = 0
        self.filtered = 0
        self.check_enabled = bool(profile.cfg.get("local_share_check", True))
        self.check_hist = deque(maxlen=40)
        self.window = deque()
        self.connected = now()
        self.no_pool_since = None
        self.closed = False
        self.close_why = ""
        self.sent_diff = None
        self.sd_trust = True
        self.user_accum = random.uniform(0, 600)   # seconds worked on the user's own pools since the last fee slice
        self.reconnect_s = None
        self.priv_up = None   # Equihash / Blake2b: one pool connection per miner so nonce sizes stay native

    def send(self, obj):
        if self.closed:
            return
        try:
            self.writer.write((json.dumps(obj) + "\n").encode())
        except Exception:
            self.close("write failed")

    def close(self, why=""):
        if self.closed:
            return
        self.closed = True
        self.close_why = why or self.close_why
        # Anonymous port probes never subscribe or authorize; keep those disconnects out of the info log.
        probe = (not self.worker and not self.subscribed and not self.authorized)
        (log.debug if probe else log.info)("[%s] miner %s (%s) disconnected: %s",
                                          self.profile.id, self.worker or "?", self.peer, why)
        try:
            self.writer.close()
        except Exception:
            pass
        if self.priv_up:
            asyncio.ensure_future(self.priv_up.stop())
            self.priv_up = None

    async def bind_private_pool(self, shared):
        """Open a dedicated pool connection so this miner gets the pool's native nonce1 / extranonce."""
        if self.priv_up:
            old, self.priv_up = self.priv_up, None
            await old.stop()
        priv = Upstream(self.profile, dict(shared.cfg))
        priv.id = shared.id
        self.priv_up = priv
        priv.start()
        end = now() + 8
        while now() < end and priv.state not in ("ready", "down"):
            await asyncio.sleep(0.1)
        while now() < end and priv.state == "ready" and not priv.usable():
            await asyncio.sleep(0.1)
        if not priv.usable():
            await priv.stop()
            self.priv_up = None
            return None
        return priv

    async def run(self):
        try:
            while not self.closed:
                line = await asyncio.wait_for(self.reader.readline(), 900)
                if not line or len(line) > 65536:
                    break
                try:
                    msg = json.loads(line)
                except Exception:
                    continue
                if not isinstance(msg, dict):
                    continue
                await self.handle(msg)
                try:
                    await self.writer.drain()
                except Exception:
                    break
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            self.close("connection ended")
            self.profile.session_gone(self)

    async def handle(self, msg):
        mid = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or []
        if method == "mining.configure":
            await self.profile.wait_ready()
            exts = params[0] if params else []
            opts = params[1] if len(params) > 1 and isinstance(params[1], dict) else {}
            result = {}
            for ext in exts:
                if ext == "version-rolling" and ALGOS[self.algo].get("vroll"):
                    mask = self.profile.common_vmask()
                    if mask:
                        self.vmask = mask & int(opts.get("version-rolling.mask", "ffffffff"), 16)
                        result["version-rolling"] = True
                        result["version-rolling.mask"] = "%08x" % self.vmask
                    else:
                        result["version-rolling"] = False
                else:
                    result[ext] = False
            self.send({"id": mid, "result": result, "error": None})
        elif method == "mining.subscribe":
            if self.profile.is_idle_stop():
                self.send({"id": mid, "result": None, "error": [20, "Hashing is off (schedule)", None]})
                self.close("hashing is off")
                return
            await self.profile.wait_ready()
            self.prefix = self.profile.alloc_prefix(self)
            if self.prefix is None:
                self.send({"id": mid, "result": None, "error": [20, "Too many miners on this port", None]})
                self.close("no free extranonce prefix")
                return
            if self.family == "btc":
                sizes = [u.en2size for u in self.profile.needed() if u.state == "ready" and u.en2size]
                base = min(sizes) if sizes else 8
                # Elphapex and many other ASICs expect a 4-byte extraNonce1 (Miningcore-style), not 1 byte.
                en1_bytes = 4 if base >= 5 else 1
                self.en1 = self.prefix + ("00" * (en1_bytes - 1))
                self.en2size = max(1, min(base - en1_bytes, 8))
                self.subscribed = True
                self.send({"id": mid, "result": [[["mining.set_difficulty", self.sid], ["mining.notify", self.sid]],
                                                  self.en1, self.en2size], "error": None})
            else:
                up = self.profile.pick(self)
                need = 1 if self.family == "zec" else 2
                if up is None or (up.en2size or 0) < need:
                    self.send({"id": mid, "result": None, "error": [20, "No pool available", None]})
                    self.close("no pool available")
                    return
                log.info("[%s] %s miner %s -> %s", self.profile.id, ALGOS[self.algo]["label"],
                         self.peer, up.cfg.get("name", up.id))
                if self.family in ("zec", "sia"):
                    # Keep the pool's native nonce1 / extranonce sizes (Z15 Pro and HS5 are picky).
                    priv = await self.bind_private_pool(up)
                    if priv is None:
                        self.send({"id": mid, "result": None, "error": [20, "No pool available", None]})
                        self.close("no pool available")
                        return
                    self.up = priv
                    self.en1 = priv.en1 or ""
                    self.en2size = priv.en2size
                else:
                    self.up = up
                    self.en1 = (up.en1 or "") + self.prefix
                    self.en2size = max(1, (up.en2size or 1) - 1)
                self.subscribed = True
                if self.family == "zec":
                    # ZIP-301 subscribe result is [session_id, nonce1] with no extranonce2 size.
                    self.send({"id": mid, "result": [None, self.en1], "error": None})
                elif self.family == "sia":
                    self.send({"id": mid, "result": [[["mining.set_difficulty", self.sid], ["mining.notify", self.sid]],
                                                      self.en1, self.en2size], "error": None})
                else:
                    self.send({"id": mid, "result": [None, self.en1, self.en2size], "error": None})
            if self.authorized:
                self.start_work()
        elif method == "mining.authorize":
            self.worker = str(params[0]) if params else ""
            self.authorized = True
            self.send({"id": mid, "result": True, "error": None})
            log.info("[%s] miner %s connected from %s", self.profile.id, self.worker, self.peer)
            self.reconnect_s = self.profile.note_reconnect(self)
            if self.subscribed:
                self.start_work()
        elif method == "mining.submit":
            asyncio.ensure_future(self.submit(mid, params))
        elif method in ("mining.extranonce.subscribe", "mining.suggest_difficulty", "mining.suggest_target",
                        "mining.multi_version"):
            self.send({"id": mid, "result": True, "error": None})
        elif method == "mining.ping":
            self.send({"id": mid, "result": "pong", "error": None})
        elif method == "client.get_version":
            self.send({"id": mid, "result": f"shedminers-splitproxy/{VERSION}", "error": None})
        elif mid is not None:
            self.send({"id": mid, "result": None, "error": [20, "Not supported", None]})

    def start_work(self):
        if reconnect_family(self.family):
            if self.up:
                self.attach(self.up)
            return
        up = self.profile.pick(self)
        if up:
            self.attach(up)
        else:
            self.no_pool_since = self.no_pool_since or now()

    def compatible(self, up):
        if not up.usable():
            return False
        if self.family == "btc":
            if self.en2size is None or up.en2size < self.en2size + max(1, len(self.en1 or self.prefix or "00") // 2):
                return False
            if self.vmask and (up.vmask is None or (up.vmask & self.vmask) != self.vmask):
                return False
        elif self.family == "zec":
            if (up.en2size or 0) < 1 or not up.en1:
                return False
        elif self.family == "sia":
            if (up.en2size or 0) < 1:
                return False
        elif (up.en2size or 0) < 2:
            return False  # Kadena: need room for our 1-byte prefix (pool change happens by reconnecting)
        return True

    def slice_len(self):
        base = max(10, int(self.profile.cfg.get("slice_seconds") or ALGOS[self.algo]["slice"]))
        # Slow reconnectors (KA3 ~30s) keep at least ~20x their reconnect time on each pool
        # so the outage stays a few percent of hashing time, without changing pool weights.
        if reconnect_family(self.family) and self.reconnect_s and self.reconnect_s > 5:
            base = max(base, min(3600, int(self.reconnect_s * 20)))
        return base

    def attach(self, up):
        changed = up is not self.up
        self.up = up
        self.no_pool_since = None
        self.slice_end = now() + self.slice_len()
        if changed:
            log.info("[%s] miner %s -> %s", self.profile.id, self.worker or self.peer, up.cfg.get("name", up.id))
        self.push_diff()
        if up.job:
            self.push_job(True)

    def push_diff(self):
        up = self.up
        if not up:
            return
        # Equihash (A9 / Z15) wants set_target. Sia ASICs (S11 / HS5) want set_difficulty.
        # Pools may send either, so derive the missing one and push what this miner family uses.
        if self.family == "sia":
            d = up.diff
            if d is None and up.target:
                d = target_to_diff(self.algo, up.target)
            sent = False
            if d is not None:
                d = int(round(d)) if abs(d - round(d)) < 1e-6 else float(round(float(d), 4))
                if d != self.sent_diff:
                    self.sent_diff = d
                    self.send({"id": None, "method": "mining.set_difficulty", "params": [d]})
                    sent = True
            if up.target and (sent or self.sent_diff is None):
                self.send({"id": None, "method": "mining.set_target", "params": [up.target]})
            return
        if self.family == "zec":
            tgt = up.target or (diff_to_target_hex(self.algo, up.diff) if up.diff is not None else None)
            sent = False
            if tgt and tgt != self.sent_diff:
                self.sent_diff = tgt
                self.send({"id": None, "method": "mining.set_target", "params": [tgt]})
                sent = True
            if up.diff is not None and sent:
                d = up.diff
                d = int(round(d)) if abs(d - round(d)) < 1e-6 else float(round(float(d), 4))
                self.send({"id": None, "method": "mining.set_difficulty", "params": [d]})
            return
        if self.family == "btc":
            if up.diff is not None:
                d = up.diff
                d = int(round(d)) if abs(d - round(d)) < 1e-6 else float(round(float(d), 4))
                if d != self.sent_diff:
                    self.sent_diff = d
                    self.send({"id": None, "method": "mining.set_difficulty", "params": [d]})
        elif up.target and up.target != self.sent_diff:
            self.sent_diff = up.target
            self.send({"id": None, "method": "mining.set_target", "params": [up.target]})

    def push_job(self, clean):
        up = self.up
        p = up.job if up else None
        if not p:
            return
        self.jobctr += 1
        jid = "%08x" % self.jobctr  # even-length id; some ASICs drop odd-length hex job ids
        j = Job()
        j.up, j.up_jid, j.params, j.t = up, p[0], p, now()
        j.work_diff, j.target = up.diff, up.target
        if self.family == "btc":
            padlen = up.en2size - len(self.en1 or self.prefix) // 2 - self.en2size
            if padlen < 0:
                return
            j.pad = "00" * padlen
            out = [jid, p[1], p[2] + up.en1 + j.pad, p[3], p[4], p[5], p[6], p[7],
                   bool(clean or (p[8] if len(p) > 8 else False))]
        elif self.family == "sia":
            j.pad = ""
            job = normalize_sia_job(p)
            j.params = job
            out = [jid, job[1], job[2], job[3], job[4], job[5], job[6], job[7],
                   bool(clean or job[8])]
        elif self.family == "zec":
            j.pad = ""
            fields = list(p[1:7])
            while len(fields) < 6:
                fields.append("00" * (4 if len(fields) in (0, 4, 5) else 32))
            clean_f = bool(clean or (p[7] if len(p) > 7 else False))
            out = [jid] + [hex_norm(x) if isinstance(x, str) else x for x in fields] + [clean_f]
        else:
            j.pad = ""
            out = [jid, p[1], bool(clean or (p[2] if len(p) > 2 else False))]
        self.jobs[jid] = j
        self.job_order.append(jid)
        while len(self.job_order) > 64:
            self.jobs.pop(self.job_order.popleft(), None)
        self.send({"id": None, "method": "mining.notify", "params": out})

    async def submit(self, mid, params):
        try:
            await self._submit(mid, params)
        except Exception as e:
            log.exception("[%s] submit error: %s", self.profile.id, e)
            self.send({"id": mid, "result": None, "error": [20, "Proxy error", None]})
        try:
            await self.writer.drain()
        except Exception:
            pass

    async def _submit(self, mid, params):
        j = self.jobs.get(params[1]) if len(params) >= 3 else None
        if j is None:
            self.rejected += 1
            self.send({"id": mid, "result": None, "error": [21, "Job not found (stale)", None]})
            return
        up = j.up
        sd = None
        if self.family == "btc":
            if len(params) < 5:
                self.send({"id": mid, "result": None, "error": [20, "Bad submit", None]})
                return
            en2, ntime, nonce = params[2], params[3], params[4]
            vbits = params[5] if len(params) > 5 else None
            up_en2 = j.pad + (self.en1 or self.prefix) + en2
            work = (j.work_diff or 0) * ALGOS[self.algo]["hashes_per_diff"]
            if j.work_diff:
                try:
                    sd = btc_share_diff(self.algo, j.params, up.en1, up_en2, ntime, nonce, vbits, self.vmask)
                    if self.check_enabled:
                        need = min(j.work_diff, up.diff or j.work_diff)
                        low = sd < need * 0.999
                        self.check_hist.append(low)
                        if len(self.check_hist) >= 40 and sum(self.check_hist) > 20:
                            self.check_enabled = False
                            self.sd_trust = False
                            log.warning("[%s] local share check disagrees with the miner too often; forwarding all shares",
                                        self.profile.id)
                        elif low:
                            self.filtered += 1
                            self.send({"id": mid, "result": None, "error": [23, "Low difficulty share", None]})
                            return
                except Exception as e:
                    sd = None
                    log.debug("share check error: %s", e)
            up_params = [up.cfg["user"], j.up_jid, up_en2, ntime, nonce]
            if vbits is not None:
                up_params.append(vbits)
        elif self.family == "kda":
            if len(params) < 3:
                self.send({"id": mid, "result": None, "error": [20, "Bad submit", None]})
                return
            miner_n2 = params[2]
            up_n2 = self.prefix + miner_n2
            up_params = [up.cfg["user"], j.up_jid, up_n2] + list(params[3:4])
            work = kda_work_from_target(j.target) if j.target else 0
            try:
                full = (up.en1 or "") + up_n2
                sd = kda_share_diff(j.params[1], full)
            except Exception as e:
                sd = None
                log.debug("kadena share diff error: %s", e)
        elif self.family == "zec":
            if len(params) < 5:
                self.send({"id": mid, "result": None, "error": [20, "Bad submit", None]})
                return
            n2len = max(0, 64 - len(self.en1 or up.en1 or ""))
            ntime, miner_n2, solution = zec_split_submit(params, n2len, j.params[5] if len(j.params) > 5 else None)
            try:
                solution = zec_solution_bytes(solution).hex()
            except Exception:
                solution = hex_norm(solution)
            up_n2 = miner_n2
            up_params = [up.cfg["user"], j.up_jid, ntime, up_n2, solution]
            work = kda_work_from_target(j.target) if j.target else (
                (j.work_diff or 0) * ALGOS[self.algo]["hashes_per_diff"])
            try:
                full = (up.en1 or "") + up_n2
                sd = zec_share_diff(j.params, full, solution)
            except Exception as e:
                sd = None
                log.debug("equihash share diff error: %s", e)
        elif self.family == "sia":
            if len(params) < 5:
                self.send({"id": mid, "result": None, "error": [20, "Bad submit", None]})
                return
            miner_en2, ntime, nonce = sia_split_submit(params, j.params[7] if len(j.params) > 7 else None)
            miner_en2 = hex_norm(miner_en2)
            up_en2 = miner_en2
            up_params = [up.cfg["user"], j.up_jid, up_en2, ntime, nonce]
            if j.work_diff:
                work = (j.work_diff or 0) * ALGOS[self.algo]["hashes_per_diff"]
            elif j.target:
                work = kda_work_from_target(j.target)
            else:
                work = 0
            try:
                sd = sia_share_diff(j.params, up.en1, up_en2, ntime, nonce)
            except Exception as e:
                sd = None
                log.debug("blake2b share diff error: %s", e)
        else:
            self.send({"id": mid, "result": None, "error": [20, "Unknown algorithm", None]})
            return
        is_dev = up is self.profile.dev_up
        ok, err = await up.submit(up_params)
        up.record(ok, work)
        shared = self.profile.upstreams.get(up.id)
        if shared is not None and shared is not up:
            shared.record(ok, work)
            if up.latency_ms is not None:
                shared.latency_ms = up.latency_ms
        if ok:
            self.window.append((now(), work))
            if is_dev:
                # dev fee shares are kept out of the user's pool split and stats
                self.profile.dev_accepted += 1
            else:
                self.profile.add_work(up, work)
                self.accepted += 1
                net = None
                try:
                    if self.family == "btc":
                        net = net_share_diff(self.algo, j.params[6])
                    elif self.family == "kda":
                        net = kda_network_diff(j.params[1])
                    elif self.family == "zec":
                        net = net_share_diff(self.algo, j.params[6])
                    elif self.family == "sia":
                        net = up.net_units()
                        if net is None and len(j.params) > 6:
                            nbits = j.params[6]
                            if isinstance(nbits, str) and len(nbits) == 8:
                                net = net_share_diff(self.algo, nbits)
                            elif isinstance(nbits, str) and len(nbits) == 64:
                                net = target_share_diff(self.algo, nbits)
                except Exception:
                    pass
                trust = self.sd_trust if self.family == "btc" else True
                self.profile.app.stats.record(self.profile.id, self.profile.cfg.get("name", self.profile.id),
                                              up.id, up.cfg.get("name", up.id), self.worker or self.peer,
                                              sd if trust else None, net, self.algo)
            self.send({"id": mid, "result": True, "error": None})
        else:
            if not is_dev:
                self.rejected += 1
            self.send({"id": mid, "result": None, "error": err or [20, "Rejected", None]})

    def hashrate(self, window=600):
        t = now()
        while self.window and self.window[0][0] < t - 3600:
            self.window.popleft()
        return sum(h for ts, h in self.window if ts >= t - window) / window

    def status(self):
        return {"worker": self.worker, "peer": self.peer, "pool": self.up.cfg.get("name") if self.up else None,
                "accepted": self.accepted, "rejected": self.rejected, "filtered_low_diff": self.filtered,
                "connected_min": int((now() - self.connected) / 60), "hashrate_10m_text": fmt_rate(self.hashrate(600)),
                "slice_left_s": max(0, int(self.slice_end - now())) if self.up else None}

# ----------------------------------------------------------------------------------------
# Kadena pass-through session (family == "kda" only): one private pool connection per miner,
# so the pool's extranonce1 / extranonce2 size, job ids, notify and submit fields reach the
# other side untouched. Blake2s stats are computed from a copy of mining.notify; the bytes
# forwarded between miner and pool are not rewritten.
# ----------------------------------------------------------------------------------------
class KdaSession:
    def __init__(self, profile, reader, writer):
        self.sid = "%08x" % (Session.seq & 0xffffffff)
        Session.seq += 1
        self.profile = profile
        self.algo = profile.algo
        self.family = "kda"
        self.reader = reader
        self.writer = writer
        peer = writer.get_extra_info("peername") or ("?", 0)
        self.peer = f"{peer[0]}:{peer[1]}"
        self.worker = ""
        self.prefix = None
        self.en1 = ""
        self.en2size = None
        self.subscribed = False
        self.authorized = False
        self.up = None            # the Profile's Upstream object for the chosen pool (names, counters, status)
        self.slice_end = 0
        self.accepted = 0
        self.rejected = 0
        self.filtered = 0
        self.window = deque()
        self.connected = now()
        self.no_pool_since = None
        self.closed = False
        self.close_why = ""
        self.reconnect_s = None
        self.priv_up = None
        self.target = None
        self.jobs = {}            # pool job id -> header hex, for Blake2s stats only
        self.job_order = deque()
        self.up_reader = None
        self.up_writer = None
        self.up_task = None
        self.up_user = None
        self.reqid = 1000
        self.pending = {}         # our upstream id -> (kind, miner id, submit params or None)
        self.held_auth = None     # authorize that arrived before subscribe
        self.early = []           # pool notifications that arrived before the subscribe reply

    # -- miner side ----------------------------------------------------------------------
    def send(self, obj):
        self.send_raw((json.dumps(obj) + "\n").encode())

    def send_raw(self, data):
        if self.closed:
            return
        try:
            self.writer.write(data)
        except Exception:
            self.close("write failed")

    def close(self, why=""):
        if self.closed:
            return
        self.closed = True
        self.close_why = why or self.close_why
        probe = (not self.worker and not self.subscribed and not self.authorized)
        (log.debug if probe else log.info)("[%s] miner %s (%s) disconnected: %s",
                                          self.profile.id, self.worker or "?", self.peer, why)
        for w in (self.writer, self.up_writer):
            try:
                if w:
                    w.close()
            except Exception:
                pass
        if self.up_task and self.up_task is not asyncio.current_task():
            self.up_task.cancel()

    async def run(self):
        try:
            while not self.closed:
                line = await asyncio.wait_for(self.reader.readline(), 900)
                if not line or len(line) > 65536:
                    break
                try:
                    msg = json.loads(line)
                except Exception:
                    continue
                if not isinstance(msg, dict):
                    continue
                await self.handle(msg)
                try:
                    await self.writer.drain()
                except Exception:
                    break
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            self.close("connection ended")
            self.profile.session_gone(self)

    def slice_len(self):
        base = max(10, int(self.profile.cfg.get("slice_seconds") or ALGOS[self.algo]["slice"]))
        # Slow reconnectors (KA3 ~30s) keep at least ~20x their reconnect time on each pool
        # so the outage stays a few percent of hashing time, without changing pool weights.
        if self.reconnect_s and self.reconnect_s > 5:
            base = max(base, min(3600, int(self.reconnect_s * 20)))
        return base

    def compatible(self, up):
        return up.usable()

    def attach(self, up):
        # only reached if the private connection was never opened; the miner reconnects and gets a pool
        self.close("no pool connection - miner will reconnect")

    def push_diff(self):
        pass   # the private pool connection delivers set_target itself

    def push_job(self, clean):
        pass   # the private pool connection delivers notify itself

    def cache_job(self, params):
        if not params or len(params) < 2:
            return
        jid = str(params[0])
        self.jobs[jid] = params[1]
        self.job_order.append(jid)
        while len(self.job_order) > 64:
            self.jobs.pop(self.job_order.popleft(), None)

    def share_stats(self, params):
        """Blake2s share difficulty and network difficulty from a cached notify. Stats only."""
        sd = net = None
        try:
            if not params or len(params) < 3:
                return None, None
            header = self.jobs.get(str(params[1]))
            if not header:
                return None, None
            nonce = kda_full_nonce(self.en1, params[2], self.en2size)
            sd = kda_share_diff(header, nonce)
            net = kda_network_diff(header)
        except Exception as e:
            log.debug("kadena share diff error: %s", e)
        return sd, net

    async def up_send(self, obj):
        if not self.up_writer:
            raise ConnectionError("pool not connected")
        self.up_writer.write((json.dumps(obj) + "\n").encode())
        await self.up_writer.drain()

    async def forward(self, kind, method, params, mid):
        rid = self.reqid
        self.reqid += 1
        self.pending[rid] = (kind, mid, list(params) if kind == "submit" else None)
        await self.up_send({"id": rid, "method": method, "params": params})

    def pool_user(self):
        base = self.up.cfg.get("user", "")
        w = self.worker or ""
        suffix = w.split(".", 1)[1] if "." in w else ""
        return base + ("." + suffix if suffix else "")

    async def open_pool(self):
        up = self.profile.pick(self)
        if up is None:
            return False
        self.up = up
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(up.cfg["host"], int(up.cfg["port"])), 10)
        except Exception as e:
            log.warning("[%s] Kadena miner %s: cannot reach %s: %s", self.profile.id, self.peer,
                        up.cfg.get("name", up.id), e or e.__class__.__name__)
            self.up = None
            return False
        self.up_reader, self.up_writer = reader, writer
        sock = writer.get_extra_info("socket")
        if sock:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.slice_end = now() + self.slice_len()
        self.up_task = asyncio.ensure_future(self.up_loop())
        log.info("[%s] Kadena miner %s -> %s (direct connection)", self.profile.id, self.peer, up.cfg.get("name", up.id))
        return True

    async def send_auth(self, msg):
        params = list(msg.get("params") or [])
        self.up_user = self.pool_user()
        params = [self.up_user] + (params[1:] if len(params) > 1 else [self.up.cfg.get("password", "x")])
        await self.forward("auth", "mining.authorize", params, msg.get("id"))

    async def handle(self, msg):
        mid = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or []
        if method == "mining.subscribe":
            if self.profile.is_idle_stop():
                self.send({"id": mid, "result": None, "error": [20, "Hashing is off (schedule)", None]})
                self.close("hashing is off")
                return
            await self.profile.wait_ready()
            if self.up_writer is None and not await self.open_pool():
                self.send({"id": mid, "result": None, "error": [20, "No pool available", None]})
                self.close("no pool available")
                return
            try:
                await self.forward("sub", "mining.subscribe", list(params), mid)
            except Exception:
                self.close("pool connection lost")
        elif method == "mining.authorize":
            self.worker = str(params[0]) if params else ""
            log.info("[%s] miner %s connected from %s", self.profile.id, self.worker, self.peer)
            self.reconnect_s = self.profile.note_reconnect(self)
            if self.up_writer is None:
                self.held_auth = msg
                return
            try:
                await self.send_auth(msg)
            except Exception:
                self.close("pool connection lost")
        elif method == "mining.submit":
            if self.up_writer is None or not self.authorized:
                self.rejected += 1
                self.send({"id": mid, "result": None, "error": [24, "Unauthorized worker", None]})
                return
            p = list(params)
            if p:
                p[0] = self.up_user or self.pool_user()
            log.info("[%s] Kadena share from %s forwarded to %s", self.profile.id, self.worker or self.peer,
                     self.up.cfg.get("name", self.up.id))
            try:
                await self.forward("submit", "mining.submit", p, mid)
            except Exception:
                self.close("pool connection lost")
        elif self.up_writer is not None:
            # anything else the miner sends goes to its pool unchanged
            try:
                await self.up_send(msg)
            except Exception:
                self.close("pool connection lost")
        elif mid is not None:
            self.send({"id": mid, "result": True, "error": None})

    # -- pool side -----------------------------------------------------------------------
    async def up_loop(self):
        try:
            while not self.closed:
                line = await self.up_reader.readline()
                if not line:
                    break
                try:
                    msg = json.loads(line)
                except Exception:
                    continue
                if isinstance(msg, dict):
                    await self.from_pool(msg, line)
        except asyncio.CancelledError:
            return
        except (ConnectionError, OSError):
            pass
        if not self.closed:
            self.close("pool closed the connection - miner will reconnect")
            self.profile.session_gone(self)

    async def from_pool(self, msg, line):
        mid = msg.get("id")
        method = msg.get("method")
        if method is None and isinstance(mid, str) and mid.isdigit() and int(mid) in self.pending:
            mid = int(mid)
        if method is None and mid in self.pending:
            kind, miner_id, sub_params = self.pending.pop(mid)
            if kind == "sub":
                res = msg.get("result")
                if msg.get("error") or not isinstance(res, list) or len(res) < 3:
                    self.send({"id": miner_id, "result": None, "error": msg.get("error") or [20, "Subscribe failed", None]})
                    self.close("pool refused subscribe")
                    return
                self.subscribed = True
                self.en1 = str(res[1] or "")
                try:
                    self.en2size = int(res[2])
                except Exception:
                    self.en2size = None
                out = dict(msg)
                out["id"] = miner_id
                self.send(out)          # pool's exact result: extranonce1 and extranonce2 size untouched
                early, self.early = self.early, []
                for raw in early:
                    self.send_raw(raw)
                if self.held_auth is not None:
                    held, self.held_auth = self.held_auth, None
                    await self.send_auth(held)
            elif kind == "auth":
                ok = bool(msg.get("result")) and not msg.get("error")
                self.authorized = ok
                out = dict(msg)
                out["id"] = miner_id
                self.send(out)
                if not ok:
                    log.warning("[%s] pool %s refused login for Kadena miner %s", self.profile.id,
                                self.up.cfg.get("name", self.up.id), self.worker)
            elif kind == "submit":
                ok = bool(msg.get("result")) and not msg.get("error")
                work = kda_work_from_target(self.target) if self.target else 0
                self.up.record(ok, work)
                if ok:
                    self.accepted += 1
                    self.window.append((now(), work))
                    self.profile.add_work(self.up, work)
                    sd, net = self.share_stats(sub_params)
                    self.profile.app.stats.record(self.profile.id, self.profile.cfg.get("name", self.profile.id),
                                                  self.up.id, self.up.cfg.get("name", self.up.id),
                                                  self.worker or self.peer, sd, net, self.algo)
                else:
                    self.rejected += 1
                    log.info("[%s] Kadena share from %s rejected by %s: %s", self.profile.id, self.worker or self.peer,
                             self.up.cfg.get("name", self.up.id), msg.get("error"))
                out = dict(msg)
                out["id"] = miner_id
                self.send(out)
            else:
                out = dict(msg)
                out["id"] = miner_id
                self.send(out)
            return
        if method == "mining.notify":
            self.cache_job(msg.get("params") or [])
        elif method == "mining.set_target" and msg.get("params"):
            self.target = msg["params"][0]
        elif method == "client.reconnect":
            self.close("pool asked to reconnect")
            return
        if not self.subscribed:
            self.early.append(line if line.endswith(b"\n") else line + b"\n")
            return
        self.send_raw(line if line.endswith(b"\n") else line + b"\n")

    def hashrate(self, window=600):
        t = now()
        while self.window and self.window[0][0] < t - 3600:
            self.window.popleft()
        return sum(h for ts, h in self.window if ts >= t - window) / window

    def status(self):
        return {"worker": self.worker, "peer": self.peer, "pool": self.up.cfg.get("name") if self.up else None,
                "accepted": self.accepted, "rejected": self.rejected, "filtered_low_diff": self.filtered,
                "connected_min": int((now() - self.connected) / 60), "hashrate_10m_text": fmt_rate(self.hashrate(600)),
                "slice_left_s": max(0, int(self.slice_end - now())) if self.up else None}

# ----------------------------------------------------------------------------------------
# Profile: one miner port, its pools, split and schedule
# ----------------------------------------------------------------------------------------
class Profile:
    def __init__(self, app, cfg):
        self.app = app
        self.cfg = cfg
        self.id = cfg["id"]
        self.algo = cfg["algo"]
        self.family = ALGOS[self.algo]["family"]
        self.upstreams = {}
        self.sessions = set()
        self.prefixes = {}
        self.server = None
        self.work = {}
        self.work_t = now()
        self.tau = 1800.0   # split is balanced over roughly the last hour
        self.last_state = None
        self.ticker = None
        self.no_miners_since = None
        self.listen_error = ""
        self.dev_up = None
        self.dev_accepted = 0
        self.dev_seconds = 0.0
        self._tick_t = now()
        self.drop_cool = {}          # (miner_key, pool_id) -> unix time when the pool may be picked again
        self.reconnect_seen = {}     # miner_key -> (disconnect_time, reconnect_seconds or None)

    async def start(self):
        dev = DEVFEE.get(self.algo)
        if dev:
            self.dev_up = Upstream(self, {"id": "__devfee__", "name": dev["name"], "host": dev["host"],
                                          "port": dev["port"], "user": dev["user"], "password": dev["password"],
                                          "weight": 0, "enabled": True})
        for p in self.cfg.get("pools", []):
            self.upstreams[p["id"]] = Upstream(self, p)
        if not self.cfg.get("enabled", True):
            return
        try:
            self.server = await asyncio.start_server(self.on_miner, self.app.cfg.get("miner_bind") or "0.0.0.0", int(self.cfg["listen_port"]),
                                                     reuse_address=REUSE)
            log.info("[%s] listening for miners on port %s (%s)", self.id, self.cfg["listen_port"], self.algo)
        except OSError as e:
            self.listen_error = str(e)
            log.error("[%s] cannot listen on port %s: %s", self.id, self.cfg["listen_port"], e)
        self.ticker = asyncio.ensure_future(self.tick_loop())

    async def stop(self):
        if self.ticker:
            self.ticker.cancel()
        if self.server:
            self.server.close()
        for s in list(self.sessions):
            s.close("profile changed or removed")
            if getattr(s, "priv_up", None):
                await s.priv_up.stop()
                s.priv_up = None
        for u in self.all_upstreams():
            await u.stop()

    def all_upstreams(self):
        return list(self.upstreams.values()) + ([self.dev_up] if self.dev_up else [])

    def needed(self):
        return [u for u in self.upstreams.values()
                if u.cfg.get("enabled", True) and (float(u.cfg.get("weight", 0)) > 0 or self.idle_pool_id() == u.id)]

    def ensure_upstreams(self):
        for u in self.needed():
            u.start()
        if self.dev_up and self.needed() and self.sessions:
            self.dev_up.start()   # idle connection to the dev pool; shares are only sent during fee slices

    async def wait_ready(self, timeout=8):
        self.ensure_upstreams()
        ups = self.needed()
        end = now() + timeout
        while ups and now() < end:
            if all(u.state == "down" or (u.state == "ready" and u.job) for u in ups):
                return
            await asyncio.sleep(0.1)

    def common_vmask(self):
        masks = [u.vmask for u in self.needed() if u.state == "ready" and u.vmask is not None]
        m = 0xffffffff if masks else 0
        for x in masks:
            m &= x
        return m

    def alloc_prefix(self, s):
        for i in range(256):
            k = "%02x" % ((i * 37 + 11) % 256)
            if k not in self.prefixes:
                self.prefixes[k] = s
                return k
        return None

    def miner_keys(self, s):
        keys = []
        peer = (s.peer or "").split(":")[0]
        if peer:
            keys.append("p:" + peer)
        w = (s.worker or "").strip()
        if w:
            keys.append("w:" + w)
        return keys or ["s:" + s.sid]

    def miner_key(self, s):
        return self.miner_keys(s)[0]

    def drop_cooldown(self):
        try:
            v = self.cfg.get("drop_cooldown_seconds")
            if v is None:
                v = ALGOS.get(self.algo, {}).get("drop_cooldown", 0)
            return max(0, int(v))
        except Exception:
            return 0

    def note_reconnect(self, s):
        """Remember how long this miner took to come back, for slow-reconnect slice stretching."""
        recon = None
        t = now()
        for key in self.miner_keys(s):
            prev = self.reconnect_seen.get(key)
            if prev:
                dt = t - prev[0]
                if 0 < dt < 180:
                    recon = dt if recon is None else max(recon, dt)
            self.reconnect_seen[key] = (t, recon)
        return recon

    def note_unexpected_drop(self, s):
        cool = self.drop_cooldown()
        if not cool or not s.up or s.up is self.dev_up:
            return
        if not (s.subscribed and s.authorized):
            return
        t = now()
        for key in self.miner_keys(s):
            self.drop_cool[(key, s.up.id)] = t + cool
            prev = self.reconnect_seen.get(key) or (0, None)
            self.reconnect_seen[key] = (t, prev[1])
        log.info("[%s] miner %s dropped from %s unexpectedly; cooling that pool for %ss",
                 self.id, s.worker or s.peer, s.up.cfg.get("name", s.up.id), cool)

    def session_gone(self, s):
        self.sessions.discard(s)
        if s.prefix and self.prefixes.get(s.prefix) is s:
            del self.prefixes[s.prefix]
        why = s.close_why or ""
        expected = why.startswith(("time slice over", "pool down", "hashing ", "profile ",
                                   "no pool", "no free", "write failed"))
        if not expected:
            self.note_unexpected_drop(s)
        elif s.subscribed:
            t = now()
            for key in self.miner_keys(s):
                prev = self.reconnect_seen.get(key) or (0, None)
                self.reconnect_seen[key] = (t, prev[1])

    async def on_miner(self, reader, writer):
        sock = writer.get_extra_info("socket")
        if sock:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if self.is_idle_stop():
            writer.close()
            return
        s = KdaSession(self, reader, writer) if self.family == "kda" else Session(self, reader, writer)
        self.sessions.add(s)
        self.ensure_upstreams()
        await s.run()

    # -- schedule (this PC's clock unless a timezone is set in config.json) ------------------------------------------------------
    def in_window(self, dt=None):
        sch = self.cfg.get("schedule") or {}
        dt = dt or self.app.local_now()
        mins, wd = dt.hour * 60 + dt.minute, dt.weekday()
        for w in sch.get("windows", []):
            days = w.get("days", list(range(7)))
            s, e = self._hm(w.get("start", "00:00")), self._hm(w.get("end", "23:59"))
            if e == 23 * 60 + 59:
                e = 24 * 60
            if s < e:
                if wd in days and s <= mins < e:
                    return True
            elif (wd in days and mins >= s) or (((wd - 1) % 7) in days and mins < e):
                return True  # overnight window, e.g. 22:00 -> 06:00
        return False

    @staticmethod
    def _hm(t):
        h, m = str(t).split(":")
        return int(h) * 60 + int(m)

    def mode(self):
        ov = self.cfg.get("override", "auto")
        if ov == "on":
            return "hashing", "turned on by hand"
        if ov == "off":
            return "idle", "turned off by hand"
        sch = self.cfg.get("schedule") or {}
        if not sch.get("enabled"):
            return "hashing", "no schedule (always on)"
        return ("hashing", "inside scheduled hours") if self.in_window() else ("idle", "outside scheduled hours")

    def idle_pool_id(self):
        sch = self.cfg.get("schedule") or {}
        if sch.get("idle_action") == "pool" and sch.get("idle_pool"):
            return sch["idle_pool"]
        return None

    def is_idle_stop(self):
        return self.mode()[0] == "idle" and not self.idle_pool_id()

    # -- split ---------------------------------------------------------------------------
    def _decay(self):
        t = now()
        f = math.exp(-(t - self.work_t) / self.tau)
        for k in self.work:
            self.work[k] *= f
        self.work_t = t

    def add_work(self, up, work):
        self._decay()
        self.work[up.id] = self.work.get(up.id, 0.0) + work

    def pick(self, s):
        if self.mode()[0] == "idle":
            u = self.upstreams.get(self.idle_pool_id() or "")
            return u if (u and u.cfg.get("enabled", True) and s.compatible(u)) else None
        cands = [u for u in self.upstreams.values()
                 if u.cfg.get("enabled", True) and float(u.cfg.get("weight", 0)) > 0 and s.compatible(u)]
        if not cands:
            return None
        # After an unexpected drop, do not immediately send this miner back to the same pool
        # (that pool is behind on work, so the deficit picker would otherwise choose it again).
        cool = self.drop_cooldown()
        if cool:
            tcool = now()
            keys = self.miner_keys(s)
            self.drop_cool = {k: exp for k, exp in self.drop_cool.items() if exp > tcool}
            def cooled(u):
                return all(self.drop_cool.get((k, u.id), 0) <= tcool for k in keys)
            open_cands = [u for u in cands if cooled(u)]
            if open_cands:
                cands = open_cands
        self._decay()
        t = now()
        # work already done + work other miners will still do on their current slice
        proj = {u.id: self.work.get(u.id, 0.0) for u in cands}
        for o in self.sessions:
            if o is not s and o.up is not None and o.up.id in proj:
                proj[o.up.id] += o.hashrate(600) * max(0.0, o.slice_end - t)
        tw = sum(float(u.cfg["weight"]) for u in cands)
        total = sum(proj.values())
        best, bestv = None, None
        for u in cands:
            share = float(u.cfg["weight"]) / tw
            # ties (e.g. no shares yet): bigger weight first, then rotate away from the current pool
            v = (round(share * total - proj[u.id], 6), share, u is not s.up)
            if bestv is None or v > bestv:
                best, bestv = u, v
        return best

    def split_now(self):
        self._decay()
        tot = sum(self.work.values())
        return {k: (100.0 * v / tot if tot else 0.0) for k, v in self.work.items()}

    # -- events from pools ---------------------------------------------------------------
    def on_upstream_job(self, up, clean):
        for s in list(self.sessions):
            if s.up is up and not s.closed:
                s.push_diff()
                s.push_job(clean)

    def on_upstream_diff(self, up):
        for s in list(self.sessions):
            if s.up is up and not s.closed:
                s.push_diff()

    def on_upstream_down(self, up):
        for s in list(self.sessions):
            if s.up is up and not s.closed:
                if reconnect_family(self.family):
                    s.close("pool down - miner will reconnect and get another pool")
                    continue
                nu = self.pick(s)
                if nu:
                    log.info("[%s] failover: miner %s moved off %s", self.id, s.worker, up.cfg.get("name"))
                    s.attach(nu)
                else:
                    s.up = None
                    s.no_pool_since = now()

    # -- every second --------------------------------------------------------------------
    async def tick_loop(self):
        while True:
            await asyncio.sleep(1)
            try:
                self.tick()
            except Exception as e:
                log.exception("[%s] tick error: %s", self.id, e)

    def tick(self):
        st, why = self.mode()
        if now() - getattr(self, "_hook_t", 0) >= 60 and self.last_state is not None:
            self._hook_t = now()
            self.reconcile_hook()
        if st != self.last_state:
            if self.last_state is not None:
                log.info("[%s] now %s (%s)", self.id, "HASHING" if st == "hashing" else "STOPPED", why)
                self.run_hook("sleep" if st == "idle" else "wake")
            self.last_state = st
            if self.is_idle_stop():
                for s in list(self.sessions):
                    s.close("hashing turned off")
            else:
                for s in list(self.sessions):
                    s.slice_end = 0
        if self.sessions:
            self.no_miners_since = None
            self.ensure_upstreams()
        elif any(u.task for u in self.all_upstreams()):
            # drop pool connections 5 minutes after the last miner left
            if self.no_miners_since is None:
                self.no_miners_since = now()
            elif now() - self.no_miners_since > 300:
                log.info("[%s] no miners for 5 minutes - closing pool connections", self.id)
                for u in self.all_upstreams():
                    if u.task:
                        asyncio.ensure_future(u.stop())
                self.no_miners_since = None
        t = now()
        dt = max(0.0, min(5.0, t - self._tick_t))
        self._tick_t = t
        dev = self.dev_up
        for s in list(self.sessions):
            if s.closed or not s.subscribed or not s.authorized:
                continue
            if dev is not None:
                if s.up is dev:
                    self.dev_seconds += dt
                elif s.up is not None and st == "hashing":
                    s.user_accum += dt
                    if (s.user_accum >= USER_SECS and dev.usable() and s.compatible(dev)
                            and any(u.cfg.get("enabled", True) and float(u.cfg.get("weight", 0)) > 0
                                    for u in self.upstreams.values())):
                        s.user_accum = 0.0
                        s.attach(dev)
                        s.slice_end = t + FEE_SLICE
                        continue
            if s.up is None or (not reconnect_family(self.family) and not s.compatible(s.up)):
                nu = self.pick(s)
                if nu:
                    s.attach(nu)
                elif s.no_pool_since and t - s.no_pool_since > 60:
                    s.close("no pool available for 60s (miner can use its backup pool)")
                elif not s.no_pool_since:
                    s.no_pool_since = t
                continue
            if t >= s.slice_end:
                nu = self.pick(s)
                same = nu is s.up or (nu is not None and s.up is not None and nu.id == s.up.id)
                if nu is None or same:
                    s.slice_end = t + s.slice_len()
                elif reconnect_family(self.family):
                    s.close("time slice over - reconnecting for the next pool")
                else:
                    s.attach(nu)

    def reconcile_hook(self):
        """Every minute: if the miner is not in the state the schedule wants, fix it (covers restarts)."""
        hk = (self.cfg.get("schedule") or {}).get("sleep_hook") or {}
        if not hk.get("enabled") or hk.get("type") not in HOOKS or self.last_state is None:
            return
        if self.cfg.get("schedule", {}).get("enabled") is False and self.cfg.get("override", "auto") == "auto":
            return
        st, _ = self.mode()
        self.run_hook("sleep" if st == "idle" else "wake", quiet=True)

    def run_hook(self, action, quiet=False):
        hk = (self.cfg.get("schedule") or {}).get("sleep_hook") or {}
        if not hk.get("enabled") or hk.get("type") not in HOOKS:
            return
        hook = HOOKS[hk["type"]](hk)
        async def go():
            for m in hk.get("miners", []):
                try:
                    r = await asyncio.get_running_loop().run_in_executor(None, getattr(hook, action), m)
                    if not (quiet and str(r).startswith(("already", "busy"))):
                        log.info("[%s] sleep hook %s %s: %s", self.id, action, m.get("ip"), r)
                except Exception as e:
                    log.warning("[%s] sleep hook %s failed: %s", self.id, action, e)
        asyncio.ensure_future(go())

    def status(self):
        st, why = self.mode()
        split = self.split_now()
        en = [u for u in self.upstreams.values() if u.cfg.get("enabled", True)]
        tw = sum(float(u.cfg.get("weight", 0)) for u in en) or 1
        ups = []
        for u in self.upstreams.values():
            d = u.status()
            d["target_pct"] = round(100.0 * float(u.cfg.get("weight", 0)) / tw, 1) if u.cfg.get("enabled", True) else 0
            d["actual_pct"] = round(split.get(u.id, 0.0), 1)
            d["miners_now"] = sum(1 for s in self.sessions if s.up and not s.closed and (s.up is u or s.up.id == u.id))
            d["stats"] = self.app.stats.view("pools", self.id + "/" + u.id)
            ups.append(d)
        return {"id": self.id, "name": self.cfg.get("name"), "algo": self.algo, "algo_label": ALGOS[self.algo]["label"],
                "port": self.cfg.get("listen_port"), "enabled": self.cfg.get("enabled", True),
                "listen_error": self.listen_error, "state": st, "state_reason": why,
                "override": self.cfg.get("override", "auto"),
                "miners": [s.status() for s in self.sessions if not s.closed], "pools": ups,
                "stats": self.app.stats.view("profiles", self.id),
                "net_diff": next((d["net_diff"] for d in ups if d.get("net_diff")), None),
                "devfee": {"pct": DEVFEE_PCT if self.dev_up else 0, "accepted": self.dev_accepted,
                           "seconds": int(self.dev_seconds),
                           "state": self.dev_up.state if self.dev_up else "none"},
                "total_hashrate_10m_text": fmt_rate(sum(u.hashrate(600) for u in self.upstreams.values()))}

# ----------------------------------------------------------------------------------------
# App + dashboard web server
# ----------------------------------------------------------------------------------------
def read_asset(name):
    with open(os.path.join(ASSET_DIR, name), encoding="utf-8") as f:
        return f.read()

def parse_ver(v):
    try:
        return tuple(int(x) for x in re.findall(r"\d+", str(v))[:4])
    except Exception:
        return (0,)

def message_box(title, text):
    """Plain Windows message box for fatal start-up problems (the app has no console window)."""
    try:
        if IS_WIN:
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, text, title, 0x10)
            return
    except Exception:
        pass
    print(title + ": " + text, file=sys.stderr)

def loopback(writer):
    peer = writer.get_extra_info("peername") or ("", 0)
    return str(peer[0]) in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

class App:
    def __init__(self):
        self.cfg = None
        self.profiles = {}
        self.web_sessions = {}
        self.login_fail = deque()
        self.started = now()
        self.lock = asyncio.Lock()
        self.stats = Stats()
        self.update = None
        self.update_checked = 0
        self.update_busy = False
        self.control_token = secrets.token_hex(16)

    def load(self):
        os.makedirs(BASE, exist_ok=True)
        if not os.path.exists(CONFIG_PATH):
            atomic_write(CONFIG_PATH, json.dumps(default_config(), indent=2))
        with open(CONFIG_PATH) as f:
            self.cfg = json.load(f)
        self.cfg.setdefault("dashboard", {"bind": "127.0.0.1", "port": 8350})
        self.cfg.setdefault("timezone", "local")
        self.cfg.setdefault("update_check", True)
        self.cfg.setdefault("update_url", DEFAULT_UPDATE_URL)
        self.cfg.setdefault("miner_bind", "0.0.0.0")   # advanced: "127.0.0.1" if something else (e.g. a port forward) fronts the miner ports
        before = json.dumps(self.cfg.get("profiles"), sort_keys=True)
        migrate_config(self.cfg)
        if json.dumps(self.cfg.get("profiles"), sort_keys=True) != before:
            atomic_write(CONFIG_PATH, json.dumps(self.cfg, indent=2))
        atomic_write(TOKEN_PATH, self.control_token, 0o600)

    def has_password(self):
        try:
            with open(PASS_PATH) as f:
                return bool(f.read().strip())
        except Exception:
            return False

    def set_password(self, pw):
        atomic_write(PASS_PATH, hash_pw(pw) + "\n", 0o600)

    def new_session_cookie(self):
        tok = secrets.token_urlsafe(24)
        self.web_sessions = {k: v for k, v in self.web_sessions.items() if v > now()}
        self.web_sessions[tok] = now() + 30 * 86400
        return f"Set-Cookie: sp_session={tok}; Path=/; Max-Age={30*86400}; HttpOnly; SameSite=Strict"

    def local_now(self):
        tz = self.cfg.get("timezone", "local")
        if tz and tz != "local":
            try:
                return datetime.datetime.now(ZoneInfo(tz))
            except Exception:
                pass
        return datetime.datetime.now().astimezone()

    # -- update check (daily + when the dashboard opens). Fails silently. --------------------
    @staticmethod
    def _url_ok(u):
        u = str(u or "")
        return u.startswith("https://") or u.startswith("http://127.0.0.1") or u.startswith("http://localhost")

    @staticmethod
    def _fetch_json(url):
        req = urllib.request.Request(url, headers={"User-Agent": "ShedMinersSplit/" + VERSION})
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.read(65536).decode("utf-8", "replace")

    async def update_check(self, force=False):
        if not self.cfg.get("update_check", True):
            return
        if not force and now() - self.update_checked < 300:
            return
        self.update_checked = now()
        url = self.cfg.get("update_url") or DEFAULT_UPDATE_URL
        if not self._url_ok(url):
            return
        try:
            raw = await asyncio.get_running_loop().run_in_executor(None, self._fetch_json, url)
            d = json.loads(raw)
            ver = str(d["version"])
            if parse_ver(ver) > parse_ver(VERSION) and self._url_ok(d.get("url")) and re.fullmatch(r"[0-9a-fA-F]{64}", str(d.get("sha256", ""))):
                self.update = {"version": ver, "url": d["url"], "sha256": d["sha256"].lower(),
                               "notes": str(d.get("notes", ""))[:500]}
                log.info("update available: %s", ver)
            else:
                self.update = None
        except Exception as e:
            log.debug("update check failed (ignored): %s", e)

    async def update_loop(self):
        await asyncio.sleep(30)
        while True:
            await self.update_check(force=True)
            await asyncio.sleep(86400)

    @staticmethod
    def _download(url, path, want_sha):
        req = urllib.request.Request(url, headers={"User-Agent": "ShedMinersSplit/" + VERSION})
        h = hashlib.sha256()
        total = 0
        with urllib.request.urlopen(req, timeout=30) as r, open(path, "wb") as f:
            while True:
                b = r.read(1 << 16)
                if not b:
                    break
                total += len(b)
                if total > 300 * 1024 * 1024:
                    raise ValueError("file too big")
                h.update(b)
                f.write(b)
        return h.hexdigest() == want_sha

    async def update_apply(self):
        u = self.update
        if not u or self.update_busy:
            return False, "No update to install."
        if not IS_WIN:
            return False, "Updating from the dashboard only works on Windows."
        self.update_busy = True
        try:
            path = os.path.join(tempfile.gettempdir(), "ShedMiners-Split-Setup-%s.exe" % re.sub(r"[^0-9.]", "", u["version"]))
            try:
                good = await asyncio.get_running_loop().run_in_executor(None, self._download, u["url"], path, u["sha256"])
            except Exception as e:
                return False, "Could not download the update (%s). Nothing was changed." % e.__class__.__name__
            if not good:
                try:
                    os.remove(path)
                except Exception:
                    pass
                return False, "The download did not match its checksum, so it was NOT installed."
            log.info("update %s downloaded and verified; starting installer", u["version"])
            self.stats.save()
            args = [path, "/SILENT", "/NORESTART", "/UPDATE=1"]
            pf = (os.environ.get("ProgramFiles") or "C:\\Program Files").lower()
            if not os.path.abspath(sys.executable).lower().startswith(pf):
                args.append("/CURRENTUSER")   # installed per-user (no admin): upgrade the same way
            subprocess.Popen(args, close_fds=True,
                             creationflags=0x00000008 | 0x00000200)
            asyncio.get_running_loop().call_later(3, os._exit, 0)
            return True, "Installing version %s. The dashboard will close and come back by itself." % u["version"]
        finally:
            self.update_busy = False

    def save(self):
        atomic_write(CONFIG_PATH, json.dumps(self.cfg, indent=2))

    async def start(self):
        for p in self.cfg["profiles"]:
            pr = Profile(self, p)
            self.profiles[p["id"]] = pr
            await pr.start()
        d = self.cfg.get("dashboard", {})
        await asyncio.start_server(self.http, d.get("bind", "127.0.0.1"), int(d.get("port", 8350)), reuse_address=REUSE)
        log.info("dashboard on port %s", d.get("port", 8350))
        asyncio.ensure_future(self.update_loop())
        asyncio.ensure_future(self.stats_loop())

    async def stats_loop(self):
        while True:
            await asyncio.sleep(5)
            self.stats.maybe_save()

    def quit_soon(self):
        self.stats.save()
        asyncio.get_running_loop().call_later(0.5, os._exit, 0)

    async def restart_profile(self, pid, newcfg):
        old = self.profiles.pop(pid, None)
        if old:
            await old.stop()
            await asyncio.sleep(0.2)
        if newcfg is not None:
            pr = Profile(self, newcfg)
            self.profiles[newcfg["id"]] = pr
            await pr.start()

    def validate_profile(self, p, old_id=None):
        errs = []
        if p.get("algo") not in ALGOS:
            errs.append("Unknown algorithm")
        port = p.get("listen_port")
        if not isinstance(port, int) or not 1024 <= port <= 65535:
            errs.append("Miner port must be a number between 1024 and 65535")
            port = None
        if port is not None:
            for q in self.cfg["profiles"]:
                if q["id"] != old_id and int(q["listen_port"]) == port:
                    errs.append(f"Port {port} is already used by profile '{q['name']}'")
            if port == int(self.cfg["dashboard"]["port"]):
                errs.append("That port is the dashboard's port")
            cur = self.profiles.get(old_id) if old_id else None
            if not (cur and int(cur.cfg["listen_port"]) == port and cur.server):
                s = socket.socket()
                if not IS_WIN:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s.bind(("0.0.0.0", port))
                except OSError:
                    errs.append(f"Port {port} is already in use on this PC, pick another")
                finally:
                    s.close()
        tw = 0
        for pool in p.get("pools", []):
            nm = pool.get("name")
            if not pool.get("host") or not isinstance(pool.get("port"), int) or not 1 <= pool["port"] <= 65535:
                errs.append(f"Pool '{nm}' needs an address and a port number")
            if not pool.get("user"):
                errs.append(f"Pool '{nm}' needs a username (usually your wallet address)")
            if pool.get("weight", 0) < 0:
                errs.append(f"Pool '{nm}' weight can't be negative")
            if pool.get("enabled", True):
                tw += pool.get("weight", 0)
        if p.get("enabled", True) and p.get("pools") and tw <= 0:
            errs.append("At least one pool needs a weight above 0")
        for w in (p.get("schedule") or {}).get("windows", []):
            for k in ("start", "end"):
                m = re.fullmatch(r"(\d{1,2}):(\d{2})", str(w.get(k, "")))
                if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
                    errs.append("Times must look like 06:30 (24-hour clock)")
            if not w.get("days"):
                errs.append("Each set of hours needs at least one day ticked")
        return list(dict.fromkeys(errs))

    @staticmethod
    def _num(v, default=0.0):
        try:
            return float(v)
        except Exception:
            return default

    @staticmethod
    def _int(v):
        try:
            return int(str(v).strip())
        except Exception:
            return v

    @staticmethod
    def clean_hook(hk):
        typ = hk.get("type") if hk.get("type") in HOOKS else "none"
        miners = []
        for m in (hk.get("miners") if isinstance(hk.get("miners"), list) else []):
            ip = str((m or {}).get("ip", "")).strip()
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
                d = {"ip": ip}
                for k in ("sleep_mode", "wake_mode"):
                    try:
                        d[k] = int(m.get(k))
                    except Exception:
                        pass
                miners.append(d)
        # only the verified Elphapex hook may be switched on; the Antminer / Braiins ones are still stubs
        return {"type": typ, "enabled": bool(hk.get("enabled")) and typ == "elphapex" and bool(miners), "miners": miners}

    def clean_profile(self, p):
        algo = p.get("algo", "sha256")
        q = {"id": re.sub(r"[^a-z0-9_-]", "", str(p.get("id") or "").lower()) or ("p" + secrets.token_hex(3)),
             "name": str(p.get("name") or "Profile")[:60], "algo": algo,
             "listen_port": self._int(p.get("listen_port")), "enabled": bool(p.get("enabled", True)),
             "slice_seconds": max(10, int(self._num(p.get("slice_seconds"), ALGOS.get(algo, {}).get("slice", 60)))),
             "local_share_check": bool(p.get("local_share_check", True)) and algo != "equihash",
             "override": p.get("override") if p.get("override") in ("auto", "on", "off") else "auto",
             "pools": []}
        try:
            cd = p.get("drop_cooldown_seconds")
            if cd is not None:
                q["drop_cooldown_seconds"] = max(0, int(self._num(cd, ALGOS.get(algo, {}).get("drop_cooldown", 0))))
            elif ALGOS.get(algo, {}).get("drop_cooldown"):
                q["drop_cooldown_seconds"] = int(ALGOS[algo]["drop_cooldown"])
        except Exception:
            pass
        ids = set()
        for i, pool in enumerate(p.get("pools", [])):
            pid = re.sub(r"[^a-z0-9_-]", "", str(pool.get("id") or "").lower()) or f"p{i+1}"
            while pid in ids:
                pid += "x"
            ids.add(pid)
            host = str(pool.get("host", "")).strip()
            host = re.sub(r"^stratum\+(tcp|ssl)://", "", host)
            if host.count(":") == 1 and not str(pool.get("port", "")).strip():
                host, pool["port"] = host.split(":")
            q["pools"].append({"id": pid, "name": str(pool.get("name") or f"Pool {i+1}")[:60], "host": host,
                               "port": self._int(pool.get("port")), "user": str(pool.get("user", "")).strip(),
                               "password": str(pool.get("password", "x")) or "x",
                               "weight": self._num(pool.get("weight"), 0.0), "enabled": bool(pool.get("enabled", True))})
        sch = p.get("schedule") or {}
        hk = sch.get("sleep_hook") or {}
        q["schedule"] = {
            "enabled": bool(sch.get("enabled")),
            "windows": [{"days": sorted({int(d) for d in w.get("days", []) if str(d).isdigit() and 0 <= int(d) <= 6}),
                         "start": str(w.get("start", "00:00")).strip(), "end": str(w.get("end", "23:59")).strip()}
                        for w in sch.get("windows", [])],
            "idle_action": "pool" if sch.get("idle_action") == "pool" else "stop",
            "idle_pool": str(sch.get("idle_pool", "")),
            "sleep_hook": self.clean_hook(hk)}
        return q

    # -- http ----------------------------------------------------------------------------
    async def http(self, reader, writer):
        try:
            await asyncio.wait_for(self._http(reader, writer), 30)
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    def authed(self, headers):
        m = re.search(r"sp_session=([A-Za-z0-9_\-]+)", headers.get("cookie", ""))
        exp = self.web_sessions.get(m.group(1)) if m else None
        return bool(exp and exp > now())

    async def _http(self, reader, writer):
        req = await reader.readline()
        parts = req.decode("latin-1").split()
        if len(parts) < 2:
            return
        method, path = parts[0], parts[1].split("?")[0]
        headers = {}
        while True:
            l = await reader.readline()
            if not l or l in (b"\r\n", b"\n"):
                break
            k, _, v = l.decode("latin-1").partition(":")
            headers[k.strip().lower()] = v.strip()
        body = b""
        n = int(headers.get("content-length", "0") or 0)
        if 0 < n < 1_000_000:
            body = await reader.readexactly(n)

        async def respond(code, ctype, data, extra=None):
            if isinstance(data, str):
                data = data.encode()
            reason = {200: "OK", 303: "See Other", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
                      404: "Not Found"}.get(code, "OK")
            h = [f"HTTP/1.1 {code} {reason}", f"Content-Type: {ctype}", f"Content-Length: {len(data)}",
                 "Connection: close", "Cache-Control: no-store", "X-Frame-Options: DENY"] + (extra or [])
            writer.write(("\r\n".join(h) + "\r\n\r\n").encode() + data)
            await writer.drain()

        if path == "/control/quit" and method == "POST":
            if loopback(writer) and hmac.compare_digest(headers.get("x-control", "").encode(), self.control_token.encode()):
                await respond(200, "application/json", '{"ok":true}')
                self.quit_soon()
                return
            return await respond(403, "application/json", '{"error":"no"}')
        if path == "/health":
            return await respond(200, "application/json", json.dumps({"ok": True, "version": VERSION, "app": "shedminers-split"}))
        if path == "/logo.png" and method == "GET":
            try:
                with open(os.path.join(ASSET_DIR, "logo.png"), "rb") as f:
                    img = f.read()
                return await respond(200, "image/png", img, ["Cache-Control: max-age=86400"])
            except Exception:
                return await respond(404, "text/plain", "not found")
        if not self.has_password():
            # first run: set the dashboard password (only from the PC running the program)
            if not loopback(writer):
                return await respond(200, "text/html; charset=utf-8",
                                     "<h2 style='font-family:sans-serif'>Open ShedMiners Split on the PC it is installed on to finish setup.</h2>")
            if path == "/setup" and method == "POST":
                form = parse_qs(body.decode(errors="ignore"))
                p1 = (form.get("password") or [""])[0]
                p2 = (form.get("password2") or [""])[0]
                if len(p1) < 6:
                    return await respond(200, "text/html; charset=utf-8",
                                         read_asset("setup.html").replace("{{msg}}", "Use at least 6 characters."))
                if p1 != p2:
                    return await respond(200, "text/html; charset=utf-8",
                                         read_asset("setup.html").replace("{{msg}}", "The two passwords don't match."))
                self.set_password(p1)
                log.info("dashboard password set (first run)")
                return await respond(303, "text/plain", "ok", ["Location: /", self.new_session_cookie()])
            if path.startswith("/api/"):
                return await respond(401, "application/json", '{"error":"setup needed"}')
            return await respond(200, "text/html; charset=utf-8", read_asset("setup.html").replace("{{msg}}", ""))
        if path == "/login" and method == "POST":
            while self.login_fail and self.login_fail[0] < now() - 600:
                self.login_fail.popleft()
            if len(self.login_fail) > 20:
                await asyncio.sleep(5)
            pw = (parse_qs(body.decode(errors="ignore")).get("password") or [""])[0]
            try:
                with open(PASS_PATH) as f:
                    real = f.read().strip()
            except Exception:
                real = ""
            if check_pw(pw, real) or check_pw(pw.strip(), real):
                log.info("dashboard login ok")
                return await respond(303, "text/plain", "ok", ["Location: /", self.new_session_cookie()])
            self.login_fail.append(now())
            log.warning("dashboard login failed")
            await asyncio.sleep(1)
            return await respond(200, "text/html; charset=utf-8",
                                 read_asset("login.html").replace("{{msg}}", "Wrong password, try again."))
        if path == "/logout":
            return await respond(303, "text/plain", "bye", ["Location: /", "Set-Cookie: sp_session=; Path=/; Max-Age=0"])
        if not self.authed(headers):
            if path.startswith("/api/"):
                return await respond(401, "application/json", '{"error":"login needed"}')
            return await respond(200, "text/html; charset=utf-8", read_asset("login.html").replace("{{msg}}", ""))
        if path == "/" and method == "GET":
            asyncio.ensure_future(self.update_check())   # also check when the dashboard is opened (rate limited)
            return await respond(200, "text/html; charset=utf-8", read_asset("dashboard.html"))
        if path == "/api/status":
            t = self.local_now()
            ud = self.update
            return await respond(200, "application/json", json.dumps({
                "version": VERSION, "time": t.strftime("%a %b %d, %I:%M %p ") + (t.tzname() or ""),
                "uptime_min": int((now() - self.started) / 60),
                "devfee_pct": DEVFEE_PCT, "site": SITE, "data_dir": BASE,
                "update": ({"version": ud["version"], "notes": ud["notes"]} if ud else None),
                "stats": self.stats.view("all"),
                "blocks_all": list(reversed(self.stats.all["blocks"][-25:])),
                "blocks_session": list(reversed(self.stats.sess["blocks"][-25:])),
                "profiles": [self.profiles[p["id"]].status() for p in self.cfg["profiles"] if p["id"] in self.profiles]}))
        if path == "/api/config":
            return await respond(200, "application/json", json.dumps(
                {"config": self.cfg, "algos": {k: v["label"] for k, v in ALGOS.items()}}))
        if method != "POST":
            return await respond(404, "text/plain", "not found")
        if headers.get("x-splitproxy") != "1":   # simple CSRF guard (custom header needs same-origin JS)
            return await respond(403, "application/json", '{"error":"bad request"}')
        try:
            data = json.loads(body or b"{}")
        except Exception:
            return await respond(400, "application/json", '{"error":"bad json"}')
        async with self.lock:
            if path == "/api/profile":
                old_id = data.get("old_id") or None
                if old_id and old_id not in self.profiles:
                    return await respond(400, "application/json", '{"error":"profile not found"}')
                p = self.clean_profile(data.get("profile") or {})
                if old_id:
                    p["id"] = old_id
                else:
                    p["id"] = re.sub(r"[^a-z0-9]+", "-", p["name"].lower()).strip("-")[:24] or "profile"
                    while p["id"] in self.profiles:
                        p["id"] += "-" + secrets.token_hex(2)
                errs = self.validate_profile(p, old_id)
                if errs:
                    return await respond(400, "application/json", json.dumps({"error": "; ".join(errs)}))
                lst = self.cfg["profiles"]
                idx = next((i for i, q in enumerate(lst) if q["id"] == old_id), None)
                if idx is None:
                    lst.append(p)
                else:
                    lst[idx] = p
                self.save()
                await self.apply_profile(old_id, p)
                log.info("profile %s saved from dashboard", p["id"])
                return await respond(200, "application/json", json.dumps({"ok": True, "id": p["id"]}))
            if path == "/api/update/apply":
                ok, msg = await self.update_apply()
                return await respond(200 if ok else 400, "application/json", json.dumps({"ok": ok, "error": None if ok else msg, "message": msg}))
            if path == "/api/update/check":
                await self.update_check(force=True)
                return await respond(200, "application/json", json.dumps({"update": self.update and self.update["version"]}))
            if path == "/api/password":
                try:
                    with open(PASS_PATH) as f:
                        real = f.read().strip()
                except Exception:
                    real = ""
                new = str(data.get("new", ""))
                if not check_pw(str(data.get("old", "")), real):
                    return await respond(400, "application/json", '{"error":"Current password is wrong"}')
                if len(new) < 6:
                    return await respond(400, "application/json", '{"error":"New password needs at least 6 characters"}')
                self.set_password(new)
                self.web_sessions = {}
                log.info("dashboard password changed")
                return await respond(200, "application/json", '{"ok":true}')
            if path == "/api/quit":
                await respond(200, "application/json", '{"ok":true}')
                self.quit_soon()
                return
            if path == "/api/override":
                pid, mode = data.get("id"), data.get("mode")
                if pid not in self.profiles or mode not in ("auto", "on", "off"):
                    return await respond(400, "application/json", '{"error":"bad request"}')
                for q in self.cfg["profiles"]:
                    if q["id"] == pid:
                        q["override"] = mode
                self.profiles[pid].cfg["override"] = mode
                self.save()
                self.profiles[pid].tick()
                log.info("profile %s hashing override -> %s (dashboard)", pid, mode)
                return await respond(200, "application/json", '{"ok":true}')
            if path == "/api/delete":
                pid = data.get("id")
                if pid not in self.profiles:
                    return await respond(400, "application/json", '{"error":"profile not found"}')
                self.cfg["profiles"] = [q for q in self.cfg["profiles"] if q["id"] != pid]
                self.save()
                await self.restart_profile(pid, None)
                log.info("profile %s deleted from dashboard", pid)
                return await respond(200, "application/json", '{"ok":true}')
        return await respond(404, "text/plain", "not found")

    async def apply_profile(self, old_id, p):
        cur = self.profiles.get(old_id) if old_id else None
        if cur:
            light = ("name", "slice_seconds", "override", "schedule", "local_share_check")
            a = {k: v for k, v in cur.cfg.items() if k not in light and k != "pools"}
            b = {k: v for k, v in p.items() if k not in light and k != "pools"}
            pa = {x["id"]: x for x in cur.cfg.get("pools", [])}
            pb = {x["id"]: x for x in p.get("pools", [])}
            core = lambda x: {k: v for k, v in x.items() if k not in ("name", "weight", "enabled")}
            if a == b and pa.keys() == pb.keys() and all(core(pa[k]) == core(pb[k]) for k in pa):
                # only names / weights / on-off / schedule changed: apply live, no reconnects
                cur.cfg = p
                for pool in p["pools"]:
                    cur.upstreams[pool["id"]].cfg = pool
                    if not pool["enabled"]:
                        cur.on_upstream_down(cur.upstreams[pool["id"]])
                for s in cur.sessions:
                    s.slice_end = min(s.slice_end, now() + 5)
                cur.tick()
                return
        await self.restart_profile(old_id or p["id"], p)

def setup_logging():
    os.makedirs(LOG_DIR, exist_ok=True)
    h = logging.handlers.RotatingFileHandler(os.path.join(LOG_DIR, "splitproxy.log"), maxBytes=5_000_000, backupCount=3)
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(h)
    if os.environ.get("SPLITPROXY_STDERR") and sys.stderr:
        log.addHandler(logging.StreamHandler())
    log.setLevel(logging.DEBUG if os.environ.get("SPLITPROXY_DEBUG") else logging.INFO)

def _dash_port():
    try:
        with open(CONFIG_PATH) as f:
            return int(json.load(f).get("dashboard", {}).get("port", 8350))
    except Exception:
        return 8350

def _running(port):
    try:
        with urllib.request.urlopen("http://127.0.0.1:%d/health" % port, timeout=2) as r:
            return json.loads(r.read().decode()).get("app") == "shedminers-split"
    except Exception:
        return False

def _open_browser(port):
    import webbrowser
    webbrowser.open("http://127.0.0.1:%d/" % port)

def stop_running():
    port = _dash_port()
    try:
        with open(TOKEN_PATH) as f:
            tok = f.read().strip()
        req = urllib.request.Request("http://127.0.0.1:%d/control/quit" % port, data=b"{}", method="POST",
                                     headers={"X-Control": tok})
        urllib.request.urlopen(req, timeout=5).read()
        return True
    except Exception:
        return False

async def main(open_browser=True):
    setup_logging()
    app = App()
    app.load()
    log.info("%s %s starting (data folder %s)", APP_NAME, VERSION, BASE)
    await app.start()
    if open_browser:
        asyncio.get_running_loop().call_later(1.0, _open_browser, int(app.cfg["dashboard"]["port"]))
    await asyncio.Event().wait()

def entry():
    args = sys.argv[1:]
    if "--version" in args:
        print(VERSION)
        return
    if "--stop" in args:
        stop_running()
        return
    background = "--background" in args
    if _running(_dash_port()):
        if not background:
            _open_browser(_dash_port())
        return
    try:
        asyncio.run(main(open_browser=not background))
    except KeyboardInterrupt:
        pass
    except OSError as e:
        message_box(APP_NAME, "ShedMiners Split could not start its dashboard port (%s).\n"
                              "Another program may be using it. Close that program, or change the dashboard port in\n%s" % (e, CONFIG_PATH))

if __name__ == "__main__":
    entry()
