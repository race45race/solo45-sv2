#!/usr/bin/env python3
"""The block message, extranonce lengths and version rolling mask settings, with real blocks on the private regtest chain
(start it first: bash tools/regtest.sh start).

For each setting: miners on Stratum V1 and on both kinds of Stratum V2 channel find blocks the node accepts, with the
message and the extranonce where they belong. Who is disconnected by a change and who isn't, work sent out before a
change still counts, bad values and a node that refuses or can't answer change nothing, a change during an empty block's
hold, a restart, backup/restore, and no two miners with the same extranonce1. All of it twice: with a plain block version
and while the node signals soft forks in bits a miner may otherwise roll (a miner keeps the ones outside its own mask).
  python3 tools/test_wire.py
"""
import http.server, json, os, socket, sys, threading, time, urllib.error, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.argv = sys.argv[:1]
import test_miner as tm  # noqa: E402
import test_sv2_blocks as b  # noqa: E402

b.DATA = os.path.join(b.HOME, "solo45-test/core-wire")
b.LOG = os.path.join(b.DATA, "pool.log")
check, height, wait_for, log = b.check, b.height, b.wait_for, b.log
DEFAULTS = {"coinbase_tag": "Solo45", "en1_size": 4, "en2_size": 8, "version_mask": "1fffe000"}
tm.HOST, tm.PORT = "127.0.0.1", b.V1


def req(path, data=None):
    r = urllib.request.Request(f"http://127.0.0.1:{b.API}{path}", None if data is None else json.dumps(data).encode())
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:
            return resp.status, json.load(resp)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def wire():
    w = b.api()["pool"]["wire"]
    return {k: w[k] for k in DEFAULTS}


def save(**kw):
    code, r = req("/api/settings", kw)
    return code, r


def full_job():
    """Wait until the pool is past an empty block's hold and on the node's next height."""
    return wait_for(lambda: b.api()["pool"]["height"] == height() + 1 and not b.api()["pool"]["empty_job"], 20)


class V1:
    def __init__(self, name, mask="ffffffff"):
        self.name, self.c = name, tm.Client()
        self.conf = self.c.call("mining.configure", [["version-rolling"], {"version-rolling.mask": mask}])["result"]
        r = self.c.call("mining.subscribe", ["wire-test/1.0"])["result"]
        self.en1, self.en2_size = bytes.fromhex(r[1]), r[2]
        self.c.call("mining.authorize", [name, "x"])
        self.job = self.c.job or (self.c.wait_note("mining.notify", 5) and self.c.job)

    def next_job(self, above, timeout=20):
        end = time.time() + timeout
        while time.time() < end and not (self.c.job and tm.job_height(self.c.job) > above):
            self.c.wait_note("mining.notify", 1)
        self.job = self.c.job
        return self.job

    def block(self, job=None, en2=None, bits=0, clear=None):
        """Mine a block on this job: (the pool's reply, block hash, extranonce2). As BIP 310 has it, the miner changes only
        the bits of the mask it was given (clear = other bits to clear first) and otherwise keeps the job's version."""
        job = job or self.job
        en2 = en2 or os.urandom(self.en2_size)
        n = int(job[6], 16)
        network = (n & 0xFFFFFF) << (8 * ((n >> 24) - 3))
        target = min(network, int(tm.DIFF1 / self.c.diff))
        mask = int(self.conf.get("version-rolling.mask", "0"), 16) if clear is None else clear
        version, ntime = (int(job[5], 16) & ~mask) | bits, int(job[7], 16)
        self.version = version
        pre = tm.header_for(job, self.en1, en2, ntime, 0, version)[:76]
        def low(pre, x, target):
            return int.from_bytes(tm.sha256d(pre + x.to_bytes(4, "little")), "little") <= target
        # every second hash is a block here: with clear, take one that is only a block with the bits this miner cleared
        kept = int(job[5], 16) & ~int(self.conf.get("version-rolling.mask", "0"), 16) | bits
        other = tm.header_for(job, self.en1, en2, ntime, 0, kept)[:76] if clear is not None and kept != version else None
        nonce = next(x for x in range(1 << 32) if low(pre, x, target) and not (other and low(other, x, max(network, target))))
        r = tm.submit(self.c, job, en2, ntime, nonce, bits if self.conf.get("version-rolling") else None)
        return r, tm.sha256d(pre + nonce.to_bytes(4, "little"))[::-1].hex(), en2


def wrong(h, spk, tag, tail=None, version=None):
    """None if block h is in the chain, pays spk and carries the message (and extranonce `tail`); else what is wrong."""
    if not wait_for(lambda: b.cli("getblockheader", h), 15):
        return "the node doesn't have it"
    if b.good_block(h, spk):
        return b.good_block(h, spk)
    blk = b.block(h)
    script = bytes.fromhex(blk["tx"][0]["vin"][0]["coinbase"])
    if tag.encode() not in script:
        return f"no message in {script!r}"
    if not 2 <= len(script) <= 100:
        return f"script of {len(script)} bytes"
    if tail is not None and not script.endswith(bytes([len(tail)]) + tail):
        return f"extranonce {tail.hex()} not at the end of {script.hex()}"
    if version is not None and blk["version"] != version:
        return f"version {blk['version']:x}, not {version:x}"
    return None


def v1_block(name, spk, tag, sizes, bits=0, mask="ffffffff"):
    """A new Stratum V1 miner gets these sizes and finds a block; None if all is right."""
    full_job()
    m = V1(name, mask)
    if (len(m.en1), m.en2_size) != sizes:
        return f"sizes {len(m.en1)} + {m.en2_size}"
    r, h, en2 = m.block(bits=bits)
    m.c.s.close()
    return f"share refused: {r}" if r["result"] is not True else wrong(h, spk, tag, m.en1 + en2, m.version)


def v2_block(kind, name, spk, tag, extra=None):
    full_job()
    m = b.miner(kind, name, 1, extra=extra)
    m.wait()
    return wrong(m.hashes()[-1], spk, tag) if m.hashes() else m.out()[-300:]


def run(signal):
    b.signal_bits[0] = signal
    os.makedirs(b.DATA, exist_ok=True)
    for f in os.listdir(b.DATA):
        if not f.endswith(".old"):
            os.replace(os.path.join(b.DATA, f), os.path.join(b.DATA, f + ".old"))
    addr = open(os.path.join(b.HOME, "solo45-test/core-regtest/address.txt")).read().strip()
    spk = json.loads(b.cli("getaddressinfo", addr))["scriptPubKey"]
    for _ in range(4):
        b.cli("-rpcwallet=core-test", "sendtoaddress", addr, "0.01")
    pool = b.start(addr, b.PROXY_PORT)
    try:
        check("the pool starts", wait_for(pool.ready, 30))
        check("a new install has the defaults, and the API says what they are",
              wire() == DEFAULTS and b.api()["pool"]["wire"]["defaults"] == DEFAULTS, b.api()["pool"]["wire"])
        full_job()
        m = V1("signals")
        check(f"the job's version carries the node's signals ({signal:08x})", int(m.job[5], 16) & 0x1FFFE000 == signal, m.job[5])
        m.c.s.close()
        check("a block with the defaults on Stratum V1", (w := v1_block("default", spk, "Solo45", (4, 8), 0x2000)) is None, w)
        for kind in ("standard", "extended"):
            check(f"... and on a Stratum V2 {kind} channel", (w := v2_block(kind, f"default{kind}", spk, "Solo45")) is None, w)

        print("--- values that can't be used")
        full_job()
        m = V1("stays")
        for kw in ({"coinbase_tag": ""}, {"coinbase_tag": "x" * 66}, {"coinbase_tag": "caf\u00e9"}, {"coinbase_tag": 7}, {"en1_size": 1},
                   {"en1_size": 9}, {"en2_size": 1}, {"en2_size": "8"}, {"version_mask": "ffffffff"}, {"version_mask": "00002000"},
                   {"version_mask": ""}, {"en2_size": 3, "version_mask": "0"}, {"en1_size": 5, "template_refresh_s": 500}):
            code, r = save(**kw)
            check(f"refused with the reason: {str(kw)[:60]}", code == 400 and r.get("error") and wire() == DEFAULTS, (code, r))
        b.refuse["all_checks"] = True
        code, r = save(coinbase_tag="refused", en1_size=6)
        b.refuse["all_checks"] = False
        check("a setting the node refuses is not used", code == 400 and "bad-template-test" in r["error"] and wire() == DEFAULTS, (code, r))
        check("none of that disturbed the miner or its work", m.c.call("mining.extranonce.subscribe", [])["result"] is True
              and not any("refused" in bytes.fromhex(p[2]).decode("latin1") for k, p in m.c.notes if k == "mining.notify"))
        n = len(m.c.notes)
        code, r = save(en1_size=4, coinbase_tag=None)
        check("saving what is already in use changes nothing", code == 200 and wire() == DEFAULTS
              and not m.c.wait_note("mining.notify", 1) and "new work from now on" not in log(), (code, r, m.c.notes[n:]))

        print("--- a new message")
        full_job()
        parked = b.miner("extended", "parked", 0)
        wait_for(lambda: len(b.api()["workers"]) == 2, 10)
        m.next_job(height())
        old_job = m.job
        code, r = save(coinbase_tag=" /Mined by Solo45/ ")
        check("saved, with spaces around it gone", code == 200 and r["coinbase_tag"] == "/Mined by Solo45/" == wire()["coinbase_tag"], r)
        m.c.wait_note("mining.notify", 5)
        check("the Stratum V1 miner stays connected and gets new work with it at once",
              m.c.job[0] != old_job[0] and m.c.job[8] is True and b"/Mined by Solo45/" in bytes.fromhex(m.c.job[2]), m.c.job[:3])
        check("the Stratum V2 miner is disconnected (its channel holds the old message)", wait_for(lambda: parked.poll() is not None, 10))
        r, h, en2 = m.block(old_job)
        check("a block found on the work from before the change still counts", r["result"] is True and (
            w := wrong(h, spk, "Solo45", m.en1 + en2)) is None and b"Mined by" not in bytes.fromhex(b.block(h)["tx"][0]["vin"][0]["coinbase"]), r)
        check("a block with the new message on Stratum V1", (w := v1_block("msg", spk, "/Mined by Solo45/", (4, 8))) is None, w)
        for kind in ("standard", "extended"):
            check(f"... and on a Stratum V2 {kind} channel", (w := v2_block(kind, f"msg{kind}", spk, "/Mined by Solo45/")) is None, w)
        m.c.s.close()

        print("--- extranonce lengths, with the longest message")
        full_job()
        longest = "Solo45 " + "x" * 57 + "!"
        check("the longest message is taken", save(coinbase_tag=longest)[0] == 200 and len(longest) == 65)
        for sizes in ((2, 2), (2, 8), (8, 2), (3, 5), (8, 8)):
            full_job()
            m, parked = V1("before"), b.miner("extended", "parked2", 0)
            wait_for(lambda: len(b.api()["workers"]) == 2, 10)
            code, r = save(en1_size=sizes[0], en2_size=sizes[1])
            check(f"{sizes[0]} + {sizes[1]} bytes: saved; the Stratum V1 miner reconnects for it, the Stratum V2 miner stays",
                  code == 200 and m.c.closed_within(10) and parked.poll() is None, (code, r, parked.poll()))
            parked.terminate()
            check(f"{sizes[0]} + {sizes[1]} bytes: a Stratum V1 block", (w := v1_block("size", spk, longest, sizes, 0x4000)) is None, w)
            check("... the node's routine check passes too", wait_for(lambda: b.api()["pool"]["proposal"]["ok"], 10))
        for kind in ("standard", "extended"):
            check(f"a block on a Stratum V2 {kind} channel", (w := v2_block(kind, f"size{kind}", spk, longest)) is None, w)

        print("--- the same work is not sent twice on Stratum V2")
        full_job()
        save(coinbase_tag=None, en1_size=None, en2_size=None)
        check("a job update every second", req("/api/settings", {"template_refresh_s": 1})[0] == 200)
        full_job()
        m = V1("updates")
        v2 = {k: b.miner(k, f"same{k}", 0) for k in ("standard", "extended")}
        got = lambda: {k: p.out().count("new job ") for k, p in v2.items()}  # noqa: E731
        wait_for(lambda: len(b.api()["workers"]) == 3 and all(got().values()), 10)
        n, before = len(m.c.notes), got()
        updates = wait_for(lambda: m.c.wait_note("mining.notify", 1) and len(m.c.notes) >= n + 4, 15, 0)
        check("4 updates with nothing new: the Stratum V1 miner gets them, no Stratum V2 miner does", updates and got() == before, (before, got()))
        code, r = save(en1_size=3, en2_size=7)
        check("another extranonce length: the Stratum V1 miner reconnects, no new job on Stratum V2",
              code == 200 and m.c.closed_within(10) and got() == before and all(p.poll() is None for p in v2.values()), (code, before, got()))
        b.cli("-rpcwallet=core-test", "sendtoaddress", addr, "0.01")
        check("a new transaction reaches both kinds of channel", wait_for(lambda: all(got()[k] > before[k] for k in v2), 30), (before, got()))
        for k, p in v2.items():
            full_job()
            h0 = height()
            w = b.miner(k, f"held{k}", 2, 6)  # the second block comes seconds after the last job it was sent
            w.wait()
            check(f"blocks found on a job that was not sent again ({k})", len(w.hashes()) == 2 and wait_for(lambda: height() == h0 + 2, 10)
                  and all(wrong(h, spk, "Solo45") is None for h in w.hashes()) and "SubmitSharesError" not in w.out(), w.out()[-400:])
        before = got()
        check("... and every new block's work went out", all(p.poll() is None and before[k] >= 5 for k, p in v2.items()), before)
        for p in v2.values():
            p.terminate()
        req("/api/settings", {"template_refresh_s": None})
        save(coinbase_tag=longest)

        print("--- version rolling mask")
        full_job()
        code, r = save(coinbase_tag=None, en1_size=None, en2_size=None, version_mask="0x00006000")
        check("a smaller mask is saved; null sets the others back", code == 200 and wire() == dict(DEFAULTS, version_mask="00006000"), r)
        m = V1("narrow")
        check("a Stratum V1 miner may roll only those bits", m.conf == {"version-rolling": True, "version-rolling.mask": "00006000"}, m.conf)
        r, h, en2 = m.block(bits=0x6000)
        check("a block with them rolled", r["result"] is True and (w := wrong(h, spk, "Solo45", m.en1 + en2, m.version)) is None, r)
        for what, clear in (("the rest of the job's version", None), ("all of BIP 320's bits cleared first", 0x1FFFE000)):
            m.next_job(height() - (height() == tm.job_height(m.job) - 1))
            r, h, en2 = m.block(bits=0x8000, clear=clear)
            check(f"a block with other bits than it was given is still never refused ({what})", r["result"] is True and (
                w := wrong(h, spk, "Solo45", m.en1 + en2, m.version)) is None, r)
        for kind in ("standard", "extended"):
            check(f"a block on a Stratum V2 {kind} channel", (w := v2_block(kind, f"narrow{kind}", spk, "Solo45")) is None, w)
        full_job()
        m2, parked = V1("both"), b.miner("standard", "parked3", 0)
        wait_for(lambda: len(b.api()["workers"]) == 3, 10)
        code, r = save(version_mask="0")
        check("mask 0: saved, and every miner reconnects", code == 200 and r["version_mask"] == "00000000" and m2.c.closed_within(10)
              and wait_for(lambda: parked.poll() is not None, 10), (code, r))
        m = V1("fixed")
        check("a Stratum V1 miner is told: no version rolling", m.conf == {"version-rolling": False}, m.conf)
        check("a block without it on Stratum V1", (w := v1_block("fixed1", spk, "Solo45", (4, 8))) is None, w)
        for kind in ("standard", "extended"):
            check(f"... and on a Stratum V2 {kind} channel", (w := v2_block(kind, f"fixed{kind}", spk, "Solo45")) is None, w)
        check("the Stratum V2 miner is told too", "SetupConnectionSuccess version 2 flags 0x1" in open(os.path.join(b.DATA, "miner-fixedstandard.out")).read())
        s = b.miner("standard", "mustroll", 1, extra={"SOLO45_TEST_FLAGS": "4"})
        s.wait()
        check("one that must roll versions is refused, with the reason", "setup refused: unsupported-feature-flags flags 0x4" in s.out(), s.out()[-200:])

        print("--- a change during an empty block's hold, a restart, backup")
        full_job()
        check("the mask back to its default", save(version_mask=None)[0] == 200 and wire() == DEFAULTS)
        full_job()
        m = V1("hold")
        b.cli("-rpcwallet=core-test", "sendtoaddress", addr, "0.01")  # so the next full template isn't empty too
        h0 = height()
        r, h, _ = m.block()
        wait_for(lambda: b.api()["pool"]["height"] == h0 + 2 and b.api()["pool"]["empty_job"], 5, 0.02)
        held = b.api()["pool"]["empty_job"]
        code, r = save(coinbase_tag="during the hold")
        m.next_job(h0 + 1)
        first = m.job
        check("saved during the hold of an empty block", held and code == 200, (held, code, r))
        wait_for(lambda: m.c.wait_note("mining.notify", 1) and b"during the hold" in bytes.fromhex(m.c.job[2]), 10, 0)
        check("... the full template that follows carries it, and the miner stays connected",
              b"during the hold" in bytes.fromhex(m.c.job[2]) and m.c.job[4], (first[:3], m.c.job[:5]))
        full_job()
        check("several at once", save(coinbase_tag="saved", en1_size=5, en2_size=6, version_mask="1fffc000")[0] == 200)
        saved = {"coinbase_tag": "saved", "en1_size": 5, "en2_size": 6, "version_mask": "1fffc000"}
        backup = req("/api/export")[1]
        pool.terminate()
        pool.wait(30)
        pool = b.start(addr, b.PROXY_PORT)
        wait_for(pool.ready, 30)
        check("they are kept over a restart", wait_for(lambda: wire() == saved, 10), wire())
        check("a Stratum V1 block after it", (w := v1_block("restart", spk, "saved", (5, 6), 0x4000)) is None, w)
        full_job()
        save(**{k: None for k in DEFAULTS})
        check("back to the defaults", wire() == DEFAULTS and not set(DEFAULTS) & set(req("/api/export")[1]["settings"]))
        code, r = req("/api/restore", backup)
        check("a backup brings them back", code == 200 and wire() == saved and any("block message" in x for x in r.get("restored", r.get("done", []))), r)
        b.node_stop()
        code, r = save(coinbase_tag="node down")
        check("with the node down nothing is changed, and the reply says why", code == 503 and "nothing was changed" in r["error"] and wire() == saved, (code, r))
        b.node_start()
        check("the node's own check was OK all along", wait_for(lambda: b.api()["pool"]["proposal"]["ok"], 60)
              and "STRATUM V2 BLOCK PROPOSAL REJECTED" not in log() and log().count("PROPOSAL REJECTED") == 0)

        print("--- no two miners with the same extranonce1")
        full_job()
        save(en1_size=2)
        ms = [V1(f"many{i}") for i in range(60)]
        check("60 miners with 2-byte extranonces: all different", len({m.en1 for m in ms}) == 60)
        for m in ms:
            m.c.s.close()
    finally:
        for p in b.started:
            if p.poll() is None:
                p.terminate()
                p.wait(30)
        if b.cli("getblockcount") is None:
            b.node_start()


def main():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", b.PROXY_PORT), b.Proxy)
    srv.handle_error = lambda *a: None  # the node is stopped on purpose below: the pool just sees a closed connection
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    for signal in (0, 0x10812000):  # bits 28 (regtest's testdummy), 23, 16 and 13
        print(f"\n=== the node signals {signal:08x} in its block version")
        run(signal)
    print(f"\n{sum(b.results)}/{len(b.results)} checks passed")
    return 0 if all(b.results) else 1


if __name__ == "__main__":
    sys.exit(main())
