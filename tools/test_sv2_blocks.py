#!/usr/bin/env python3
"""Stratum V2 blocks when things go wrong, on the private regtest chain (start it first: bash tools/regtest.sh start).

Solo45SV2's own test miner opens a standard channel (header-only mining, like Braiins OS) and an extended one (it rolls
the coinbase itself, like AxeOS), over encrypted Stratum V2. On regtest every share is a block. Checked for each kind:
  - blocks on the empty job and on the full template are accepted, pay the payout address and carry the BIP 54 lock time;
  - the node checked a block built from the bytes that miner was sent (and the API says so);
  - a block found while the node is stopped reaches it once it is back; also when the pool is killed while sending it;
  - a block found too late (someone else's came first) still goes to the node: the node judges it, not the pool.
Then: the node refuses only the Stratum V2 form of a block (the pool must say so, with the V1 check still OK, and after
two in a row close the Stratum V2 port for a while, but not when V1's blocks are refused too), a client that must choose
its own transactions is turned away at once, the node refuses a found block (recorded with its reason), and a damaged key file (V1 keeps working, the file is left alone).
  python3 tools/test_sv2_blocks.py
"""
import http.server, json, os, signal, socket, subprocess, sys, threading, time, urllib.error, urllib.request

HOME = os.path.expanduser("~")
CORE = os.environ.get("CORE_BIN") or os.path.join(HOME, "solo45-sv2/target/release/solo45-sv2")
DATA = os.path.join(HOME, "solo45-test/sv2-blocks")
NODE_DIR = os.path.join(HOME, "solo45-test/regtest-node")
BIN = os.path.join(HOME, "solo45-test/bitcoin-32.1/bin")
CLI = [f"{BIN}/bitcoin-cli", "-regtest", f"-datadir={NODE_DIR}", "-rpcport=18543"]
NODE_PORT, PROXY_PORT, V1, API, SV2 = 18543, 18556, 3355, 3395, 34265
LOG = os.path.join(DATA, "pool.log")
results = []
started = []  # every pool process, so none is left running
refuse = {"sv2_check": False, "all_checks": False, "submit": False}
signal_bits = [None]  # version bits 13-28 (BIP 320's) of every template, as if soft forks were being signalled; None = the node's


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS  " if ok else "FAIL  ") + name + (f" ({detail})" if detail != "" and not ok else ""), flush=True)


def cli(*a):
    r = subprocess.run(CLI + list(a), capture_output=True, text=True, timeout=60)
    return r.stdout.strip() if not r.returncode else None


def height():
    return int(cli("getblockcount") or -1)


def wait_for(f, secs, gap=0.2):
    end = time.time() + secs
    while time.time() < end:
        try:
            v = f()
            if v:
                return v
        except Exception:
            pass
        time.sleep(gap)
    return None


def log():
    return open(LOG).read() if os.path.exists(LOG) else ""


def api():
    return json.load(urllib.request.urlopen(f"http://127.0.0.1:{API}/api", timeout=10))


def entries(h):
    p = os.path.join(DATA, "blocks_found.jsonl")
    return [e for e in map(json.loads, open(p)) if e["hash"] == h] if os.path.exists(p) else []


class Proxy(http.server.BaseHTTPRequestHandler):
    """Between the pool and the node: passes everything on, except what `refuse` says the node should turn down."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        req = json.loads(body)
        p = (req.get("params") or [{}])[0]
        data = p.get("data", "") if req.get("method") == "getblocktemplate" and isinstance(p, dict) else ""
        out = None
        if refuse["sv2_check"] and b"Sv2/".hex() in data[:700]:  # only Stratum V2 coinbases carry that tag
            out = "bad-sv2-form-test"
        if refuse["all_checks"] and data:
            out = "bad-template-test"
        if refuse["submit"] and req.get("method") == "submitblock":
            out = "bad-block-test"
        if out:
            status, out = 200, json.dumps({"result": out, "error": None, "id": req.get("id")}).encode()
        else:
            r = urllib.request.Request(f"http://127.0.0.1:{NODE_PORT}/", body,
                                       {"Authorization": self.headers["Authorization"], "Content-Type": "text/plain"})
            try:
                with urllib.request.urlopen(r, timeout=60) as resp:
                    status, out = resp.status, resp.read()
            except urllib.error.HTTPError as e:
                status, out = e.code, e.read()
            if signal_bits[0] is not None and req.get("method") == "getblocktemplate" and not data:
                d = json.loads(out)
                if isinstance(d.get("result"), dict) and "version" in d["result"]:
                    d["result"]["version"] = d["result"]["version"] & ~0x1FFFE000 | signal_bits[0]
                    out = json.dumps(d).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def port_open(port):
    try:
        socket.create_connection(("127.0.0.1", port), 3).close()
        return True
    except OSError:
        return False


def start(addr, rpc_port=NODE_PORT, empty=True, extra=None):
    env = dict(os.environ, SOLO45_STRATUM_PORT=str(V1), SOLO45_API_PORT=str(API), SOLO45_SV2_PORT=str(SV2),
               SOLO45_DATA_DIR=DATA, SOLO45_LOG_FILE=LOG, SOLO45_DEFAULT_ADDRESS=addr, SOLO45_START_DIFF="0.00001",
               SOLO45_MIN_DIFF="0.00001", SOLO45_MINER_READINGS="0", BITCOIN_RPC_URL=f"http://127.0.0.1:{rpc_port}/",
               BITCOIN_RPC_COOKIE=os.path.join(NODE_DIR, "regtest/.cookie"), BITCOIN_ZMQ_HASHBLOCK="tcp://127.0.0.1:28544")
    if empty:
        env.update(SOLO45_TEST_EMPTY_ANY_CHAIN="1", SOLO45_EMPTY_FIRST="true", SOLO45_EMPTY_HOLD_S="2")
    else:
        env.update(SOLO45_EMPTY_FIRST="false")
    env.update(extra or {})
    n = log().count(": stratum on :")
    p = subprocess.Popen([CORE, "serve"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    p.ready = lambda: log().count(": stratum on :") > n
    started.append(p)
    return p


def miner(kind, user, shares, pause=0, extra=None):
    pub = json.load(open(os.path.join(DATA, "sv2-authority.json")))["public"]
    out = os.path.join(DATA, f"miner-{user}.out")
    env = dict(os.environ, SOLO45_TEST_EXTENDED="1" if kind == "extended" else "0", **(extra or {}))
    p = subprocess.Popen(["timeout", "150", CORE, "sv2-miner", f"127.0.0.1:{SV2}", pub, user, str(shares), str(pause)],
                         env=env, stdout=open(out, "w"), stderr=subprocess.STDOUT)
    p.out = lambda: open(out).read()
    p.hashes = lambda: [l.split()[-1] for l in p.out().splitlines() if l.startswith("share ")]
    return p


def block(h):
    return json.loads(cli("getblock", h, "2"))


def good_block(h, spk):
    """None if this block is in the chain, pays spk and has a BIP 54 coinbase; else what is wrong."""
    b = block(h)
    cb = b["tx"][0]
    if b["confirmations"] < 1:
        return "not in the chain"
    if cb["vout"][0]["scriptPubKey"]["hex"] != spk:
        return "pays someone else"
    if cb["locktime"] != b["height"] - 1 or cb["vin"][0]["sequence"] != 0xFFFFFFFE:
        return f"lock time {cb['locktime']} sequence {cb['vin'][0]['sequence']:x}"
    return None


def node_stop():
    cli("stop")
    return wait_for(lambda: subprocess.run(["pgrep", "-f", f"bitcoind.*{NODE_DIR}"], capture_output=True).returncode, 40)


def node_start():
    subprocess.Popen([f"{BIN}/bitcoind", "-regtest", f"-datadir={NODE_DIR}", "-daemon"], stdout=subprocess.DEVNULL)
    wait_for(lambda: cli("getblockcount"), 60)
    cli("loadwallet", "core-test")  # a restarted node does not load it by itself


def kind_tests(kind, pool, addr, spk):
    print(f"--- {kind} channel")
    sent = [cli("-rpcwallet=core-test", "sendtoaddress", addr, "0.01") for _ in range(8)]
    check(f"{kind}: 8 test transactions wait at the node", all(sent) and wait_for(
        lambda: len(json.loads(cli("getblocktemplate", '{"rules": ["segwit"]}'))["transactions"]) >= 8, 30), sent)
    # 1. four blocks at full speed (mostly on empty jobs), then three with a pause (on full templates)
    h0 = height()
    a = miner(kind, f"fast{kind}", 4)
    a.wait()
    wait_for(lambda: height() >= h0 + 4 and api()["pool"]["height"] == height() + 1, 10)  # else b mines the same height again
    b = miner(kind, f"slow{kind}", 3, 4)
    b.wait()
    wait_for(lambda: height() >= h0 + 7, 10)
    hs = a.hashes() + b.hashes()
    # the full job for the same height can reach this fast miner just before the node's answer to its block: it then finds
    # a 2nd block there. Both go to the node, and the one that lost must have lost to the miner's own first block
    lost = [h for h in hs if [e["result"] for e in entries(h)] == ["sending", "inconclusive"]
            and cli("getblockhash", str(json.loads(cli("getblockheader", h))["height"])) in hs]
    bad = [(h[:12], w) for h in hs if h not in lost for w in [good_block(h, spk) if cli("getblockheader", h) else "the node doesn't have it"] if w]
    check(f"{kind}: 7 shares = 7 blocks, in the chain (or 2nd at their height), paying the payout address, BIP 54 coinbase",
          len(hs) == 7 and height() == h0 + 7 - len(lost) and len(lost) <= 2 and not bad, (len(hs), len(lost), h0, height(), bad, a.out()[-300:]))
    ntx = [len(block(h)["tx"]) for h in hs if cli("getblockheader", h)]
    check(f"{kind}: some were empty jobs, some carried the waiting transactions", 1 in ntx and max(ntx or [0]) > 1, ntx)
    check(f"{kind}: no share was refused", "SubmitSharesError" not in a.out() + b.out())
    check(f"{kind}: the node passed a block in this channel's form, empty and full",
          any(f"{kind} channel, 0 txs" in l for l in log().splitlines() if "Stratum V2 block check OK" in l)
          and any(f"{kind} channel" in l and " 0 txs" not in l for l in log().splitlines() if "Stratum V2 block check OK" in l))
    sp = api()["pool"]["sv2_proposal"]
    check(f"{kind}: the API shows that check", sp["ok"] is True and sp["channel"] == kind, sp)

    # 2. a block found while the node is stopped; the pool keeps running
    h0 = height()
    m = miner(kind, f"down{kind}", 2, 14)
    wait_for(lambda: height() > h0 and api()["pool"]["height"] == height() + 1, 15)  # the miner has the next height's work
    check(f"{kind}: node stopped", node_stop())
    check(f"{kind}: a block is found while the node is down", wait_for(lambda: len(m.hashes()) == 2, 40), m.out()[-300:])
    m.wait()
    bhash = m.hashes()[-1]
    check(f"{kind}: the miner's share was accepted", "SubmitSharesError" not in m.out() and "accepted" in m.out().splitlines()[-1])
    check(f"{kind}: it is saved and being sent", wait_for(lambda: entries(bhash) and f"submitblock {bhash}, try" in log(), 10))
    node_start()
    check(f"{kind}: once the node is back, the block is its tip", wait_for(lambda: cli("getbestblockhash") == bhash, 60))
    check(f"{kind}: ... and recorded as accepted", wait_for(lambda: [e["result"] for e in entries(bhash)] == ["sending", None], 15),
          [e["result"] for e in entries(bhash)])
    wait_for(lambda: api()["pool"]["height"] == height() + 1, 40)

    # 3. the same, but the pool is killed while it is sending
    h0 = height()
    m = miner(kind, f"kill{kind}", 2, 14)
    wait_for(lambda: height() > h0 and api()["pool"]["height"] == height() + 1, 15)
    node_stop()
    wait_for(lambda: len(m.hashes()) == 2, 40)
    bhash = (m.hashes() or ["none"])[-1]
    wait_for(lambda: f"submitblock {bhash}, try" in log(), 10)
    pool.send_signal(signal.SIGKILL)
    pool.wait(10)
    m.wait()
    last = entries(bhash)
    check(f"{kind}: pool killed while the block is 'sending'", last and last[-1]["result"] == "sending", last)
    node_start()
    pool = start(addr)
    check(f"{kind}: after both restart, the saved block is the node's tip", wait_for(lambda: cli("getbestblockhash") == bhash, 90))
    check(f"{kind}: ... and recorded as accepted", wait_for(lambda: entries(bhash)[-1]["result"] is None, 15))
    wait_for(pool.ready, 30)

    # 4. too late: the miner stays on the old block's work while someone else's block arrives
    h0 = height()
    m = miner(kind, f"late{kind}", 2, 5, {"SOLO45_TEST_OLDBLOCK": "1"})
    wait_for(lambda: height() > h0, 15)  # its own first block already makes its job an old one
    m.wait()
    bhash = m.hashes()[-1]
    check(f"{kind}: a block found too late still goes to the node", wait_for(lambda: len(entries(bhash)) == 2, 15), entries(bhash))
    check(f"{kind}: the node's verdict is recorded (lost the race), and the chain didn't change",
          [e["result"] for e in entries(bhash)] == ["sending", "inconclusive"] and height() == h0 + 1,
          ([e["result"] for e in entries(bhash)], h0, height()))
    check(f"{kind}: the miner's share counted, as on the V1 port", "SubmitSharesError" not in m.out(), m.out()[-200:])
    return pool


def main():
    os.makedirs(DATA, exist_ok=True)
    for f in ("state.json", "state.json.bak", "pool.log", "blocks_found.jsonl", "history.json", "sv2-authority.json"):
        p = os.path.join(DATA, f)
        if os.path.exists(p):
            os.replace(p, p + ".old")
    addr = open(os.path.join(HOME, "solo45-test/core-regtest/address.txt")).read().strip()
    spk = json.loads(cli("getaddressinfo", addr))["scriptPubKey"]
    pool = start(addr)
    try:
        check("the pool starts", wait_for(pool.ready, 30))
        key = open(os.path.join(DATA, "sv2-authority.json")).read()
        check("the settings file is private too", wait_for(
            lambda: os.stat(os.path.join(DATA, "state.json")).st_mode & 0o777 == 0o600, 90, 1))
        check("the key file is private (0600)", os.stat(os.path.join(DATA, "sv2-authority.json")).st_mode & 0o777 == 0o600)
        for kind in ("standard", "extended"):
            pool = kind_tests(kind, pool, addr, spk)
        check("the key is the same after every restart", open(os.path.join(DATA, "sv2-authority.json")).read() == key)
        check("the node never refused a Stratum V2 block form", "STRATUM V2 BLOCK PROPOSAL REJECTED" not in log())
        check("every block was seen by the pool's own test", "only seen by the library" not in log() and "could not be rebuilt" not in log())
        pool.terminate()
        pool.wait(30)

        print("--- the node says no")
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", PROXY_PORT), Proxy)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        refuse["all_checks"] = True
        pool = start(addr, PROXY_PORT, empty=False, extra={"SOLO45_SV2_PAUSE_S": "15", "SOLO45_TEMPLATE_REFRESH_S": "4"})
        wait_for(pool.ready, 30)
        m = miner("extended", "baddata", 0)
        n = wait_for(lambda: log().count("STRATUM V2 BLOCK PROPOSAL REJECTED") >= 3, 60)
        check("when the node refuses V1's blocks too, the Stratum V2 port stays open",
              n and port_open(SV2) and "closing the Stratum V2" not in log() and m.poll() is None, (n, m.out()[-200:]))
        m.terminate()
        refuse["all_checks"] = False
        wait_for(lambda: api()["pool"]["proposal"]["ok"], 40)
        m = miner("extended", "workselect", 1, extra={"SOLO45_TEST_FLAGS": "2"})
        m.wait()
        check("a client that must choose its own transactions is refused at once, with the reason",
              "setup refused: unsupported-feature-flags flags 0x2" in m.out(), m.out()[-200:])

        refuse["sv2_check"] = True
        m = miner("extended", "parked", 0)  # only takes work
        check("after two refusals in a row the Stratum V2 port closes", wait_for(lambda: "closing the Stratum V2" in log(), 60)
              and wait_for(lambda: not port_open(SV2), 3))
        p = api()["pool"]
        check("... its miner is disconnected, V1 stays open, and the API says until when",
              wait_for(lambda: m.poll() is not None, 5) and port_open(V1) and 0 < p["sv2"].get("paused_until", 0) - time.time() <= 15
              and not api()["workers"], (m.poll(), p["sv2"]))
        check("... then it opens again", wait_for(lambda: port_open(SV2), 30) and "paused_until" not in api()["pool"]["sv2"])
        m = miner("extended", "refusedform", 1)
        m.wait()
        p = wait_for(lambda: api()["pool"]["sv2_proposal"]["ok"] is False and api()["pool"], 15) or api()["pool"]
        check("a refused Stratum V2 form shows on the API, with the V1 check still OK",
              p["sv2_proposal"]["ok"] is False and p["sv2_proposal"]["result"] == "bad-sv2-form-test" and p["proposal"]["ok"] is True,
              (p["sv2_proposal"], p["proposal"]))
        check("... and in the log", "STRATUM V2 BLOCK PROPOSAL REJECTED" in log())
        check("... and the block itself was still sent: the node took it", wait_for(lambda: entries(m.hashes()[-1])[-1]["result"] is None, 10))
        refuse["sv2_check"] = False
        time.sleep(1)
        wait_for(lambda: port_open(SV2), 30)  # that block's follow-up job may have been the 2nd refusal
        m = miner("extended", "backagain", 0)
        check("with the fault gone, the node's check passes and the port stays open",
              wait_for(lambda: api()["pool"]["sv2_proposal"]["ok"], 20) and m.poll() is None and port_open(SV2), m.out()[-200:])
        m.terminate()
        refuse["submit"] = True
        h0 = height()
        m = miner("standard", "refusedblock", 1)
        m.wait()
        e = wait_for(lambda: len(entries(m.hashes()[-1])) == 2 and entries(m.hashes()[-1]), 15) or [{}]
        check("a found block the node refuses is recorded with its reason", e[-1].get("result") == "bad-block-test" and height() == h0, e[-1].get("result"))
        refuse["submit"] = False
        m = miner("standard", "afterrefusal", 1)
        m.wait()
        check("the next block is accepted", wait_for(lambda: height() == h0 + 1, 10))
        pool.terminate()
        pool.wait(30)
        srv.shutdown()

        print("--- the Stratum V2 port is busy when the pool starts")
        busy = socket.socket()
        wait_for(lambda: busy.bind(("0.0.0.0", SV2)) or True, 90, 1)
        busy.listen()
        n, w = log().count("Stratum V2 on :"), log().count("trying on")
        pool = start(addr)
        check("the pool starts, V1 is open, the API says the Stratum V2 port is busy",
              wait_for(pool.ready, 30) and port_open(V1) and "busy" in (api()["pool"]["sv2"] or {}).get("error", ""), api()["pool"]["sv2"])
        time.sleep(5)
        check("it says so once, not at every try", log().count("trying on") == w + 1, log().count("trying on") - w)
        busy.close()
        check("a few seconds after the port is free, Stratum V2 is on by itself",
              wait_for(lambda: log().count("Stratum V2 on :") == n + 1, 90) and "error" not in api()["pool"]["sv2"]
              and api()["pool"]["sv2"].get("authority_pubkey"), api()["pool"]["sv2"])
        h0 = height()
        m = miner("extended", "afterbusy", 1)
        m.wait()
        check("a Stratum V2 miner's block is accepted then", wait_for(lambda: height() == h0 + 1, 10), m.out()[-200:])
        pool.terminate()
        pool.wait(30)

        print("--- a damaged key file")
        kp = os.path.join(DATA, "sv2-authority.json")
        open(kp, "w").write("{broken")
        pool = start(addr)
        check("the pool starts all the same", wait_for(pool.ready, 30))
        s = socket.create_connection(("127.0.0.1", V1), 5)
        s.close()
        check("V1 is open, Stratum V2 is off and the API says why", "error" in (api()["pool"]["sv2"] or {}), api()["pool"]["sv2"])
        check("the damaged key file was not replaced", open(kp).read() == "{broken")
        open(kp, "w").write(key)
    finally:
        for p in started:
            if p.poll() is None:
                p.terminate()
                p.wait(30)
        if cli("getblockcount") is None:
            node_start()
    print(f"\n{sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())