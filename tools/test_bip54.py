#!/usr/bin/env python3
"""BIP-54 (consensus cleanup) on a private regtest node of its own (RPC 18558, ZMQ 28558, data
~/solo45-test/core-bip54-node; Core on V1 3356, API 3396, data ~/solo45-test/core-bip54).

1. Core behind a stand-in for a node where BIP-54 is active: like Bitcoin Core there, it refuses a getblocktemplate
   request without the "consensuscleanup" rule (error -8 "Support for 'consensuscleanup' rule requires explicit
   client support") and passes everything else to the node. Core must start, give miners work, find blocks the node
   takes, and send the rule in every template request (at start, after blocks, the long-poll).
2. Empty block first around the end of a difficulty period, from the block header (no IPC): no empty job for the
   period's last block (height % 2016 == 2015: BIP-54 wants it no earlier than the period's first block, which a
   header can't tell) nor for the next period's first block (new bits); empty jobs for the blocks before and after.
  python3 tools/test_bip54.py   (CORE_BIN: another binary; BIP54_NODE=0: the stand-in refuses nothing;
                                 BIP54_PARTS=1 or 2: only that part; BIP54_NODE_DIR: another node folder)
"""
import http.server, json, os, subprocess, sys, threading, time, urllib.error, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
STRATUM, API, PROXY, RPC, P2P, ZMQ = 3356, 3396, 18557, 18558, 18559, 28558
sys.argv = [sys.argv[0], "127.0.0.1", str(STRATUM)]
import test_miner as tm  # noqa: E402

HOME = os.path.expanduser("~")
CORE = os.environ.get("CORE_BIN") or os.path.join(HOME, "solo45-core/target/release/solo45-core")
DATA = os.path.join(HOME, "solo45-test/core-bip54")
NODE = os.environ.get("BIP54_NODE_DIR") or os.path.join(HOME, "solo45-test/core-bip54-node")
BIN = os.path.join(HOME, "solo45-test/bitcoin-32.1/bin")
CLI = [BIN + "/bitcoin-cli", "-regtest", "-datadir=" + NODE, "-rpcport=%d" % RPC]
ENFORCE = os.environ.get("BIP54_NODE", "1") != "0"
PARTS = os.environ.get("BIP54_PARTS", "12")
REFUSAL = "Support for 'consensuscleanup' rule requires explicit client support"
check = tm.check
seen = []  # (rules, long-poll?) of every template request (not the block checks: those are "proposal" mode)
refused = [0]


def cli(*a, timeout=60):
    r = subprocess.run(CLI + list(a), capture_output=True, text=True, timeout=timeout)
    if r.returncode:
        raise RuntimeError(r.stderr.strip())
    return r.stdout.strip()


class BIP54Node(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        req = json.loads(body)
        out, status = None, 200
        if isinstance(req, dict) and req.get("method") == "getblocktemplate":
            p = (req.get("params") or [{}])[0] or {}
            if p.get("mode", "template") == "template":
                rules = p.get("rules") or []
                seen.append((list(rules), "longpollid" in p))
                if ENFORCE and "consensuscleanup" not in rules:
                    refused[0] += 1
                    out, status = json.dumps({"result": None, "id": req.get("id"),
                                              "error": {"code": -8, "message": REFUSAL}}).encode(), 500
        if out is None:
            r = urllib.request.Request("http://127.0.0.1:%d/" % RPC, body,
                                       {"Authorization": self.headers["Authorization"], "Content-Type": "text/plain"})
            try:
                with urllib.request.urlopen(r, timeout=900) as resp:
                    status, out = resp.status, resp.read()
            except urllib.error.HTTPError as e:
                status, out = e.code, e.read()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *a):
        pass  # a long-poll answered after Core stopped: nobody to tell


def start_node():
    os.makedirs(NODE, exist_ok=True)
    try:
        cli("getblockcount")
        return
    except Exception:
        pass
    subprocess.run([BIN + "/bitcoind", "-regtest", "-datadir=" + NODE, "-rpcport=%d" % RPC, "-port=%d" % P2P,
                    "-listen=0", "-connect=0", "-dnsseed=0", "-server", "-disablewallet",
                    "-zmqpubhashblock=tcp://127.0.0.1:%d" % ZMQ, "-daemon"], check=True, capture_output=True)
    for _ in range(60):
        try:
            if int(cli("getblockcount")) == 0:
                cli("generatetodescriptor", "1", "raw(51)")  # a recent tip: the new node is out of its initial sync
            return
        except Exception:
            time.sleep(0.5)
    sys.exit("the BIP-54 test node didn't start")


def stop_node():
    try:
        cli("stop")
    except Exception:
        return
    for _ in range(120):
        if subprocess.run(["pgrep", "-f", "datadir=" + NODE], capture_output=True).returncode != 0:
            return
        time.sleep(0.5)


def start_core(addr, extra=None):
    os.makedirs(DATA, exist_ok=True)
    for f in ("state.json", "state.json.bak", "pool.log", "blocks_found.jsonl", "history.json"):
        p = os.path.join(DATA, f)
        if os.path.exists(p):
            os.replace(p, p + ".old")
    env = dict(os.environ, SOLO45_STRATUM_PORT=str(STRATUM), SOLO45_API_PORT=str(API), SOLO45_DATA_DIR=DATA,
               SOLO45_LOG_FILE=os.path.join(DATA, "pool.log"), SOLO45_DEFAULT_ADDRESS=addr,
               SOLO45_START_DIFF="0.00001", SOLO45_MIN_DIFF="0.00001", SOLO45_MINER_READINGS="0",
               BITCOIN_RPC_URL="http://127.0.0.1:%d/" % PROXY, BITCOIN_RPC_COOKIE=os.path.join(NODE, "regtest/.cookie"))
    env.update(extra or {})
    return subprocess.Popen([CORE, "serve"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop_core(core):
    core.terminate()
    try:
        core.wait(30)
    except subprocess.TimeoutExpired:
        core.kill()


def gives_work(addr, core, seconds):
    end = time.time() + seconds
    while time.time() < end and core.poll() is None:
        try:
            c = tm.Client()
            c.call("mining.subscribe", ["bip54-test/1.0"])
            c.call("mining.authorize", [addr + ".b54", "x"])
            ok = c.job or c.wait_note("mining.notify", 5)
            c.s.close()
            if ok:
                return True
        except Exception:
            time.sleep(0.5)
    return False


def log():
    try:
        return open(os.path.join(DATA, "pool.log"), errors="replace").read()
    except OSError:
        return ""


def errors(text):
    return [l[:200] for l in text.splitlines() if " ERROR " in l and "BLOCK" not in l]


def part1(addr):
    print("--- 1. a node with BIP-54 active%s" % ("" if ENFORCE else " (the stand-in refuses nothing: BIP54_NODE=0)"), flush=True)
    core = start_core(addr)
    try:
        ok = gives_work(addr, core, 25)
        text = log()
        why = [l[:200] for l in text.splitlines() if "consensuscleanup" in l or "can't start" in l][:2]
        check("Core starts and gives miners work", ok and core.poll() is None,
              "%d template requests refused%s" % (refused[0], "; log: %s" % why if why else ""))
        if not ok:
            return
        h = int(cli("getblockcount"))
        took = tm.mine_blocks(STRATUM, addr + ".b54", 3, lambda: int(cli("getblockcount")))
        check("3 blocks found, all taken by the node", took == 3 and int(cli("getblockcount")) == h + 3, "%d blocks" % took)
        time.sleep(3)  # the long-poll asks again after each block
        text = log()
        lp = sum(1 for _, l in seen if l)
        check("the long-poll asks this node too (it waits there for the next block)", lp >= 3, "%d long-poll requests" % lp)
        check("the node's block check passes (proposal mode)", "block check OK" in text and "PROPOSAL REJECTED" not in text)
        check("no ERROR in the log", not errors(text), errors(text)[:2])
    finally:
        stop_core(core)


def part2(addr):
    print("--- 2. empty block first at the end of a difficulty period", flush=True)
    tip = int(cli("getblockcount"))
    P = -(-(tip + 4) // 2016) * 2016  # the next period's first block, at least 4 blocks away
    while int(cli("getblockcount")) < P - 4:
        n = min(500, P - 4 - int(cli("getblockcount")))
        cli("generatetodescriptor", str(n), "raw(51)", timeout=600)
    print("node at %d, next period starts at %d" % (int(cli("getblockcount")), P), flush=True)
    core = start_core(addr, {"SOLO45_TEST_EMPTY_ANY_CHAIN": "1", "SOLO45_EMPTY_HOLD_S": "2",
                             "BITCOIN_ZMQ_HASHBLOCK": "tcp://127.0.0.1:%d" % ZMQ})
    try:
        ok = gives_work(addr, core, 25)
        check("Core gives work at %d" % (P - 3), ok)
        if not ok:
            return
        time.sleep(2)
        for _ in range(4):  # someone else's blocks: P-3, P-2, P-1, P; Core then mines P-2, P-1, P, P+1
            cli("generatetodescriptor", "1", "raw(51)")
            time.sleep(4)
        text = log()

        def jobs(h):
            return [l[l.find(" job ") - 9:][:120] for l in text.splitlines() if " job " in l and " for block %d:" % h in l]

        def empty(h):
            return any("empty (coinbase only" in l for l in jobs(h))

        check("block %d (2 before a new period): empty job first" % (P - 2), empty(P - 2), jobs(P - 2)[:1])
        check("block %d (the period's last, height %% 2016 == 2015): no empty job, the node's template at once" % (P - 1),
              jobs(P - 1) and not empty(P - 1), jobs(P - 1)[:2])
        check("block %d (the new period's first): no empty job" % P, jobs(P) and not empty(P), jobs(P)[:2])
        check("block %d: empty job first again" % (P + 1), empty(P + 1), jobs(P + 1)[:1])
        check("no ERROR in the log", not errors(text), errors(text)[:2])
    finally:
        stop_core(core)


def main():
    addr = open(os.path.join(HOME, "solo45-test/core-regtest/address.txt")).read().strip()
    start_node()
    srv = Server(("127.0.0.1", PROXY), BIP54Node)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        if "1" in PARTS:
            part1(addr)
        if "2" in PARTS:
            part2(addr)
        rules = [r for r, _ in seen]
        check("every template request carried segwit, signet and consensuscleanup",
              rules and all({"segwit", "signet", "consensuscleanup"} <= set(r) for r in rules) and refused[0] == 0,
              "%d requests, %d refused, rules %s" % (len(rules), refused[0], sorted({tuple(r) for r in rules})))
    finally:
        srv.shutdown()
        stop_node()
        if not all(ok for _, ok in tm.results):
            print("\n--- Core's log (job and warning lines)")
            for l in log().splitlines()[-60:]:
                if any(w in l for w in (" job ", "WARNING", "ERROR", "can't start", "consensuscleanup", "block check")):
                    print("  ", l[:200])
    passed = sum(1 for _, ok in tm.results if ok)
    print("\n%d/%d checks passed" % (passed, len(tm.results)))
    return 0 if passed == len(tm.results) else 1


if __name__ == "__main__":
    sys.exit(main())
