#!/usr/bin/env python3
"""Saved blocks at start, on the private regtest chain (tools/regtest.sh start first).

Three blocks are saved in blocks_found.jsonl as "sending" (never answered), as if Core had stopped while sending them:
  lost   the node already has it, but another block at the same height is its tip (it said "inconclusive" then);
         sent again it says "duplicate": Core must record it as inconclusive, NOT as accepted
  won    the node already has it in its chain: "duplicate" again, and Core records it as accepted
  new    a valid block the node has never seen, for the next height: Core sends it and the node takes it
Core then starts behind a stand-in that answers its first getblockcount and getblock calls with -28 ("still
starting"): it must keep asking for the block count (not give up until its next restart), keep asking whether a
"duplicate" block is in the chain (never guess "accepted"), then deal with all three.
  python3 tools/test_resume_checks.py      (GBC_FAILS=0: the node answers at once; PROXY_METHODS: what fails at first)
"""
import json, os, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
STRATUM, API, PROXY = 3354, 3394, 18556
sys.argv = [sys.argv[0], "127.0.0.1", str(STRATUM)]
import test_miner as tm  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
CORE = os.environ.get("CORE_BIN") or os.path.expanduser("~/solo45-core/target/release/solo45-core")
DATA = os.path.expanduser("~/solo45-test/core-resume-checks")
BIN = os.path.expanduser("~/solo45-test/bitcoin-32.1/bin")
NODE_DIR = os.path.expanduser("~/solo45-test/regtest-node")
CLI = [f"{BIN}/bitcoin-cli", "-regtest", f"-datadir={NODE_DIR}", "-rpcport=18543"]
check = tm.check


def cli(*a):
    r = subprocess.run(CLI + list(a), capture_output=True, text=True, timeout=30)
    if r.returncode:
        raise RuntimeError(r.stderr.strip())
    return r.stdout.strip()


def entries():
    """The lines written so far (a line Core is still writing is skipped)."""
    p = os.path.join(DATA, "blocks_found.jsonl")
    out = []
    if os.path.exists(p):
        for l in open(p):
            try:
                out.append(json.loads(l))
            except ValueError:
                pass
    return out


def last_result(h):
    e = [x for x in entries() if x["hash"] == h]
    return e[-1]["result"] if e else "missing"


def main():
    os.makedirs(DATA, exist_ok=True)
    for f in ("state.json", "state.json.bak", "pool.log", "blocks_found.jsonl", "history.json"):
        p = os.path.join(DATA, f)
        if os.path.exists(p):
            os.replace(p, p + ".old")
    addr = open(os.path.expanduser("~/solo45-test/core-regtest/address.txt")).read().strip()
    # lost: a block for height h that the node stores, after another block at h became its tip (no wallet needed:
    # generateblock takes an address, and the other block pays an OP_TRUE script)
    h = int(cli("getblockcount")) + 1
    lost = json.loads(cli("generateblock", addr, "[]", "false"))
    cli("generatetodescriptor", "1", "raw(51)")
    first = cli("submitblock", lost["hex"])
    check("set-up: the node answers 'inconclusive' for the losing block", first == "inconclusive", first)
    # won: in the node's chain already
    won = json.loads(cli("generateblock", addr, "[]", "true"))
    won_h = int(cli("getblockcount"))
    # new: valid for the next height, never sent
    new_h = won_h + 1
    new = json.loads(cli("generateblock", addr, "[]", "false"))
    saved = [(lost, h), (won, won_h), (new, new_h)]
    with open(os.path.join(DATA, "blocks_found.jsonl"), "w") as f:
        for b, height in saved:
            f.write(json.dumps({"height": height, "hash": b["hash"], "worker": "saved", "ip": "", "address": addr,
                                "diff": 1, "value": 0, "at": time.time(), "result": "sending",
                                "hex": b.get("hex") or cli("getblock", b["hash"], "0")}) + "\n")

    fails = os.environ.get("GBC_FAILS", "4")  # 0: the node answers at once (to look at the "duplicate" check alone)
    methods = os.environ.get("PROXY_METHODS", "getblockcount,getblock")
    proxy = subprocess.Popen([sys.executable, os.path.join(HERE, "rpc_warmup_proxy.py"), str(PROXY), "18543", fails,
                              methods], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(1)
    env = dict(os.environ, SOLO45_STRATUM_PORT=str(STRATUM), SOLO45_API_PORT=str(API), SOLO45_DATA_DIR=DATA,
               SOLO45_LOG_FILE=os.path.join(DATA, "pool.log"), SOLO45_DEFAULT_ADDRESS=addr,
               SOLO45_START_DIFF="0.00001", SOLO45_MIN_DIFF="0.00001", SOLO45_MINER_READINGS="0",
               BITCOIN_RPC_URL=f"http://127.0.0.1:{PROXY}/", BITCOIN_RPC_COOKIE=os.path.join(NODE_DIR, "regtest/.cookie"))
    core = subprocess.Popen([CORE, "serve"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        t0 = time.time()
        while time.time() - t0 < float(os.environ.get("RESUME_WAIT_S", "180")) and any(last_result(b["hash"]) == "sending" for b, _ in saved):
            time.sleep(0.5)
        took = time.time() - t0
        print(f"all three saved blocks answered after {took:.0f} s" if not any(last_result(b["hash"]) == "sending"
              for b, _ in saved) else f"still sending after {took:.0f} s", flush=True)
        log = open(os.path.join(DATA, "pool.log"), errors="replace").read()
        if fails != "0" and "getblockcount" in methods:
            check("with the node's block count not available at first, Core kept asking instead of giving up",
                  "can't be asked yet" in log and "the node answers again" in log, f"{took:.0f} s")
        if fails != "0" and "getblock" in methods.split(","):
            check("with getblock not available at first, Core asked again whether the 'duplicate' blocks are in the chain",
                  "asking whether it is in its chain failed" in log)
        check("the losing block is recorded as inconclusive, not as accepted",
              last_result(lost["hash"]) == "inconclusive" and f"submitblock {lost['hash']}: accepted" not in log,
              last_result(lost["hash"]))
        check("the block already in the node's chain is recorded as accepted", last_result(won["hash"]) is None,
              last_result(won["hash"]))
        tip = cli("getbestblockhash")
        check("the never-sent block went to the node and is its tip now",
              last_result(new["hash"]) is None and tip == new["hash"], f"{last_result(new['hash'])}, tip {tip[:16]}")
        c = tm.Client()
        c.call("mining.subscribe", ["resume-checks/1.0"])
        c.call("mining.authorize", [addr + ".rc1", "x"])
        check("Core gives miners work", c.job or c.wait_note("mining.notify", 10))
        bad = [l for l in log.splitlines() if (" ERROR " in l) and "BLOCK" not in l]
        check("no ERROR in the log", not bad, bad[:2])
    finally:
        core.terminate()
        core.wait(30)
        proxy.terminate()
        if not all(ok for _, ok in tm.results):  # what Core and the stand-in did, for a failure on another machine
            print("\n--- Core's log (block lines)")
            for l in open(os.path.join(DATA, "pool.log"), errors="replace").read().splitlines():
                if any(w in l for w in ("submitblock", "getblock", "saved block", "answers again", "WARNING", "ERROR",
                                        "stratum on", "waiting for the node", "ready")):
                    print("  ", l[:220])
            try:
                out, _ = proxy.communicate(timeout=5)
                print("--- the stand-in's answers\n", out)
            except Exception as e:
                print("(stand-in output: %s)" % e)
    passed = sum(1 for _, ok in tm.results if ok)
    print(f"\n{passed}/{len(tm.results)} checks passed")
    return 0 if passed == len(tm.results) else 1


if __name__ == "__main__":
    sys.exit(main())
