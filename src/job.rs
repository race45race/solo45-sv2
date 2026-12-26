//! One mining job built from a getblocktemplate reply: coinbase halves, merkle branch and header assembly.
//! A line-for-line port of the Job class in Solo45's pool.py, so the two pools hand miners identical work.

use crate::pool::VERSION_MASK;
use crate::util::{bip34_push, bits_to_target, merkle_branch, push, sha256d, stratum_prevhash, varint, MAX_TAG};
use anyhow::{anyhow, Result};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Raw transactions by wtxid, shared by the jobs (pool.py's tx_cache): a transaction that stays in the mempool
/// is decoded once and held once, however many jobs include it.
pub type TxCache = HashMap<String, Arc<Vec<u8>>>;

/// Everything that makes a share unique: extranonce1, extranonce2 (big-endian), ntime, nonce, version. The extranonce
/// sizes are the same for every share on a job.
pub type ShareKey = (u64, u64, u32, u32, u32);

pub const EN1_SIZE: usize = 4;
pub const EN2_SIZE: usize = 8;
/// What the owner may pick for either extranonce. With both at the top and the longest message the coinbase script is
/// 87 bytes, under the network's limit of 100.
pub const EN_SIZES: std::ops::RangeInclusive<usize> = 2..=8;

/// The settings that shape the work itself: the message in found blocks, Stratum V1's extranonce sizes and the version
/// bits miners may roll. A job keeps the ones it was built with, so a change never touches work already sent out.
#[derive(Clone, Debug, PartialEq)]
pub struct Wire {
    pub tag: String,
    pub en1: usize,
    pub en2: usize,
    /// inside VERSION_MASK; 0 = no version rolling
    pub vmask: u32,
}

pub const WIRE_KEYS: [&str; 4] = ["coinbase_tag", "en1_size", "en2_size", "version_mask"];

impl Wire {
    pub fn new(tag: &str) -> Wire {
        Wire {
            tag: tag.to_string(),
            en1: EN1_SIZE,
            en2: EN2_SIZE,
            vmask: VERSION_MASK,
        }
    }

    /// From the saved settings; what is missing (or null) has its default. Err: why a value can't be used.
    pub fn from_settings(s: &Value, default_tag: &str) -> Result<Wire, String> {
        let mut w = Wire::new(default_tag);
        let get = |k: &str| s.get(k).filter(|v| !v.is_null());
        if let Some(v) = get("coinbase_tag") {
            let t = v.as_str().unwrap_or("").trim();
            if t.is_empty() || t.len() > MAX_TAG || !t.bytes().all(|b| (0x20..0x7f).contains(&b)) {
                return Err(format!(
                    "the message in found blocks must be 1 to {} plain characters (letters, digits, spaces, symbols)",
                    MAX_TAG
                ));
            }
            w.tag = t.to_string();
        }
        for (k, n, size) in [("en1_size", 1, &mut w.en1), ("en2_size", 2, &mut w.en2)] {
            if let Some(v) = get(k) {
                *size = v
                    .as_u64()
                    .map(|v| v as usize)
                    .filter(|v| EN_SIZES.contains(v))
                    .ok_or_else(|| format!("the extranonce{} length must be 2 to 8 bytes", n))?;
            }
        }
        if let Some(v) = get("version_mask") {
            let m = v.as_str().unwrap_or("").trim();
            let m = m.strip_prefix("0x").unwrap_or(m);
            let hex = !m.is_empty() && m.len() <= 8 && m.bytes().all(|b| b.is_ascii_hexdigit());
            w.vmask = u32::from_str_radix(m, 16)
                .ok()
                .filter(|v| hex && v & !VERSION_MASK == 0 && v.count_ones() != 1)
                .ok_or_else(|| {
                    format!(
                        "the version rolling mask must be hex inside {:08x} with at least 2 bits, or 0 for no version rolling",
                        VERSION_MASK
                    )
                })?;
        }
        // a fast miner must not run out of different work before its next job comes
        let bits = w.vmask.count_ones() as usize;
        if w.en2 * 8 + bits < 32 {
            return Err(format!(
                "with the version rolling mask {:08x} the extranonce2 length must be at least {} bytes, or fast miners run out of work",
                w.vmask,
                (32 - bits).div_ceil(8)
            ));
        }
        Ok(w)
    }

    /// Whether a Stratum V1 miner set up with `self` can go on with work built with `o` (the message may differ).
    pub fn same_v1(&self, o: &Wire) -> bool {
        (self.en1, self.en2, self.vmask) == (o.en1, o.en2, o.vmask)
    }

    /// The same for a Stratum V2 miner: its extranonce has its own size, but the message and whether versions may be
    /// rolled are fixed when it connects.
    pub fn same_v2(&self, o: &Wire) -> bool {
        self.tag == o.tag && (self.vmask == 0) == (o.vmask == 0)
    }

    /// The first half of a Stratum V1 coinbase, up to the extranonce.
    fn coinb1(&self, height: u64) -> Vec<u8> {
        let mut script = bip34_push(height);
        script.extend(push(self.tag.as_bytes()));
        let mut c = 2u32.to_le_bytes().to_vec();
        c.push(1);
        c.extend_from_slice(&[0u8; 32]);
        c.extend_from_slice(&[0xff; 4]);
        c.extend(varint((script.len() + 1 + self.en1 + self.en2) as u64));
        c.extend(&script);
        c.push((self.en1 + self.en2) as u8);
        c
    }
}

pub struct Job {
    pub id: String,
    pub height: u64,
    pub prev_hex: String,
    pub prev: [u8; 32],
    pub version: u32,
    pub bits: u32,
    pub target: [u8; 32],
    pub curtime: u32,
    pub mintime: u32,
    pub value: u64,
    pub witness_commitment: Option<Vec<u8>>,
    pub tx_data: Vec<Arc<Vec<u8>>>,
    pub fees: u64,
    pub branch: Vec<[u8; 32]>,
    pub coinb1: Vec<u8>,
    /// the settings it was built with
    pub wire: Arc<Wire>,
    pub created: std::time::Instant,
    /// coinbase-only work sent the moment a block arrives (empty block first)
    pub empty: bool,
    /// set when the node's block check rejects this empty job: the hold ends at once
    pub hold_done: tokio::sync::Notify,
    /// the template was fetched again near the end of this empty job's hold
    pub refreshed: std::sync::atomic::AtomicBool,
    /// built from a template the policy filtered (if the node's check rejects it, mine the node's own template)
    pub filtered: bool,
    coinb2_cache: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
    /// shares already seen for this job (only ones that passed the difficulty check, or block candidates)
    pub seen: Mutex<HashSet<ShareKey>>,
}

fn field<'a>(tpl: &'a Value, k: &str) -> Result<&'a Value> {
    tpl.get(k).ok_or_else(|| anyhow!("template has no '{}'", k))
}

fn hex32_rev(s: &str) -> Result<[u8; 32]> {
    let mut b: [u8; 32] = hex::decode(s)?.try_into().map_err(|_| anyhow!("not 32 bytes: {}", s))?;
    b.reverse();
    Ok(b)
}

impl Job {
    /// `cache` is reused for transactions already seen and, when the template has any, replaced by exactly this
    /// template's transactions (so it never holds more than the latest template).
    pub fn new(id: &str, tpl: &Value, wire: &Arc<Wire>, cache: &mut TxCache) -> Result<Job> {
        let height = field(tpl, "height")?.as_u64().ok_or_else(|| anyhow!("height"))?;
        let prev_hex = field(tpl, "previousblockhash")?
            .as_str()
            .ok_or_else(|| anyhow!("prev"))?
            .to_string();
        let prev = hex32_rev(&prev_hex)?;
        let version = (field(tpl, "version")?.as_i64().ok_or_else(|| anyhow!("version"))? as u64 & 0xffff_ffff) as u32;
        let bits = u32::from_str_radix(field(tpl, "bits")?.as_str().ok_or_else(|| anyhow!("bits"))?, 16)?;
        let curtime = field(tpl, "curtime")?.as_u64().ok_or_else(|| anyhow!("curtime"))? as u32;
        let mintime = field(tpl, "mintime")?.as_u64().ok_or_else(|| anyhow!("mintime"))? as u32;
        let value = field(tpl, "coinbasevalue")?
            .as_u64()
            .ok_or_else(|| anyhow!("coinbasevalue"))?;
        let witness_commitment = match tpl.get("default_witness_commitment").and_then(|v| v.as_str()) {
            Some(s) => Some(hex::decode(s)?),
            None => None,
        };
        let txs = field(tpl, "transactions")?
            .as_array()
            .ok_or_else(|| anyhow!("transactions"))?;
        let mut tx_data = Vec::with_capacity(txs.len());
        let mut txids = Vec::with_capacity(txs.len());
        let mut fees = 0u64;
        let mut next: TxCache = HashMap::with_capacity(txs.len());
        for t in txs {
            let txid = t["txid"].as_str().ok_or_else(|| anyhow!("txid"))?;
            let key = t.get("hash").and_then(|h| h.as_str()).unwrap_or(txid);
            let data = match cache.get(key) {
                Some(d) => d.clone(),
                None => Arc::new(
                    t["data"]
                        .as_str()
                        .and_then(crate::util::unhex)
                        .ok_or_else(|| anyhow!("tx data"))?,
                ),
            };
            next.insert(key.to_string(), data.clone());
            tx_data.push(data);
            txids.push(hex32_rev(txid)?);
            fees += t.get("fee").and_then(|f| f.as_u64()).unwrap_or(0);
        }
        if let Some(f) = tpl.get("total_fees").and_then(|f| f.as_u64()) {
            fees = f; // an IPC template knows the block's fees, not each transaction's
        }
        if !txs.is_empty() {
            *cache = next; // an empty (coinbase-only) template leaves the cache for the full one that follows
        }
        let branch = merkle_branch(&txids);
        Ok(Job {
            id: id.to_string(),
            height,
            prev_hex,
            prev,
            version,
            bits,
            target: bits_to_target(bits),
            curtime,
            mintime,
            value,
            witness_commitment,
            tx_data,
            fees,
            branch,
            coinb1: wire.coinb1(height),
            wire: wire.clone(),
            created: std::time::Instant::now(),
            empty: false,
            hold_done: tokio::sync::Notify::new(),
            refreshed: std::sync::atomic::AtomicBool::new(false),
            filtered: false,
            coinb2_cache: Mutex::new(HashMap::new()),
            seen: Mutex::new(HashSet::new()),
        })
    }

    /// The same block template with other settings (see Wire): the same transactions, another coinbase.
    pub fn rewired(&self, id: &str, wire: &Arc<Wire>) -> Job {
        Job {
            id: id.to_string(),
            height: self.height,
            prev_hex: self.prev_hex.clone(),
            prev: self.prev,
            version: self.version,
            bits: self.bits,
            target: self.target,
            curtime: self.curtime,
            mintime: self.mintime,
            value: self.value,
            witness_commitment: self.witness_commitment.clone(),
            tx_data: self.tx_data.clone(),
            fees: self.fees,
            branch: self.branch.clone(),
            coinb1: wire.coinb1(self.height),
            wire: wire.clone(),
            created: std::time::Instant::now(),
            empty: self.empty,
            hold_done: tokio::sync::Notify::new(),
            refreshed: std::sync::atomic::AtomicBool::new(false),
            filtered: self.filtered,
            coinb2_cache: Mutex::new(HashMap::new()),
            seen: Mutex::new(HashSet::new()),
        }
    }

    /// Whether a Stratum V2 miner on this job would get exactly the same work with `o`: only the time and the Stratum V1
    /// settings may differ. (The merkle branch stands for every transaction.)
    pub fn same_work_v2(&self, o: &Job) -> bool {
        self.prev == o.prev
            && self.height == o.height
            && self.version == o.version
            && self.bits == o.bits
            && self.value == o.value
            && self.witness_commitment == o.witness_commitment
            && self.branch == o.branch
            && self.empty == o.empty
            && self.wire.same_v2(&o.wire)
    }

    /// Second coinbase half paying `spk` (cached per payout script, like pool.py).
    pub fn coinb2(&self, spk: &[u8]) -> Vec<u8> {
        if let Some(c) = self.coinb2_cache.lock().get(spk) {
            return c.clone();
        }
        let mut outs: Vec<Vec<u8>> = Vec::new();
        let mut o = (self.value as i64).to_le_bytes().to_vec();
        o.extend(varint(spk.len() as u64));
        o.extend_from_slice(spk);
        outs.push(o);
        if let Some(wc) = &self.witness_commitment {
            let mut o = 0i64.to_le_bytes().to_vec();
            o.extend(varint(wc.len() as u64));
            o.extend_from_slice(wc);
            outs.push(o);
        }
        // BIP 54 (Consensus Cleanup): the coinbase is timelocked to this block's height, nLockTime = height - 1 with a
        // non-final nSequence, so no two coinbases can ever be the same transaction. Valid under today's rules too
        // (a lock time below the block's height is always met); Bitcoin Core 30+ builds its own coinbases this way.
        let mut c = 0xffff_fffeu32.to_le_bytes().to_vec();
        c.extend(varint(outs.len() as u64));
        for o in outs {
            c.extend(o);
        }
        c.extend_from_slice(&(self.height.saturating_sub(1) as u32).to_le_bytes());
        self.coinb2_cache.lock().insert(spk.to_vec(), c.clone());
        c
    }

    pub fn stratum_prev(&self) -> String {
        stratum_prevhash(&self.prev)
    }

    /// mining.notify params for a miner paying `spk`.
    pub fn notify_params(&self, spk: &[u8], clean: bool) -> Value {
        json!([
            self.id,
            self.stratum_prev(),
            hex::encode(&self.coinb1),
            hex::encode(self.coinb2(spk)),
            self.branch.iter().map(hex::encode).collect::<Vec<_>>(),
            format!("{:08x}", self.version),
            format!("{:08x}", self.bits),
            format!("{:08x}", self.curtime),
            clean
        ])
    }

    /// 80-byte header for a share.
    pub fn header(&self, coinbase: &[u8], version: u32, ntime: u32, nonce: u32) -> [u8; 80] {
        let mut root = sha256d(coinbase);
        for h in &self.branch {
            let mut cat = [0u8; 64];
            cat[..32].copy_from_slice(&root);
            cat[32..].copy_from_slice(h);
            root = sha256d(&cat);
        }
        let mut hdr = [0u8; 80];
        hdr[0..4].copy_from_slice(&version.to_le_bytes());
        hdr[4..36].copy_from_slice(&self.prev);
        hdr[36..68].copy_from_slice(&root);
        hdr[68..72].copy_from_slice(&ntime.to_le_bytes());
        hdr[72..76].copy_from_slice(&self.bits.to_le_bytes());
        hdr[76..80].copy_from_slice(&nonce.to_le_bytes());
        hdr
    }

    /// Full serialised block for submitblock.
    pub fn block(&self, header: &[u8; 80], coinbase: &[u8]) -> Vec<u8> {
        let cb: Vec<u8> = if self.witness_commitment.is_some() {
            // a segwit coinbase carries one witness item: the 32-byte zero reserved value
            let mut v = coinbase[..4].to_vec();
            v.extend_from_slice(&[0x00, 0x01]);
            v.extend_from_slice(&coinbase[4..coinbase.len() - 4]);
            v.extend_from_slice(&[0x01, 0x20]);
            v.extend_from_slice(&[0u8; 32]);
            v.extend_from_slice(&coinbase[coinbase.len() - 4..]);
            v
        } else {
            coinbase.to_vec()
        };
        let mut out = header.to_vec();
        out.extend(varint(1 + self.tx_data.len() as u64));
        out.extend(cb);
        for t in &self.tx_data {
            out.extend_from_slice(t.as_slice());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coinbase_is_timelocked_to_its_height_bip54() {
        let tpl = json!({
            "height": 978112, "previousblockhash": "11".repeat(32), "version": 0x2000_0000i64, "bits": "1701f0a3",
            "curtime": 1795970000u64, "mintime": 1795960000u64, "coinbasevalue": 312_500_000u64,
            "default_witness_commitment": format!("6a24aa21a9ed{}", "22".repeat(32)), "transactions": [],
        });
        let j = Job::new("1", &tpl, &Arc::new(Wire::new("Solo45")), &mut TxCache::new()).unwrap();
        let spk = hex::decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        let c2 = j.coinb2(&spk);
        assert_eq!(&c2[..4], &[0xfe, 0xff, 0xff, 0xff], "nSequence must be non-final");
        assert_eq!(
            &c2[c2.len() - 4..],
            &978_111u32.to_le_bytes(),
            "nLockTime must be height - 1"
        );
        // the whole coinbase still ends with that lock time, right after the outputs
        let mut cb = j.coinb1.clone();
        cb.extend_from_slice(&[0u8; EN1_SIZE + EN2_SIZE]);
        cb.extend(&c2);
        assert_eq!(&cb[cb.len() - 4..], &978_111u32.to_le_bytes());
        // the prevout index of the coinbase input stays 0xffffffff (that one is required)
        assert_eq!(&j.coinb1[37..41], &[0xff; 4]);
    }

    #[test]
    fn settings_of_the_work() {
        let w = |v: Value| Wire::from_settings(&v, "Solo45");
        let default = Wire::new("Solo45");
        assert_eq!(w(json!({})).unwrap(), default);
        assert_eq!(
            w(json!({"coinbase_tag": null, "en1_size": null, "version_mask": null})).unwrap(),
            default
        );
        assert_eq!(
            w(json!({"coinbase_tag": " /Mined by Solo45/ "})).unwrap().tag,
            "/Mined by Solo45/"
        );
        assert!(w(json!({"coinbase_tag": "x".repeat(MAX_TAG)})).is_ok());
        for bad in [
            json!(""),
            json!("  "),
            json!("x".repeat(MAX_TAG + 1)),
            json!("caf\u{e9}"),
            json!("a\nb"),
            json!(5),
        ] {
            assert!(w(json!({"coinbase_tag": bad})).is_err(), "{}", bad);
        }
        for k in ["en1_size", "en2_size"] {
            for n in 2..=8 {
                assert!(w(json!({k: n})).is_ok());
            }
            for bad in [json!(1), json!(9), json!(-4), json!(4.5), json!("4"), json!(0)] {
                assert!(w(json!({k: bad})).is_err(), "{} {}", k, bad);
            }
        }
        assert_eq!(w(json!({"version_mask": "0x1fffe000"})).unwrap().vmask, VERSION_MASK);
        assert_eq!(w(json!({"version_mask": "00006000"})).unwrap().vmask, 0x6000);
        assert_eq!(w(json!({"version_mask": "0"})).unwrap().vmask, 0);
        for bad in [
            "",
            "ffffffff",
            "20000000",
            "00002000",
            "1fffe001",
            "+6000",
            "xyz",
            "01fffe0000",
        ] {
            assert!(w(json!({"version_mask": bad})).is_err(), "{}", bad);
        }
        // enough different work for a fast miner
        assert!(w(json!({"en2_size": 2, "version_mask": "00006000"})).is_err());
        assert!(w(json!({"en2_size": 3, "version_mask": "0"})).is_err());
        assert!(w(json!({"en2_size": 4, "version_mask": "0"})).is_ok());
        // who has to reconnect after a change
        let tag = w(json!({"coinbase_tag": "other"})).unwrap();
        assert!(default.same_v1(&tag) && !default.same_v2(&tag));
        let size = w(json!({"en1_size": 5})).unwrap();
        assert!(!default.same_v1(&size) && default.same_v2(&size));
        let narrow = w(json!({"version_mask": "00ffe000"})).unwrap();
        assert!(!default.same_v1(&narrow) && default.same_v2(&narrow));
        let fixed = w(json!({"version_mask": "0"})).unwrap();
        assert!(!default.same_v1(&fixed) && !default.same_v2(&fixed));
    }

    #[test]
    fn same_work_for_stratum_v2() {
        let tpl = json!({"height": 1000, "version": 0x20000000, "previousblockhash": "11".repeat(32), "bits": "1d00ffff",
            "curtime": 1795970000u64, "mintime": 1795960000u64, "coinbasevalue": 312_500_000u64,
            "transactions": [{"data": "00", "txid": "22".repeat(32), "hash": "22".repeat(32), "fee": 0}],
            "default_witness_commitment": "6a24"});
        let wire = |v: Value| Arc::new(Wire::from_settings(&v, "Solo45").unwrap());
        let default = wire(json!({}));
        let job = |t: &Value, w: &Arc<Wire>| Job::new("a", t, w, &mut TxCache::new()).unwrap();
        let first = job(&tpl, &default);
        let with = |k: &str, v: Value| {
            let mut t = tpl.clone();
            t[k] = v;
            job(&t, &default)
        };
        // a later time or other Stratum V1 sizes: the same work
        assert!(first.same_work_v2(&with("curtime", json!(1795970021u64))));
        assert!(first.same_work_v2(&first.rewired("b", &wire(json!({"en1_size": 3, "en2_size": 7})))));
        // anything that is in the block: other work
        assert!(!first.same_work_v2(&first.rewired("b", &wire(json!({"coinbase_tag": "other"})))));
        for (k, v) in [
            ("height", json!(1001)),
            ("version", json!(0x20000002)),
            ("previousblockhash", json!("33".repeat(32))),
            ("bits", json!("1c00ffff")),
            ("coinbasevalue", json!(312_500_001u64)),
            ("default_witness_commitment", json!("6a25")),
            (
                "transactions",
                json!([{"data": "00", "txid": "44".repeat(32), "hash": "44".repeat(32), "fee": 0}]),
            ),
            ("transactions", json!([])),
        ] {
            assert!(!first.same_work_v2(&with(k, v)), "{}", k);
        }
    }

    /// Every extranonce size with the shortest and longest message, now and at far-off heights: the coinbase reads back
    /// as Bitcoin reads it, with the script inside the 100-byte limit and the extranonce where the miner puts it.
    #[test]
    fn every_size_gives_a_valid_coinbase() {
        use stratum_apps::stratum_core::bitcoin::{consensus::deserialize, Transaction};
        let spk = hex::decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        for height in [1u64, 16, 17, 127, 128, 978_112, 8_388_607, 8_388_608] {
            let tpl = json!({
                "height": height, "previousblockhash": "11".repeat(32), "version": 0x2000_0000i64, "bits": "207fffff",
                "curtime": 1795970000u64, "mintime": 1795960000u64, "coinbasevalue": 312_500_000u64, "transactions": [],
                "default_witness_commitment": format!("6a24aa21a9ed{}", "22".repeat(32)),
            });
            let base = Job::new("1", &tpl, &Arc::new(Wire::new("Solo45")), &mut TxCache::new()).unwrap();
            for tag in ["x".to_string(), "/Mined by Solo45/".into(), "x".repeat(MAX_TAG)] {
                for en1 in EN_SIZES {
                    for en2 in EN_SIZES {
                        let w = Arc::new(Wire {
                            tag: tag.clone(),
                            en1,
                            en2,
                            vmask: 0,
                        });
                        let j = base.rewired("2", &w);
                        assert_eq!(j.coinb1, Job::new("3", &tpl, &w, &mut TxCache::new()).unwrap().coinb1);
                        let mut cb = j.coinb1.clone();
                        cb.extend(vec![0xa1; en1]);
                        cb.extend(vec![0xb2; en2]);
                        cb.extend(j.coinb2(&spk));
                        let tx: Transaction = deserialize(&cb).unwrap();
                        let s = tx.input[0].script_sig.as_bytes();
                        assert!((2..=100).contains(&s.len()), "{} bytes", s.len());
                        assert!(s.starts_with(&bip34_push(height)));
                        assert!(s.ends_with(&[vec![(en1 + en2) as u8], vec![0xa1; en1], vec![0xb2; en2]].concat()));
                        assert!(s.windows(tag.len()).any(|x| x == tag.as_bytes()));
                        assert_eq!(tx.output[0].script_pubkey.as_bytes(), &spk[..]);
                    }
                }
            }
        }
    }
}
