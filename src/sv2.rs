//! Stratum V2 for Solo45SV2: an encrypted (Noise) mining port with extended channels, built on the Stratum V2
//! reference implementation's crates (stratum-core / stratum-apps from crates.io): their Noise handshake and framing,
//! their message types, and their pool-side extended channel (`channels_sv2`), which builds each channel's jobs,
//! checks shares, catches duplicates and stale work, and spots blocks.
//!
//! Core feeds every job it makes (the same work its Stratum V1 miners get, after the template policy) into each
//! channel as a Template Distribution `NewTemplate`: a new block's job as a future template followed by
//! `SetNewPrevHash`, later jobs for the same block as immediate templates. Found blocks are rebuilt from Core's own
//! job (its transactions) and go through the same save-first, resend-while-the-node-is-down path as V1 blocks.
//! SV2 miners show on the API and status page like V1 miners, with "sv2" in their agent.
//!
//! Found blocks do not depend on the library's verdict: every share is first hashed here, from the exact bytes its
//! job went out with, and one that meets the network target goes to the node whatever the library then says about the
//! share (stale, over a limit, ...): the node alone judges a block, as on the V1 port. The node also checks the bytes
//! SV2 miners were sent (Pool::check_sv2_job), as it checks every V1 job.
//!
//! Extended channels (AxeOS "extended", the reference Translator Proxy in front of SV1 miners) and standard channels
//! (header-only mining: Braiins OS, AxeOS "standard") are both offered.

use crate::job::{Job, Wire};
use crate::log;
use crate::pool::{Ctl, NewJob, Payout, Pool, WorkerHandle, WorkerInfo, MAX_DIFF};
use crate::util::{bip34_push, fmt_diff, hash_diff, hash_meets, now_f, sha256d, sig3};
use anyhow::{anyhow, Context, Result};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use stratum_apps::key_utils::{Secp256k1PublicKey, Secp256k1SecretKey};
use stratum_apps::network_helpers::noise_stream::{NoiseTcpStream, NoiseTcpWriteHalf};
use stratum_apps::stratum_core::bitcoin::{Amount, ScriptBuf, Target, TxOut};
use stratum_apps::stratum_core::channels_sv2::{
    extranonce_manager::ExtranonceAllocator,
    server::{
        extended::ExtendedChannel,
        share_accounting::{ShareValidationError, ShareValidationResult},
        standard::StandardChannel,
    },
};
use stratum_apps::stratum_core::common_messages_sv2::{
    has_work_selection, Protocol, SetupConnectionErrorOwned, SetupConnectionSuccess,
};
use stratum_apps::stratum_core::mining_sv2::{
    OpenExtendedMiningChannelSuccessOwned, OpenMiningChannelErrorOwned, OpenStandardMiningChannelSuccessOwned,
    SetNewPrevHashOwned as SetNewPrevHashMp, SetTargetOwned, SubmitSharesErrorOwned, SubmitSharesExtendedOwned,
    SubmitSharesStandardOwned, SubmitSharesSuccessOwned,
};
use stratum_apps::stratum_core::noise_sv2::Responder;
use stratum_apps::stratum_core::parsers_sv2::{
    parse_message_frame_with_tlvs, AnyMessageOwned, CommonMessagesOwned, MiningOwned,
};
use stratum_apps::stratum_core::template_distribution_sv2::{
    NewTemplateOwned, SetNewPrevHashOwned as SetNewPrevHashTdp,
};
use stratum_apps::utils::types::OutboundFrame;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, watch};

const SV2_VERSION: u16 = 2;
const SERVER_TAG: u8 = 0x45; // first extranonce byte on this pool ("45")
const MAX_CHANNELS: u32 = 65_536; // 2 bytes of channel index
pub const CLIENT_EXTRANONCE: u8 = 16; // the space each channel rolls itself (what the reference pool gives)
const SHARE_BATCH: usize = 1; // acknowledge every share (small fleets: no reason to batch)
const CERT_VALIDITY_S: u64 = 365 * 24 * 3600;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CHANNELS_PER_CONN: usize = 256;
/// Older jobs of the same block a channel still takes shares on (the V1 port keeps as many; the library's default is 16).
const PAST_JOBS: usize = crate::pool::MAX_JOBS;

/// The pool's Stratum V2 authority key (kept in the data folder), whose public half miners and proxies can pin.
pub struct Authority {
    pub public: Secp256k1PublicKey,
    secret: String, // base58check, as the reference tools write it
}

/// Base58Check (payload + the first 4 bytes of its double SHA-256), the reference tools' key format.
fn base58check(payload: &[u8]) -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut data = payload.to_vec();
    data.extend_from_slice(&crate::util::sha256d(payload)[..4]);
    let mut digits: Vec<u8> = Vec::new(); // base 58, least significant first
    for &byte in &data {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let zeros = data.iter().take_while(|b| **b == 0).count();
    std::iter::repeat_n(b'1', zeros)
        .chain(digits.iter().rev().map(|d| ALPHABET[*d as usize]))
        .map(|c| c as char)
        .collect()
}

impl Authority {
    /// Load sv2-authority.json from the data folder, or make a new key the first time.
    pub fn load_or_create(data_dir: &str) -> Result<Authority> {
        let path = format!("{}/sv2-authority.json", data_dir);
        let parse = |s: &str| {
            s.parse::<Secp256k1SecretKey>()
                .map_err(|e| anyhow!("authority secret: {:?}", e))
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let v: serde_json::Value = serde_json::from_str(&text).context("sv2-authority.json")?;
                let secret = v["secret"].as_str().unwrap_or("").to_string();
                let public = Secp256k1PublicKey::from(parse(&secret)?);
                return Ok(Authority { public, secret });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            // never replace a key that is there but can't be read right now: miners pin it
            Err(e) => return Err(e).context("reading sv2-authority.json"),
        }
        // 32 random bytes from the operating system (a valid secret key unless astronomically unlucky: try again)
        let secret = loop {
            let mut b = [0u8; 32];
            std::io::Read::read_exact(
                &mut std::fs::File::open("/dev/urandom").context("/dev/urandom")?,
                &mut b,
            )?;
            let s = base58check(&b);
            if parse(&s).is_ok() {
                break s;
            }
        };
        let public = Secp256k1PublicKey::from(parse(&secret)?);
        let body = serde_json::json!({"secret": secret, "public": public.to_string()}).to_string();
        let tmp = format!("{}.tmp", path);
        let save = || -> std::io::Result<()> {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(body.as_bytes())?;
            f.sync_all()?; // a power cut leaves either no key or the whole key
            std::fs::rename(&tmp, &path)
        };
        save().context("saving sv2-authority.json")?;
        log!("INFO", "Stratum V2: made a new authority key (public {})", public);
        Ok(Authority { public, secret })
    }

    fn responder(&self) -> Result<Box<Responder>> {
        let secret = self
            .secret
            .parse::<Secp256k1SecretKey>()
            .map_err(|e| anyhow!("authority secret: {:?}", e))?;
        Responder::from_authority_kp(
            &self.public.into_bytes(),
            &secret.into_bytes(),
            Duration::from_secs(CERT_VALIDITY_S),
        )
        .map_err(|e| anyhow!("noise responder: {:?}", e))
    }
}

pub struct Sv2 {
    pub authority: Authority,
    allocator: Mutex<ExtranonceAllocator>,
}

impl Sv2 {
    pub fn new(data_dir: &str) -> Result<Arc<Sv2>> {
        let allocator = ExtranonceAllocator::new(vec![SERVER_TAG], 1 + 2 + CLIENT_EXTRANONCE, MAX_CHANNELS)
            .map_err(|e| anyhow!("extranonce allocator: {:?}", e))?;
        Ok(Arc::new(Sv2 {
            authority: Authority::load_or_create(data_dir)?,
            allocator: Mutex::new(allocator),
        }))
    }
}

/// Open the Stratum V2 port, trying every 2 s for as long as something else has it; the log says so once (`said`: it has).
pub async fn open_port(port: u16, mut said: bool) -> TcpListener {
    loop {
        match TcpListener::bind(("0.0.0.0", port)).await {
            Ok(l) => return l,
            Err(e) => {
                if !said {
                    log!("WARNING", "opening the Stratum V2 port: {} (trying on)", e);
                    said = true;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

/// Take Stratum V2 miners; while the pool pauses Stratum V2 (Pool::check_sv2_job) the port is really closed, so that
/// miners (and their checks whether the main pool is back) see it down and stay on their backup pools.
pub async fn serve(pool: Arc<Pool>, sv2: Arc<Sv2>, listener: TcpListener) {
    let mut pause = pool.sv2_pause.subscribe();
    let mut listener = listener;
    loop {
        let until = *pause.borrow_and_update();
        if let Some(until) = until {
            drop(listener);
            tokio::time::sleep(Duration::from_secs_f64((until - now_f()).clamp(0.0, 86400.0))).await;
            listener = open_port(pool.cfg.sv2_port, false).await;
            pool.sv2_pause.send_replace(None);
            log!(
                "INFO",
                "the Stratum V2 port is open again; the node checks its first block at once"
            );
            continue;
        }
        let accepted = tokio::select! {
            a = listener.accept() => a,
            _ = pause.changed() => continue,
        };
        match accepted {
            Ok((stream, peer)) => {
                if !pool.conn_open(peer.ip()) {
                    continue; // same per-address limit as the V1 port
                }
                let (pool, sv2) = (pool.clone(), sv2.clone());
                tokio::spawn(async move {
                    if let Err(e) = connection(pool.clone(), sv2, stream, peer).await {
                        if e.is::<Probe>() {
                            pool.sv2_probe(&peer.ip().to_string());
                        } else {
                            log!("INFO", "Stratum V2 {}: {:#}", peer.ip(), e);
                        }
                    }
                    pool.conn_close(peer.ip());
                });
            }
            Err(e) => {
                log!("WARNING", "Stratum V2 accept failed: {}", e);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// A channel's reference state: extended (the miner builds its own coinbase/merkle root: proxies, AxeOS
/// "extended") or standard (header-only mining: Braiins OS, AxeOS "standard").
enum Ch {
    Ext(ExtendedChannel),
    Std(StandardChannel),
}

/// Run the same expression on either kind of channel (their APIs match).
macro_rules! on {
    ($ch:expr, $x:ident => $e:expr) => {
        match $ch {
            Ch::Ext($x) => $e,
            Ch::Std($x) => $e,
        }
    };
}

enum Sub {
    Ext(SubmitSharesExtendedOwned),
    Std(SubmitSharesStandardOwned),
}

/// A channel's vardiff window: accepted shares and their work since `start`, and a change waiting for a second window.
#[derive(Clone, Copy, Debug)]
struct Vd {
    start: f64,
    count: u32,
    work: f64,
    pending: Option<(i32, f64)>,
}

impl Vd {
    fn new(now: f64) -> Vd {
        Vd {
            start: now,
            count: 0,
            work: 0.0,
            pending: None,
        }
    }
}

/// The Stratum V1 port's vardiff (stratum.rs, pool.py) for one SV2 channel, instead of the reference vardiff, which
/// judged every minute after 12 shares (rejected ones too) and kept a channel's difficulty moving: judged after 40
/// accepted shares or 10 minutes (or after 12 share intervals with no share at all, at least 3 minutes); changes under
/// x1.5 are ignored; a change under x4 must show in two windows in a row (then the geometric mean of both is used).
/// `diff` is the channel's difficulty now, `target_s` its seconds per share. Returns the new difficulty, if any.
fn calm_vardiff(vd: &mut Vd, diff: f64, target_s: f64, now: f64, min_diff: f64) -> Option<f64> {
    let elapsed = now - vd.start;
    let far_too_high = vd.count == 0 && elapsed >= (12.0 * target_s).max(180.0);
    if vd.count < 40 && elapsed < 600.0 && !far_too_high {
        return None;
    }
    let mut ideal = if vd.count > 0 {
        vd.work * target_s / elapsed.max(1.0)
    } else {
        diff / 4.0
    };
    ideal = ideal.max(diff / 8.0).min(diff * 16.0);
    ideal = sig3(ideal).max(min_diff).min(MAX_DIFF);
    *vd = Vd {
        start: now,
        count: 0,
        work: 0.0,
        pending: vd.pending,
    };
    let ratio = ideal / diff;
    if 1.0 / 1.5 < ratio && ratio < 1.5 {
        vd.pending = None;
        return None;
    }
    let direction = if ideal > diff { 1 } else { -1 };
    if !(far_too_high || ideal >= diff * 4.0 || ideal <= diff / 4.0) {
        match vd.pending {
            Some((d, prev)) if d == direction => ideal = sig3((ideal * prev).sqrt()),
            _ => {
                vd.pending = Some((direction, ideal));
                return None;
            }
        }
    }
    vd.pending = None;
    Some(ideal)
}

/// What a job went out to this channel with. `diff`: a share counts at its job's difficulty, never more, so shares a
/// miner still sends on older jobs after a difficulty rise don't count at the new one. The coinbase halves are the exact
/// bytes this channel's miner hashes (its extranonce prefix included, without the segwit parts): blocks are found and
/// rebuilt from them, and the node checks them. `address`: where that coinbase pays, which after a payout change is not
/// the channel's current address.
struct Sent {
    diff: f64,
    job: Arc<Job>,
    address: String,
    cb1: Vec<u8>,
    cb2: Vec<u8>,
    /// how many bytes the miner puts between them (0 on a standard channel)
    rolled: usize,
}

impl Sent {
    /// The header and coinbase a share stands for; None if its extranonce has the wrong size for the job.
    fn rebuild(&self, rolled: &[u8], version: u32, ntime: u32, nonce: u32) -> Option<([u8; 80], Vec<u8>)> {
        if rolled.len() != self.rolled {
            return None;
        }
        let cb = [&self.cb1, rolled, &self.cb2].concat();
        Some((self.job.header(&cb, version, ntime, nonce), cb))
    }
}

/// One channel on a connection: the reference channel state plus the miner as the pool shows it.
struct Chan {
    ch: Ch,
    vd: Vd, // vardiff window (calm_vardiff)
    worker_id: u64,
    info: Arc<Mutex<WorkerInfo>>,
    name: String,
    address: String,
    spk: Vec<u8>,
    tip: String, // the block this channel's jobs build on (prev hash, display hex)
    fixed: bool, // a fixed difficulty set for this miner (API override): no vardiff
    /// the newest job this channel was given
    last_job: Option<Arc<Job>>,
    /// what each job went out with (see Sent)
    sent: HashMap<u32, Sent>,
    /// hashes of blocks already handed to the node, so a share sent twice isn't submitted twice
    blocks: HashSet<[u8; 32]>,
    /// a new channel's first shares (when, count, work): if they flood in, the difficulty goes up at once instead of
    /// waiting for the next minute's vardiff (Braiins OS reports a tiny hashrate when it connects)
    early: (f64, u32, f64),
}

struct Conn {
    pool: Arc<Pool>,
    sv2: Arc<Sv2>,
    w: NoiseTcpWriteHalf,
    ip: String,
    agent: String,
    chans: HashMap<u32, Chan>,
    next_channel: u32,
    /// the block message and version rolling this miner was set up with
    wire: Arc<Wire>,
    /// difficulty changes from the API (per-miner overrides), tagged with the channel they are for
    ctl_tx: mpsc::UnboundedSender<(u32, f64)>,
}

impl Drop for Conn {
    fn drop(&mut self) {
        let mut ws = self.pool.workers.lock();
        for c in self.chans.values() {
            ws.remove(&c.worker_id);
        }
    }
}

async fn connection(pool: Arc<Pool>, sv2: Arc<Sv2>, stream: TcpStream, peer: SocketAddr) -> Result<()> {
    let mut pause = pool.sv2_pause.subscribe();
    pause.mark_changed(); // seen at once if the port closed just now
    stream.set_nodelay(true).ok();
    let noise = NoiseTcpStream::accept(stream, sv2.authority.responder()?, HANDSHAKE_TIMEOUT)
        .await
        .map_err(|e| anyhow!("noise handshake failed: {:?}", e))?;
    let (mut r, w) = noise.into_split();
    // the reader is not cancel-safe inside select!, so it runs on its own and hands over whole frames
    let (ftx, mut frx) = mpsc::channel(64);
    let reader = tokio::spawn(async move {
        while let Ok(f) = r.read_frame().await {
            if ftx.send(f).await.is_err() {
                break;
            }
        }
    });
    let (ctl_tx, mut ctl_rx) = mpsc::unbounded_channel();
    let mut c = Conn {
        pool: pool.clone(),
        sv2,
        w,
        ip: peer.ip().to_string(),
        agent: "sv2".into(),
        chans: HashMap::new(),
        next_channel: 1,
        wire: pool.wire(),
        ctl_tx,
    };
    let result = c.run(&mut frx, &mut ctl_rx, &mut pause).await;
    reader.abort();
    if !c.chans.is_empty() {
        let names: Vec<&str> = c.chans.values().map(|ch| ch.name.as_str()).collect();
        log!("INFO", "disconnected {} (Stratum V2: {})", c.ip, names.join(", "));
    }
    result
}

/// A connection closed after the handshake, before its first message: Braiins OS tests its pools like this.
#[derive(Debug)]
struct Probe;

impl std::fmt::Display for Probe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("closed before SetupConnection")
    }
}

impl std::error::Error for Probe {}

/// SetupConnection's flag bit for "I choose the transactions myself".
const REQUIRES_WORK_SELECTION: u32 = 0b10;
/// ... for "I must roll version bits", and the answer's flag for "don't roll them" (the owner's version mask is 0).
const REQUIRES_VERSION_ROLLING: u32 = 0b100;
const REQUIRES_FIXED_VERSION: u32 = 0b1;
/// A connection that sends nothing for this long is closed (V1's rule).
const IDLE_S: u64 = 900;
/// A connection that opens no mining channel within this long is closed (V1 gives an unauthorized miner 2 minutes).
const NO_CHANNEL_S: u64 = 120;
/// A job with the same work as the one a channel has is not sent for this long; then it is, so a miner that wants to
/// hear of a job now and then never waits longer (the refresh interval is at most 120 s).
const SAME_JOB_S: u64 = 300;

impl Conn {
    async fn send(&mut self, m: AnyMessageOwned) -> Result<()> {
        let f = OutboundFrame::from_message(m).map_err(|e| anyhow!("encode: {:?}", e))?;
        tokio::time::timeout(Duration::from_secs(10), self.w.write_frame(f))
            .await
            .map_err(|_| anyhow!("send timed out"))?
            .map_err(|e| anyhow!("send: {:?}", e))
    }

    async fn send_mining(&mut self, m: MiningOwned) -> Result<()> {
        self.send(AnyMessageOwned::Mining(m)).await
    }

    async fn run(
        &mut self,
        frx: &mut mpsc::Receiver<stratum_apps::utils::types::InboundFrame>,
        ctl_rx: &mut mpsc::UnboundedReceiver<(u32, f64)>,
        pause: &mut watch::Receiver<Option<f64>>,
    ) -> Result<()> {
        // 1. SetupConnection, within 10 s
        let mut f = tokio::time::timeout(Duration::from_secs(10), frx.recv())
            .await
            .map_err(|_| anyhow!("no SetupConnection"))?
            .ok_or(Probe)?;
        let header = f.header();
        let (msg, _) =
            parse_message_frame_with_tlvs(header, f.payload(), &[]).map_err(|e| anyhow!("parse: {:?}", e))?;
        let msg = msg.into_owned();
        let AnyMessageOwned::Common(CommonMessagesOwned::SetupConnection(s)) = msg else {
            return Err(anyhow!("the first message wasn't SetupConnection"));
        };
        // a client that must choose its own transactions (REQUIRES_WORK_SELECTION: job declaration) is told at once that
        // this pool doesn't offer that, so it can go to its next pool instead of sending jobs nobody answers
        let work_selection = has_work_selection(s.flags);
        let fixed_version = self.wire.vmask == 0;
        let must_roll = fixed_version && s.flags & REQUIRES_VERSION_ROLLING != 0;
        let wrong_version = s.min_version > SV2_VERSION || s.max_version < SV2_VERSION;
        if s.protocol != Protocol::MiningProtocol || wrong_version || work_selection || must_roll {
            let (code, flags) = if s.protocol != Protocol::MiningProtocol {
                ("unsupported-protocol", 0)
            } else if wrong_version {
                ("protocol-version-mismatch", 0)
            } else {
                (
                    "unsupported-feature-flags",
                    REQUIRES_WORK_SELECTION * work_selection as u32 + REQUIRES_VERSION_ROLLING * must_roll as u32,
                )
            };
            let e = SetupConnectionErrorOwned {
                flags,
                error_code: code.to_string().try_into().unwrap(),
            };
            let _ = self.send(AnyMessageOwned::Common(e.into())).await;
            return Err(anyhow!("SetupConnection refused: {}", code));
        }
        let clean = |s: &str| s.chars().filter(|c| !c.is_control()).take(40).collect::<String>();
        self.agent = format!(
            "sv2/{}/{}",
            clean(&s.vendor.as_utf8_or_hex()),
            clean(&s.firmware.as_utf8_or_hex())
        );
        let ok = SetupConnectionSuccess {
            used_version: SV2_VERSION,
            flags: REQUIRES_FIXED_VERSION * fixed_version as u32,
        }; // standard and extended channels
        self.send(AnyMessageOwned::Common(ok.into())).await?;

        // 2. channels, shares, jobs and vardiff
        let mut jobs = self.pool.job_tx.subscribe();
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.tick().await;
        let (started, mut last_rx) = (tokio::time::Instant::now(), tokio::time::Instant::now());
        loop {
            tokio::select! {
                f = frx.recv() => {
                    let Some(mut f) = f else { return Ok(()) };
                    last_rx = tokio::time::Instant::now();
                    let header = f.header();
                    let msg = match parse_message_frame_with_tlvs(header, f.payload(), &[]) {
                        Ok((m, _)) => m.into_owned(),
                        Err(e) => return Err(anyhow!("parse: {:?}", e)),
                    };
                    self.handle(msg).await?;
                }
                j = jobs.recv() => {
                    let (job, flush) = match j {
                        Ok(NewJob { job, flush, .. }) => (job, flush),
                        Err(broadcast::error::RecvError::Lagged(_)) => match self.pool.current() { Some(j) => (j, false), None => continue },
                        Err(broadcast::error::RecvError::Closed) => return Ok(()),
                    };
                    if !self.wire.same_v2(&self.pool.wire()) {
                        // fixed when a channel opens: the miner gets the new setting when it reconnects
                        return Err(anyhow!("the block message or version rolling setting was changed"));
                    }
                    let ids: Vec<u32> = self.chans.keys().copied().collect();
                    let new_block = self.chans.values().any(|c| c.tip != job.prev_hex);
                    for id in &ids {
                        self.push_job(*id, &job, flush).await?;
                    }
                    if new_block && !ids.is_empty() {
                        // the new block's work is out on every SV2 channel of this connection
                        self.pool.note_sv2_switch(job.height, job.created.elapsed().as_millis() as u64, ids.len());
                    }
                }
                Some((id, diff)) = ctl_rx.recv() => self.set_difficulty(id, diff).await?,
                Ok(()) = pause.changed() => {
                    if pause.borrow_and_update().is_some() {
                        return Err(anyhow!("closed: the node refuses Stratum V2 blocks; the miner should use its backup pool"));
                    }
                }
                _ = tick.tick() => {
                    // like V1: 15 minutes of silence ends a connection, and one that opens no channel gets 2 minutes
                    if last_rx.elapsed() >= Duration::from_secs(IDLE_S) {
                        return Err(anyhow!("nothing heard for {} min", IDLE_S / 60));
                    }
                    if self.chans.is_empty() && started.elapsed() >= Duration::from_secs(NO_CHANNEL_S) {
                        return Err(anyhow!("no channel opened in {} s", NO_CHANNEL_S));
                    }
                    self.vardiff().await?
                }
            }
        }
    }

    async fn handle(&mut self, msg: AnyMessageOwned) -> Result<()> {
        match msg {
            AnyMessageOwned::Mining(MiningOwned::OpenExtendedMiningChannel(m)) => {
                let user = m.user_identity.as_utf8_or_hex();
                let max_target = Target::from_le_bytes(m.max_target.to_array());
                self.open_channel(
                    true,
                    m.request_id,
                    user,
                    m.nominal_hash_rate,
                    max_target,
                    m.min_extranonce_size as usize,
                )
                .await
            }
            AnyMessageOwned::Mining(MiningOwned::OpenStandardMiningChannel(m)) => {
                let user = m.user_identity.as_utf8_or_hex();
                let max_target = Target::from_le_bytes(m.max_target.to_array());
                self.open_channel(
                    false,
                    m.get_request_id_as_u32(),
                    user,
                    m.nominal_hash_rate,
                    max_target,
                    0,
                )
                .await
            }
            AnyMessageOwned::Mining(MiningOwned::SubmitSharesExtended(s)) => self.share(Sub::Ext(s)).await,
            AnyMessageOwned::Mining(MiningOwned::SubmitSharesStandard(s)) => self.share(Sub::Std(s)).await,
            AnyMessageOwned::Mining(MiningOwned::UpdateChannel(u)) => {
                let Some(c) = self.chans.get_mut(&u.channel_id) else {
                    return Ok(());
                };
                if c.fixed {
                    // a fixed difficulty from the API stays: repeat it instead of following the miner's hashrate
                    let t = *on!(&c.ch, x => x.get_target());
                    let id = u.channel_id;
                    return self
                        .send_mining(MiningOwned::SetTarget(SetTargetOwned {
                            channel_id: id,
                            target: t.to_le_bytes().into(),
                        }))
                        .await;
                }
                let max = Target::from_le_bytes(u.max_target.to_array());
                // the miner's own hashrate report, but never under the pool's minimum difficulty
                let spm = on!(&c.ch, x => x.get_shares_per_minute()) as f64;
                let rate = u.nominal_hash_rate.max(rate_for(self.pool.cfg.min_diff, spm));
                if on!(&mut c.ch, x => x.update_channel(rate, Some(max)).is_ok()) {
                    let t = *on!(&c.ch, x => x.get_target());
                    c.info.lock().diff = t.difficulty_float();
                    c.vd = Vd::new(now_f());
                    let id = u.channel_id;
                    self.send_mining(MiningOwned::SetTarget(SetTargetOwned {
                        channel_id: id,
                        target: t.to_le_bytes().into(),
                    }))
                    .await?;
                }
                Ok(())
            }
            AnyMessageOwned::Mining(MiningOwned::CloseChannel(c)) => {
                if let Some(ch) = self.chans.remove(&c.channel_id) {
                    self.pool.workers.lock().remove(&ch.worker_id);
                    log!(
                        "INFO",
                        "{} {} closed its Stratum V2 channel {}",
                        self.ip,
                        ch.name,
                        c.channel_id
                    );
                }
                Ok(())
            }
            _ => Ok(()), // nothing else is expected from a miner; ignore rather than drop the connection
        }
    }

    /// OpenExtendedMiningChannel / OpenStandardMiningChannel: payout, extranonce prefix, the reference channel, the
    /// reply, the miner on the API, and its first job.
    async fn open_channel(
        &mut self,
        extended: bool,
        request_id: u32,
        user: String,
        nominal: f32,
        max_target: Target,
        min_extranonce: usize,
    ) -> Result<()> {
        let user: String = user.chars().filter(|c| !c.is_control()).take(120).collect();
        let refuse = |code: &str| {
            MiningOwned::OpenMiningChannelError(OpenMiningChannelErrorOwned {
                request_id,
                error_code: code.to_string().try_into().unwrap(),
            })
        };
        if self.chans.len() >= MAX_CHANNELS_PER_CONN {
            return self.send_mining(refuse("max-channels-reached")).await;
        }
        let (address, spk) = match self.pool.payout_for(&user).await {
            Payout::To(address, spk) => (address, spk),
            Payout::NoAddress => {
                log!(
                    "INFO",
                    "refused {} {} (Stratum V2): no payout address yet",
                    self.ip,
                    user
                );
                return self.send_mining(refuse("unknown-user")).await;
            }
            Payout::NoAnswer => {
                log!(
                    "INFO",
                    "refused {} {} (Stratum V2) for now: the node can't check the address in its username (down, \
                              starting or slow); the miner will try again",
                    self.ip,
                    user
                );
                return self.send_mining(refuse("unknown-user")).await;
            }
        };
        let allocated = {
            let mut a = self.sv2.allocator.lock();
            if extended {
                a.allocate_extended(min_extranonce)
            } else {
                a.allocate_standard()
            }
        };
        let prefix = match allocated {
            Ok(p) => p,
            Err(e) => {
                log!("WARNING", "Stratum V2 {}: extranonce: {:?}", self.ip, e);
                return self.send_mining(refuse("min-extranonce-size-too-large")).await;
            }
        };
        let channel_id = self.next_channel;
        self.next_channel += 1;
        // the miner as the API shows it: name after the first dot, like V1 usernames
        let name = user
            .split_once('.')
            .map(|(_, n)| n.to_string())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| if user.is_empty() { self.ip.clone() } else { user.clone() });
        // per-miner settings, like V1: a share time (shares per minute) and a fixed difficulty
        let ov = self.pool.override_for(&name);
        let share_s = ov["share_seconds"]
            .as_f64()
            .unwrap_or(self.pool.cfg.share_seconds)
            .clamp(1.0, 300.0);
        let spm = (60.0 / share_s) as f32;
        let fixed_diff = ov["diff"].as_f64();
        let tag = self.wire.tag.clone();
        let made = if extended {
            ExtendedChannel::new_for_pool(
                channel_id,
                user.clone(),
                prefix,
                max_target,
                nominal,
                self.wire.vmask != 0,
                CLIENT_EXTRANONCE as u16,
                SHARE_BATCH,
                spm,
                tag,
                Some(PAST_JOBS),
            )
            .map(Ch::Ext)
            .map_err(|e| format!("{:?}", e))
        } else {
            StandardChannel::new_for_pool(
                channel_id,
                user.clone(),
                prefix,
                max_target,
                nominal,
                SHARE_BATCH,
                spm,
                tag,
                Some(PAST_JOBS),
            )
            .map(Ch::Std)
            .map_err(|e| format!("{:?}", e))
        };
        let mut ch = match made {
            Ok(ch) => ch,
            Err(e) => {
                log!("INFO", "refused {} {} (Stratum V2): {}", self.ip, user, e);
                return self
                    .send_mining(refuse(if e.contains("Target") {
                        "max-target-out-of-range"
                    } else {
                        "invalid-nominal-hashrate"
                    }))
                    .await;
            }
        };
        // start at the fixed difficulty, or where this miner left off (like V1's remembered difficulty), instead of the
        // miner's own guess: a difficulty is a hashrate at this channel's share rate, which the channel turns into a target
        let start = fixed_diff.or_else(|| self.pool.remembered_diff(&name));
        // a miner new to this pool: its own hashrate guess, but never under the V1 port's start difficulty
        let floor = self.pool.cfg.start_diff;
        let guess = on!(&ch, x => x.get_target().difficulty_float());
        let start = start.or(if guess < floor { Some(floor) } else { None });
        if let Some(d) = start {
            let h = rate_for(d, spm as f64);
            if on!(&mut ch, x => x.update_channel(h, None).is_err()) {
                log!(
                    "INFO",
                    "{} (Stratum V2): couldn't start at difficulty {} (outside what the miner allows)",
                    name,
                    fmt_diff(d)
                );
            }
        }
        let ok = match &ch {
            Ch::Ext(c) => MiningOwned::OpenExtendedMiningChannelSuccess(OpenExtendedMiningChannelSuccessOwned {
                request_id,
                channel_id,
                target: c.get_target().to_le_bytes().into(),
                extranonce_size: c.get_rollable_extranonce_size(),
                extranonce_prefix: c
                    .get_extranonce_prefix()
                    .to_vec()
                    .try_into()
                    .map_err(|e| anyhow!("{:?}", e))?,
                group_channel_id: 0,
            }),
            Ch::Std(c) => MiningOwned::OpenStandardMiningChannelSuccess(OpenStandardMiningChannelSuccessOwned {
                request_id,
                channel_id,
                target: c.get_target().to_le_bytes().into(),
                extranonce_prefix: c
                    .get_extranonce_prefix()
                    .to_vec()
                    .try_into()
                    .map_err(|e| anyhow!("{:?}", e))?,
                group_channel_id: 0,
            }),
        };
        self.send_mining(ok).await?;
        let diff = on!(&ch, x => x.get_target().difficulty_float());
        let kind = if extended { "extended" } else { "standard" };
        {
            let mut info = WorkerInfo::new(&self.ip, now_f());
            info.name = name.clone();
            info.user = user.clone();
            info.agent = self.agent.clone();
            info.address = address.clone();
            info.spk = spk.clone();
            info.diff = diff;
            info.protocol = if extended { "SV2 extended" } else { "SV2 standard" };
            let info = Arc::new(Mutex::new(info));
            let worker_id = self.pool.next_worker_id();
            // difficulty changes from the API reach this connection tagged with the channel
            let (ctl_tx, mut ctl_rx) = mpsc::unbounded_channel::<Ctl>();
            let conn_tx = self.ctl_tx.clone();
            tokio::spawn(async move {
                while let Some(Ctl::SetDiff(d)) = ctl_rx.recv().await {
                    if conn_tx.send((channel_id, d)).is_err() {
                        break;
                    }
                }
            });
            self.pool.workers.lock().insert(
                worker_id,
                WorkerHandle {
                    info: info.clone(),
                    ctl: ctl_tx,
                },
            );
            self.chans.insert(
                channel_id,
                Chan {
                    ch,
                    vd: Vd::new(now_f()),
                    worker_id,
                    info,
                    name: name.clone(),
                    address: address.clone(),
                    spk,
                    tip: String::new(),
                    fixed: fixed_diff.is_some(),
                    last_job: None,
                    sent: HashMap::new(),
                    blocks: HashSet::new(),
                    early: (now_f(), 0, 0.0),
                },
            );
            log!(
                "INFO",
                "authorized {} {} ({}, Stratum V2 {} channel {}) pays {}, difficulty {}{}",
                self.ip,
                name,
                self.agent,
                kind,
                channel_id,
                address,
                fmt_diff(diff),
                if fixed_diff.is_some() {
                    " (fixed)"
                } else if start.is_some() {
                    " (remembered)"
                } else {
                    ""
                }
            );
        }
        if let Some(job) = self.pool.current() {
            self.push_job(channel_id, &job, false).await?;
        }
        Ok(())
    }

    /// Give one channel a Core job: a new block's job as a future template plus SetNewPrevHash, otherwise as an
    /// immediate job for the block it is already on. When the earlier work must not be used any more (`flush`: the
    /// node refused that job), the job goes out like a new block's, with SetNewPrevHash for the same block: the miner
    /// drops its old jobs, and shares on them are refused as stale (V1's clean_jobs). A payout change does NOT flush:
    /// the new job (new address) becomes the active one at once, but a late share on an older job is still accepted,
    /// and if it is a block it is still submitted (it pays the old address), as on V1. Flushing there would refuse a
    /// real block found in the moment of the change.
    async fn push_job(&mut self, channel_id: u32, job: &Arc<Job>, flush: bool) -> Result<()> {
        let Some(c) = self.chans.get_mut(&channel_id) else {
            return Ok(());
        };
        let (spk, address) = {
            let i = c.info.lock();
            (i.spk.clone(), i.address.clone())
        };
        // a new payout address (set on the page, or the default address now enforced) reaches this channel's next job
        let repay = !spk.is_empty() && spk != c.spk;
        if repay {
            log!("INFO", "{} {}: Stratum V2 work now pays {}", self.ip, c.name, address);
            c.spk = spk;
            c.address = address;
        }
        let new_block = c.tip != job.prev_hex || flush;
        if let Some(last) = c.last_job.as_ref().filter(|_| !flush && !repay) {
            // a channel opened while a job was on its way to everyone already has that one, or the one after it
            if last.id == job.id || (self.pool.is_current(last) && !self.pool.is_current(job)) {
                return Ok(());
            }
            // the same work again (the node's template did not change, or only a Stratum V1 setting did): a miner given
            // it as a new job starts over and sends shares it already sent, so it stays on the job it has
            if !new_block && last.same_work_v2(job) && last.created.elapsed().as_secs() < SAME_JOB_S {
                // the node still gets its regular look at the work this channel is on
                let on_it = c.sent.values().find(|s| s.job.id == last.id);
                if let Some(s) = on_it {
                    let sample = [&s.cb1[..], &vec![0u8; s.rolled], &s.cb2].concat();
                    let (last, spk, extended) = (last.clone(), c.spk.clone(), matches!(c.ch, Ch::Ext(_)));
                    self.pool.check_sv2_job(&last, sample, spk, extended);
                }
                return Ok(());
            }
        }
        c.last_job = Some(job.clone());
        let fed = feed(&mut c.ch, channel_id, job, &c.spk, new_block)?;
        c.tip = job.prev_hex.clone();
        let diff = on!(&c.ch, x => x.get_target().difficulty_float());
        // kept while a block on it can still count (V1's rule: this block's jobs and the one's before)
        c.sent.retain(|_, s| s.job.height + 1 >= job.height);
        while c.sent.len() > PAST_JOBS {
            let Some(oldest) = c.sent.keys().min().copied() else {
                break;
            };
            c.sent.remove(&oldest);
        }
        if c.blocks.len() > 1000 {
            c.blocks.clear(); // (only a test chain finds that many)
        }
        let sample = [&fed.cb1[..], &vec![0u8; fed.rolled], &fed.cb2].concat();
        c.sent.insert(
            fed.job_id,
            Sent {
                diff,
                job: job.clone(),
                address: c.address.clone(),
                cb1: fed.cb1,
                cb2: fed.cb2,
                rolled: fed.rolled,
            },
        );
        let (spk, extended) = (c.spk.clone(), matches!(c.ch, Ch::Ext(_)));
        for m in fed.messages {
            self.send_mining(m).await?;
        }
        // the miner has its work; now the node may look at what it was sent
        self.pool.check_sv2_job(job, sample, spk, extended);
        Ok(())
    }

    async fn share(&mut self, sub: Sub) -> Result<()> {
        let (channel_id, seq, job_id, version, ntime, nonce) = match &sub {
            Sub::Ext(s) => (s.channel_id, s.sequence_number, s.job_id, s.version, s.ntime, s.nonce),
            Sub::Std(s) => (s.channel_id, s.sequence_number, s.job_id, s.version, s.ntime, s.nonce),
        };
        let bad_channel = SubmitSharesErrorOwned {
            channel_id,
            sequence_number: seq,
            error_code: "invalid-channel-id".to_string().try_into().unwrap(),
        };
        let Some(c) = self.chans.get_mut(&channel_id) else {
            return self.send_mining(MiningOwned::SubmitSharesError(bad_channel)).await;
        };
        let now_diff = on!(&c.ch, x => x.get_target().difficulty_float());
        let credit = c.sent.get(&job_id).map_or(now_diff, |s| s.diff.min(now_diff));
        // is it a block? Decided here, before the library's own rules: whatever is wrong with it as a share, a hash that
        // meets the network target goes to the node
        let rolled = match &sub {
            Sub::Ext(s) => s.extranonce.as_bytes().to_vec(),
            Sub::Std(_) => Vec::new(),
        };
        let mut block: Option<f64> = None;
        if let Some(s) = c.sent.get(&job_id) {
            if let Some((header, cb)) = s.rebuild(&rolled, version, ntime, nonce) {
                let h = sha256d(&header);
                if hash_meets(&h, &s.job.target) && c.blocks.insert(h) {
                    let share_diff = hash_diff(&h);
                    block = Some(share_diff);
                    tokio::spawn(self.pool.clone().found_block(
                        c.name.clone(),
                        self.ip.clone(),
                        s.address.clone(),
                        s.job.clone(),
                        header,
                        cb,
                        share_diff,
                    ));
                }
            }
        }
        let res = match (&mut c.ch, sub) {
            (Ch::Ext(x), Sub::Ext(s)) => x.validate_share(s),
            (Ch::Std(x), Sub::Std(s)) => x.validate_share(s),
            _ => return self.send_mining(MiningOwned::SubmitSharesError(bad_channel)).await, // wrong kind for this channel
        };
        let now = now_f();
        let ok = |c: &Chan| {
            let a = on!(&c.ch, x => x.get_share_accounting());
            SubmitSharesSuccessOwned {
                channel_id,
                last_sequence_number: a.get_last_share_sequence_number(),
                new_submits_accepted_count: a.get_last_batch_accepted(),
                new_shares_sum: a.get_last_batch_work_sum(),
            }
        };
        match res {
            Ok(ShareValidationResult::Valid(hash)) => {
                let share_diff = library_diff(hash.as_ref());
                self.credit(channel_id, credit, share_diff, now, block.is_some());
                self.count_share(channel_id, credit);
                let m = ok(&self.chans[&channel_id]);
                self.send_mining(MiningOwned::SubmitSharesSuccess(m)).await?;
                self.early_retarget(channel_id, credit, now).await
            }
            Ok(ShareValidationResult::BlockFound(hash, template_id, coinbase)) => {
                let share_diff = library_diff(hash.as_ref());
                self.credit(channel_id, credit, share_diff, now, true);
                self.count_share(channel_id, credit);
                if block.is_none() {
                    // the library sees a block our own test didn't (it can't happen while both hash the same bytes):
                    // submit it from the library's coinbase rather than lose it
                    let c = &self.chans[&channel_id];
                    let (name, address) = (c.name.clone(), c.address.clone());
                    let job = template_id.and_then(|t| self.pool.job(&format!("{:x}", t)));
                    match (job, legacy_coinbase(&coinbase)) {
                        (Some(job), Some(cb)) => {
                            log!(
                                "ERROR",
                                "Stratum V2 block from {} {} was only seen by the library's check",
                                self.ip,
                                name
                            );
                            let header = job.header(&cb, version, ntime, nonce);
                            tokio::spawn(self.pool.clone().found_block(
                                name,
                                self.ip.clone(),
                                address,
                                job,
                                header,
                                cb,
                                share_diff,
                            ));
                        }
                        _ => log!(
                            "CRITICAL",
                            "Stratum V2 block from {} {} could not be rebuilt (job {} / template {:?} gone)",
                            self.ip,
                            name,
                            job_id,
                            template_id
                        ),
                    }
                }
                let m = ok(&self.chans[&channel_id]);
                self.send_mining(MiningOwned::SubmitSharesSuccess(m)).await
            }
            Err(e) if block.is_some() => {
                // not a share the library would count (usually stale: someone else's block came first), but it is a block
                // and the node has it already: accepted and credited, as on the V1 port
                let share_diff = block.unwrap_or(0.0);
                log!(
                    "WARNING",
                    "{} {} (Stratum V2): the library refused this share ({:?}), but it is a block: sent to the node",
                    self.ip,
                    self.chans[&channel_id].name,
                    e
                );
                self.credit(channel_id, credit, share_diff, now, true);
                self.count_share(channel_id, credit);
                let m = SubmitSharesSuccessOwned {
                    channel_id,
                    last_sequence_number: seq,
                    new_submits_accepted_count: 1,
                    new_shares_sum: credit.max(1.0) as u64,
                };
                self.send_mining(MiningOwned::SubmitSharesSuccess(m)).await
            }
            Err(e) => {
                let (code, reason) = match &e {
                    ShareValidationError::Invalid(c) => (*c, "invalid"),
                    ShareValidationError::Stale(c) => (*c, "stale"),
                    ShareValidationError::InvalidJobId(c) => (*c, "job not found"),
                    ShareValidationError::DoesNotMeetTarget(c) => (*c, "low difficulty"),
                    ShareValidationError::DuplicateShare(c) => (*c, "duplicate"),
                    ShareValidationError::BadExtranonceSize(c) => (*c, "bad extranonce"),
                    ShareValidationError::VersionRollingNotAllowed(c) => (*c, "bad version"),
                    ShareValidationError::SeenSharesBudgetExhausted => return Err(anyhow!("share budget exhausted")),
                    other => return Err(anyhow!("share check: {:?}", other)),
                };
                let name = self.chans[&channel_id].name.clone();
                log!(
                    "WARNING",
                    "share rejected from {} ({}, Stratum V2): {}",
                    name,
                    self.ip,
                    reason
                );
                *self.chans[&channel_id]
                    .info
                    .lock()
                    .rejected
                    .entry(reason.to_string())
                    .or_insert(0) += 1;
                self.pool.share_rejected(&name, reason);
                let m = SubmitSharesErrorOwned {
                    channel_id,
                    sequence_number: seq,
                    error_code: code.to_string().try_into().unwrap(),
                };
                self.send_mining(MiningOwned::SubmitSharesError(m)).await
            }
        }
    }

    /// An accepted share for the channel's vardiff window.
    fn count_share(&mut self, channel_id: u32, credit: f64) {
        if let Some(c) = self.chans.get_mut(&channel_id) {
            c.vd.count += 1;
            c.vd.work += credit;
        }
    }

    fn credit(&self, channel_id: u32, credit: f64, share_diff: f64, now: f64, block: bool) {
        let c = &self.chans[&channel_id];
        {
            let mut i = c.info.lock();
            i.accepted += 1;
            i.last_share = now;
            i.shares.push_back((now, credit));
            while i.shares.front().is_some_and(|s| s.0 < now - 3600.0) {
                i.shares.pop_front();
            }
            if share_diff > i.best {
                i.best = share_diff;
            }
            if let Some(j) = self.pool.current() {
                i.last_height = Some(j.height);
            }
            if i.accepted == 1 {
                // how long a miner takes to send its first share after connecting (a Bitaxe returning after a Core
                // update once took ~90 s at its remembered difficulty: this shows whether that repeats)
                log!(
                    "INFO",
                    "{} {}: first share {:.1} s after connecting (difficulty {})",
                    self.ip,
                    c.name,
                    now - i.connected,
                    fmt_diff(i.diff)
                );
            }
        }
        self.pool.share_accepted(&c.name, credit, share_diff, now, block);
    }

    /// A difficulty from the API (a per-miner override set, or removed: then the miner's current difficulty comes back
    /// and vardiff takes over again). Sent to the miner with SetTarget.
    async fn set_difficulty(&mut self, channel_id: u32, diff: f64) -> Result<()> {
        let Some(c) = self.chans.get_mut(&channel_id) else {
            return Ok(());
        };
        c.fixed = self.pool.override_for(&c.name)["diff"].as_f64().is_some();
        let spm = on!(&c.ch, x => x.get_shares_per_minute()) as f64;
        let h = rate_for(diff, spm);
        if on!(&mut c.ch, x => x.update_channel(h, None).is_err()) {
            log!(
                "WARNING",
                "{} (Stratum V2): difficulty {} is outside what the miner allows",
                c.name,
                fmt_diff(diff)
            );
            return Ok(());
        }
        let t = *on!(&c.ch, x => x.get_target());
        c.info.lock().diff = t.difficulty_float();
        c.vd = Vd::new(now_f());
        log!(
            "INFO",
            "{} difficulty set to {} (Stratum V2{})",
            c.name,
            fmt_diff(t.difficulty_float()),
            if c.fixed { ", fixed" } else { "" }
        );
        self.send_mining(MiningOwned::SetTarget(SetTargetOwned {
            channel_id,
            target: t.to_le_bytes().into(),
        }))
        .await
    }

    /// A new channel's first minutes: after 20 shares, if they came in at least 4x faster than this channel's share
    /// rate, set the difficulty from the measured rate right away (the minute vardiff would otherwise let a miner that
    /// guessed its hashrate far too low flood the pool, and the reference share-budget check drops it).
    async fn early_retarget(&mut self, channel_id: u32, credit: f64, now: f64) -> Result<()> {
        let Some(c) = self.chans.get_mut(&channel_id) else {
            return Ok(());
        };
        if c.fixed || now - c.early.0 > 120.0 {
            return Ok(());
        }
        c.early.1 += 1;
        c.early.2 += credit;
        if c.early.1 < 20 {
            return Ok(());
        }
        let spm = on!(&c.ch, x => x.get_shares_per_minute()) as f64;
        let rate = c.early.2 * 4_294_967_296.0 / (now - c.early.0).max(1.0); // hashes per second
        let want = rate * 60.0 / spm.max(0.1) / 4_294_967_296.0;
        let cur = on!(&c.ch, x => x.get_target().difficulty_float());
        c.early = (now, 0, 0.0);
        if want > cur * 4.0 {
            log!(
                "INFO",
                "{} (Stratum V2): shares came in {:.0}x too fast, difficulty {} -> {}",
                c.name,
                want / cur,
                fmt_diff(cur),
                fmt_diff(want)
            );
            return self.set_difficulty(channel_id, want).await;
        }
        Ok(())
    }

    /// Every minute: calm_vardiff per channel; a new difficulty goes to the miner with SetTarget.
    async fn vardiff(&mut self) -> Result<()> {
        let mut out = Vec::new();
        let now = now_f();
        let min_diff = self.pool.cfg.min_diff;
        for (id, c) in self.chans.iter_mut() {
            if c.fixed {
                continue; // a fixed difficulty from the API
            }
            let (spm, diff) = on!(&c.ch, x => (x.get_shares_per_minute() as f64, x.get_target().difficulty_float()));
            let Some(want) = calm_vardiff(&mut c.vd, diff, 60.0 / spm.max(0.01), now, min_diff) else {
                on!(&mut c.ch, x => x.set_stable_hashrate(true));
                continue;
            };
            on!(&mut c.ch, x => x.set_stable_hashrate(false));
            let h = rate_for(want, spm);
            if on!(&mut c.ch, x => x.update_channel(h, None).is_ok()) {
                let t = *on!(&c.ch, x => x.get_target());
                let d = t.difficulty_float();
                let old = c.info.lock().diff;
                c.info.lock().diff = d;
                log!(
                    "INFO",
                    "{} difficulty {} -> {} (Stratum V2)",
                    c.name,
                    fmt_diff(old),
                    fmt_diff(d)
                );
                out.push(SetTargetOwned {
                    channel_id: *id,
                    target: t.to_le_bytes().into(),
                });
            } else {
                log!(
                    "WARNING",
                    "{} (Stratum V2): difficulty {} is outside what the miner allows",
                    c.name,
                    fmt_diff(want)
                );
            }
        }
        for m in out {
            self.send_mining(MiningOwned::SetTarget(m)).await?;
        }
        Ok(())
    }
}

/// Test miner: connects over encrypted SV2, opens a standard channel (header-only mining, like Braiins OS; with
/// SOLO45_TEST_EXTENDED=1 an extended one), mines `shares` shares on the CPU and prints each result. On regtest every share is a block.
///   solo45-sv2 sv2-miner <host:port> <authority pubkey> <user identity> <shares>
pub async fn test_miner(addr: &str, pubkey: &str, user: &str, shares: u32, pause_s: f64) -> Result<()> {
    use stratum_apps::stratum_core::common_messages_sv2::SetupConnectionOwned;
    use stratum_apps::stratum_core::mining_sv2::{OpenExtendedMiningChannelOwned, OpenStandardMiningChannelOwned};
    use stratum_apps::stratum_core::noise_sv2::Initiator;
    let key: Secp256k1PublicKey = pubkey.parse().map_err(|e| anyhow!("authority key: {:?}", e))?;
    let init = Initiator::from_raw_k(key.into_bytes()).map_err(|e| anyhow!("initiator: {:?}", e))?;
    let stream = TcpStream::connect(addr).await?;
    let noise = NoiseTcpStream::connect(stream, init, HANDSHAKE_TIMEOUT)
        .await
        .map_err(|e| anyhow!("handshake: {:?}", e))?;
    // SOLO45_TEST_PROBE=1: close right after the handshake, like Braiins OS testing a pool
    if std::env::var("SOLO45_TEST_PROBE").is_ok_and(|v| v == "1") {
        return Ok(());
    }
    let (mut r, mut w) = noise.into_split();
    // frames are read in their own task (read_frame is not cancel-safe), so the miner keeps taking new work while it
    // pauses between shares, like a real miner
    let (msg_tx, mut msg_rx) = mpsc::unbounded_channel::<Result<AnyMessageOwned>>();
    tokio::spawn(async move {
        loop {
            let res = match r.read_frame().await {
                Ok(mut f) => {
                    let header = f.header();
                    parse_message_frame_with_tlvs(header, f.payload(), &[])
                        .map(|x| x.0.into_owned())
                        .map_err(|e| anyhow!("{:?}", e))
                }
                Err(e) => Err(anyhow!("{:?}", e)),
            };
            let stop = res.is_err();
            if msg_tx.send(res).is_err() || stop {
                break;
            }
        }
    });
    let mut resume_at: Option<tokio::time::Instant> = None;
    let sticky = std::env::var("SOLO45_TEST_STICKY").is_ok_and(|v| v == "1");
    let old_block = std::env::var("SOLO45_TEST_OLDBLOCK").is_ok_and(|v| v == "1");
    // SOLO45_TEST_NO_CHANNEL=1: set up the connection but never open a channel (tests: the pool closes it)
    let no_channel = std::env::var("SOLO45_TEST_NO_CHANNEL").is_ok_and(|v| v == "1");
    let send = |m: AnyMessageOwned| -> Result<OutboundFrame> {
        OutboundFrame::from_message(m).map_err(|e| anyhow!("{:?}", e))
    };
    let s = |t: &str| -> Result<_> { t.to_string().try_into().map_err(|e| anyhow!("{:?}", e)) };
    let setup = SetupConnectionOwned {
        protocol: Protocol::MiningProtocol,
        min_version: 2,
        max_version: 2,
        // SOLO45_TEST_FLAGS: what it says it needs (2 = choosing its own transactions)
        flags: std::env::var("SOLO45_TEST_FLAGS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        endpoint_host: s("")?,
        endpoint_port: 0,
        vendor: s("solo45-test")?,
        hardware_version: s("cpu")?,
        firmware: s("solo45-sv2-test")?,
        device_id: s("1")?,
    };
    w.write_frame(send(AnyMessageOwned::Common(setup.into()))?)
        .await
        .map_err(|e| anyhow!("{:?}", e))?;
    // SOLO45_TEST_NOMINAL: the hashrate it claims (default 1e5 H/s); a tiny one acts like Braiins OS at connect
    let nominal: f32 = std::env::var("SOLO45_TEST_NOMINAL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1e5);
    // SOLO45_TEST_EXTENDED=1: an extended channel (the miner rolls 16 coinbase bytes and builds the merkle root itself)
    let extended = std::env::var("SOLO45_TEST_EXTENDED").is_ok_and(|v| v == "1");
    let open_ext = OpenExtendedMiningChannelOwned {
        request_id: 7,
        user_identity: s(user)?,
        nominal_hash_rate: nominal,
        max_target: [0xffu8; 32].into(),
        min_extranonce_size: 8,
    };
    let (mut prefix, mut ext_size): (Vec<u8>, usize) = (Vec::new(), 0);
    let open = OpenStandardMiningChannelOwned {
        request_id: 7,
        user_identity: s(user)?,
        nominal_hash_rate: nominal,
        max_target: [0xffu8; 32].into(),
    };
    let mut opened = false;
    let (mut channel, mut target) = (0u32, [0xffu8; 32]);
    let mut job: Option<(u32, u32, [u8; 32])> = None;
    let (mut prev, mut ntime, mut nbits): (Option<[u8; 32]>, u32, u32) = (None, 0, 0);
    let mut jobs: HashMap<u32, (u32, [u8; 32])> = HashMap::new(); // job_id -> (version, merkle root)
    let (mut sent, mut seq) = (0u32, 0u32);
    let mut nonce_base = 0u32;
    loop {
        let quiet = if no_channel || shares == 0 { 1800 } else { 30 }; // a listener may hear nothing for a long time
        let wait = resume_at.map_or(Duration::from_secs(quiet), |t| {
            t.saturating_duration_since(tokio::time::Instant::now())
        });
        let msg = match tokio::time::timeout(wait, msg_rx.recv()).await {
            Ok(Some(m)) => Some(m?),
            Ok(None) => return Err(anyhow!("connection closed")),
            Err(_) if resume_at.is_some() => None, // the pause is over: mine the next share
            Err(_) => return Err(anyhow!("no message for 30 s")),
        };
        if let Some(msg) = msg {
            match msg {
                AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionError(m)) => {
                    return Err(anyhow!(
                        "setup refused: {} flags {:#x}",
                        m.error_code.as_utf8_or_hex(),
                        m.flags
                    ));
                }
                AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionSuccess(m)) => {
                    println!("SetupConnectionSuccess version {} flags {:#x}", m.used_version, m.flags);
                    if no_channel {
                        println!("not opening a channel (SOLO45_TEST_NO_CHANNEL)");
                    } else {
                        let m = if extended {
                            MiningOwned::OpenExtendedMiningChannel(open_ext.clone())
                        } else {
                            MiningOwned::OpenStandardMiningChannel(open.clone())
                        };
                        w.write_frame(send(AnyMessageOwned::Mining(m))?)
                            .await
                            .map_err(|e| anyhow!("{:?}", e))?;
                    }
                }
                AnyMessageOwned::Mining(MiningOwned::OpenStandardMiningChannelSuccess(m)) => {
                    channel = m.channel_id;
                    target = m.target.to_array();
                    opened = true;
                    println!(
                        "OpenStandardMiningChannelSuccess channel {} extranonce_prefix {}",
                        channel,
                        hex::encode(m.extranonce_prefix.as_ref())
                    );
                }
                AnyMessageOwned::Mining(MiningOwned::OpenExtendedMiningChannelSuccess(m)) => {
                    channel = m.channel_id;
                    target = m.target.to_array();
                    opened = true;
                    prefix = m.extranonce_prefix.as_ref().to_vec();
                    ext_size = m.extranonce_size as usize;
                    println!(
                        "OpenExtendedMiningChannelSuccess channel {} extranonce_prefix {} + {} bytes",
                        channel,
                        hex::encode(&prefix),
                        ext_size
                    );
                }
                AnyMessageOwned::Mining(MiningOwned::NewExtendedMiningJob(m)) => {
                    println!("new job {}", m.job_id);
                    // one extranonce per job (all 0x2a): on regtest the nonce alone is enough
                    let mut cb = m.coinbase_tx_prefix.as_bytes().to_vec();
                    cb.extend(&prefix);
                    cb.extend(vec![0x2au8; ext_size]);
                    cb.extend(m.coinbase_tx_suffix.as_bytes());
                    let mut root = sha256d(&cb);
                    for h in m.merkle_path.as_slice() {
                        root = sha256d(&[root, h.to_array()].concat());
                    }
                    jobs.insert(m.job_id, (m.version, root));
                    if m.ntime_start.clone().into_inner().is_some() && !((sticky || old_block) && job.is_some()) {
                        job = Some((m.job_id, m.version, root));
                    }
                }
                AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(m)) => {
                    return Err(anyhow!("channel refused: {}", m.error_code.as_utf8_or_hex()));
                }
                AnyMessageOwned::Mining(MiningOwned::SetTarget(m)) => target = m.target.to_array(),
                AnyMessageOwned::Mining(MiningOwned::NewMiningJob(m)) => {
                    println!("new job {}", m.job_id);
                    jobs.insert(m.job_id, (m.version, m.merkle_root.to_array()));
                    // SOLO45_TEST_STICKY=1: keep mining the job it has (tests: a late share on an older job of the same block)
                    if m.ntime_start.clone().into_inner().is_some() && !((sticky || old_block) && job.is_some()) {
                        job = Some((m.job_id, m.version, m.merkle_root.to_array()));
                        // for the current block: mine it now
                    }
                }
                // SOLO45_TEST_OLDBLOCK=1: after the first job, never move to a new block (tests: a block found too late)
                AnyMessageOwned::Mining(MiningOwned::SetNewPrevHash(_)) if old_block && job.is_some() => {}
                AnyMessageOwned::Mining(MiningOwned::SetNewPrevHash(m)) => {
                    println!(
                        "SetNewPrevHash job {} prev {}",
                        m.job_id,
                        hex::encode(m.prev_hash.to_array())
                    );
                    prev = Some(m.prev_hash.to_array());
                    ntime = m.ntime_start;
                    nbits = m.nbits;
                    job = jobs.get(&m.job_id).map(|(v, root)| (m.job_id, *v, *root));
                }
                AnyMessageOwned::Mining(MiningOwned::SubmitSharesSuccess(m)) => {
                    println!(
                        "SubmitSharesSuccess last seq {} accepted {}",
                        m.last_sequence_number, m.new_submits_accepted_count
                    );
                    if sent >= shares {
                        return Ok(());
                    }
                }
                AnyMessageOwned::Mining(MiningOwned::SubmitSharesError(m)) => {
                    println!(
                        "SubmitSharesError seq {}: {}",
                        m.sequence_number,
                        m.error_code.as_utf8_or_hex()
                    );
                    if sent >= shares {
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
        // mine one share on the current job, then wait for the answer (and new work, on regtest)
        if let (true, Some((job_id, version, root)), Some(p)) = (opened, job, prev) {
            if sent < shares && seq == sent {
                if pause_s > 0.0 && sent > 0 {
                    // load tests: one share every pause_s, still taking new work meanwhile
                    match resume_at {
                        None => {
                            resume_at = Some(tokio::time::Instant::now() + Duration::from_secs_f64(pause_s));
                            continue;
                        }
                        Some(t) if tokio::time::Instant::now() < t => continue,
                        _ => resume_at = None,
                    }
                }
                let mut hdr = Vec::with_capacity(80);
                hdr.extend(version.to_le_bytes());
                hdr.extend(p);
                hdr.extend(root);
                hdr.extend(ntime.to_le_bytes());
                hdr.extend(nbits.to_le_bytes());
                let mut tgt = target;
                tgt.reverse(); // compare as big-endian numbers
                for n in nonce_base.. {
                    let mut h = hdr.clone();
                    h.extend(n.to_le_bytes());
                    let mut d = crate::util::sha256d(&h);
                    d.reverse();
                    if d <= tgt {
                        let sub = if extended {
                            MiningOwned::SubmitSharesExtended(SubmitSharesExtendedOwned {
                                channel_id: channel,
                                sequence_number: seq,
                                job_id,
                                nonce: n,
                                ntime,
                                version,
                                extranonce: vec![0x2au8; ext_size].try_into().map_err(|e| anyhow!("{:?}", e))?,
                            })
                        } else {
                            MiningOwned::SubmitSharesStandard(SubmitSharesStandardOwned {
                                channel_id: channel,
                                sequence_number: seq,
                                job_id,
                                nonce: n,
                                ntime,
                                version,
                            })
                        };
                        w.write_frame(send(AnyMessageOwned::Mining(sub))?)
                            .await
                            .map_err(|e| anyhow!("{:?}", e))?;
                        println!("share {} on job {}: nonce {} hash {}", seq, job_id, n, hex::encode(d));
                        nonce_base = n.wrapping_add(1);
                        seq += 1;
                        sent += 1;
                        // a block (every share on regtest): wait for the next block's work; otherwise keep mining this job
                        let exp = (nbits >> 24) as usize;
                        let mut net = [0u8; 32]; // the network target, big-endian
                        for (i, b) in (nbits & 0x00ff_ffff).to_be_bytes()[1..].iter().enumerate() {
                            if let Some(p) = (32 + i).checked_sub(exp) {
                                if p < 32 {
                                    net[p] = *b;
                                }
                            }
                        }
                        if d <= net && !old_block {
                            job = None;
                        }
                        break;
                    }
                }
            }
        }
    }
}

/// The hashrate at which a channel with this share rate gets this difficulty (the library works in hashrates).
fn rate_for(diff: f64, spm: f64) -> f32 {
    (diff * 4_294_967_296.0 * spm / 60.0) as f32
}

/// A job as it goes out to one channel: the messages, and the coinbase around the bytes the miner rolls.
struct Fed {
    job_id: u32,
    messages: Vec<MiningOwned>,
    cb1: Vec<u8>,
    cb2: Vec<u8>,
    rolled: usize,
}

/// Give a channel's library state one of the pool's jobs, paying `spk`: a new block's job as a future template plus
/// SetNewPrevHash, otherwise as an immediate job for the block it is on.
fn feed(ch: &mut Ch, channel_id: u32, job: &Job, spk: &[u8], new_block: bool) -> Result<Fed> {
    let template_id = u64::from_str_radix(&job.id, 16).unwrap_or(0);
    let template = new_template(job, template_id, new_block)?;
    let outputs = vec![TxOut {
        value: Amount::from_sat(job.value),
        script_pubkey: ScriptBuf::from(spk.to_vec()),
    }];
    on!(ch, x => x.on_new_template(template, outputs).map_err(|e| anyhow!("job for channel {}: {:?}", channel_id, e)))?;
    let mut messages: Vec<MiningOwned> = Vec::new();
    if new_block {
        let job_id =
            on!(ch, x => x.get_future_job_id_from_template_id(template_id)).ok_or_else(|| anyhow!("no future job"))?;
        messages.push(match ch {
            Ch::Ext(x) => MiningOwned::NewExtendedMiningJob(
                x.get_future_job(job_id)
                    .ok_or_else(|| anyhow!("no future job"))?
                    .get_job_message()
                    .clone(),
            ),
            Ch::Std(x) => MiningOwned::NewMiningJob(
                x.get_future_job(job_id)
                    .ok_or_else(|| anyhow!("no future job"))?
                    .get_job_message()
                    .clone(),
            ),
        });
        let mut target = job.target;
        target.reverse(); // big-endian -> the little-endian bytes SV2 uses
        let snph = SetNewPrevHashTdp {
            template_id,
            prev_hash: job.prev.into(),
            ntime_start: job.curtime,
            n_bits: job.bits,
            target: target.into(),
        };
        on!(ch, x => x.on_set_new_prev_hash(snph).map_err(|e| anyhow!("new block for channel {}: {:?}", channel_id, e)))?;
        messages.push(MiningOwned::SetNewPrevHash(SetNewPrevHashMp {
            channel_id,
            job_id,
            prev_hash: job.prev.into(),
            ntime_start: job.curtime,
            nbits: job.bits,
        }));
    } else {
        messages.push(match ch {
            Ch::Ext(x) => MiningOwned::NewExtendedMiningJob(
                x.get_active_job()
                    .ok_or_else(|| anyhow!("no active job"))?
                    .get_job_message()
                    .clone(),
            ),
            Ch::Std(x) => MiningOwned::NewMiningJob(
                x.get_active_job()
                    .ok_or_else(|| anyhow!("no active job"))?
                    .get_job_message()
                    .clone(),
            ),
        });
    }
    // the bytes the miner hashes, from the job as the library now holds it
    let (job_id, cb1, cb2, rolled) = match ch {
        Ch::Ext(x) => {
            let j = x.get_active_job().ok_or_else(|| anyhow!("no active job"))?;
            let cb1 = [
                j.get_coinbase_tx_prefix_without_bip141(),
                j.get_extranonce_prefix().to_vec(),
            ]
            .concat();
            (
                j.get_job_id(),
                cb1,
                j.get_coinbase_tx_suffix_without_bip141(),
                x.get_rollable_extranonce_size() as usize,
            )
        }
        Ch::Std(x) => {
            let j = x.get_active_job().ok_or_else(|| anyhow!("no active job"))?;
            let cb = [
                j.get_coinbase_tx_prefix(),
                j.get_extranonce_prefix(),
                j.get_coinbase_tx_suffix(),
            ]
            .concat();
            (
                j.get_job_id(),
                legacy_coinbase(&cb).ok_or_else(|| anyhow!("odd coinbase witness"))?,
                Vec::new(),
                0,
            )
        }
    };
    Ok(Fed {
        job_id,
        messages,
        cb1,
        cb2,
        rolled,
    })
}

/// One of the pool's jobs as a Template Distribution NewTemplate (template_id = the job's number).
fn new_template(job: &Job, template_id: u64, future: bool) -> Result<NewTemplateOwned> {
    let mut outputs = Vec::new();
    let mut count = 0u32;
    if let Some(wc) = &job.witness_commitment {
        outputs.extend(0u64.to_le_bytes());
        outputs.extend(crate::util::varint(wc.len() as u64));
        outputs.extend(wc);
        count = 1;
    }
    let path: Vec<_> = job.branch.iter().map(|h| (*h).into()).collect();
    Ok(NewTemplateOwned {
        template_id,
        future_template: future,
        version: job.version,
        coinbase_tx_version: 2,
        coinbase_prefix: bip34_push(job.height)
            .try_into()
            .map_err(|e| anyhow!("coinbase prefix: {:?}", e))?,
        // BIP 54, as Job::coinb2 does it for V1: lock time = height - 1 with a non-final sequence
        coinbase_tx_input_sequence: 0xffff_fffe,
        coinbase_tx_value_remaining: job.value,
        coinbase_tx_outputs_count: count,
        coinbase_tx_outputs: outputs.try_into().map_err(|e| anyhow!("coinbase outputs: {:?}", e))?,
        coinbase_tx_locktime: job.height.saturating_sub(1) as u32,
        merkle_path: path.try_into().map_err(|e| anyhow!("merkle path: {:?}", e))?,
    })
}

/// The library's share hash (internal byte order) as a difficulty.
fn library_diff(h: &[u8]) -> f64 {
    h.try_into().map_or(0.0, |h: [u8; 32]| hash_diff(&h))
}

/// The found block's coinbase without its segwit marker and witness (Core's Job::block puts those back): the
/// reference channel returns it with the BIP141 parts.
pub fn legacy_coinbase(cb: &[u8]) -> Option<Vec<u8>> {
    if cb.len() < 4 + 2 + 4 || cb[4] != 0 || cb[5] != 1 {
        return Some(cb.to_vec()); // already without witness
    }
    let n = cb.len();
    let wit = n.checked_sub(4 + 34)?; // one witness item: 0x01 0x20 + 32 zero bytes, then the locktime
    if cb[wit] != 0x01 || cb[wit + 1] != 0x20 || cb[wit + 2..n - 4].iter().any(|b| *b != 0) {
        return None;
    }
    let mut v = cb[..4].to_vec();
    v.extend_from_slice(&cb[6..wit]);
    v.extend_from_slice(&cb[n - 4..]);
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A window of `n` accepted shares at difficulty `d` (credit = d each).
    fn window(vd: &mut Vd, n: u32, d: f64) {
        vd.count = n;
        vd.work = n as f64 * d;
    }

    #[test]
    fn calm_vardiff_like_v1() {
        // 12 s per share at difficulty 500K
        let (d, s) = (500_000.0, 12.0);
        // too early: 20 shares in 4 minutes
        let mut vd = Vd::new(0.0);
        window(&mut vd, 20, d);
        assert_eq!(calm_vardiff(&mut vd, d, s, 240.0, 1.0), None);
        // 40 shares right on the share rate (480 s): no change
        let mut vd = Vd::new(0.0);
        window(&mut vd, 40, d);
        assert_eq!(calm_vardiff(&mut vd, d, s, 480.0, 1.0), None);
        // 40 shares 1.3x too fast: ignored (under x1.5), window restarted
        let mut vd = Vd::new(0.0);
        window(&mut vd, 40, d);
        assert_eq!(calm_vardiff(&mut vd, d, s, 480.0 / 1.3, 1.0), None);
        assert_eq!((vd.count, vd.pending), (0, None));
        // 2x too fast: only a second window in the same direction changes it (geometric mean of both)
        let mut vd = Vd::new(0.0);
        window(&mut vd, 40, d);
        assert_eq!(calm_vardiff(&mut vd, d, s, 240.0, 1.0), None);
        assert_eq!(vd.pending, Some((1, 1_000_000.0)));
        window(&mut vd, 40, d);
        assert_eq!(calm_vardiff(&mut vd, d, s, 240.0 + 240.0, 1.0), Some(1_000_000.0));
        assert_eq!(vd.pending, None);
        // 2x too fast, then 2x too slow: the windows disagree, no change
        let mut vd = Vd::new(0.0);
        window(&mut vd, 40, d);
        assert_eq!(calm_vardiff(&mut vd, d, s, 240.0, 1.0), None);
        window(&mut vd, 40, d);
        assert_eq!(calm_vardiff(&mut vd, d, s, 240.0 + 960.0, 1.0), None);
        assert_eq!(vd.pending, Some((-1, 250_000.0)));
        // 5x too fast: at once
        let mut vd = Vd::new(0.0);
        window(&mut vd, 40, d);
        assert_eq!(calm_vardiff(&mut vd, d, s, 96.0, 1.0), Some(2_500_000.0));
        // no share for 3 minutes (12 x 12 s = 144 s, at least 180 s): a quarter, at once
        let mut vd = Vd::new(0.0);
        assert_eq!(calm_vardiff(&mut vd, d, s, 179.0, 1.0), None);
        assert_eq!(calm_vardiff(&mut vd, d, s, 180.0, 1.0), Some(125_000.0));
        // 10 minutes with few shares still judges: 10 shares in 600 s = 1 per 60 s, x5 too slow -> 100K at once
        let mut vd = Vd::new(0.0);
        window(&mut vd, 10, d);
        assert_eq!(calm_vardiff(&mut vd, d, s, 600.0, 1.0), Some(100_000.0));
        // never below the pool's minimum
        let mut vd = Vd::new(0.0);
        assert_eq!(calm_vardiff(&mut vd, 2.0, s, 600.0, 1.0), Some(1.0));
    }
    #[test]
    fn the_longest_tag_fits_the_channel_librarys_budget() {
        use stratum_apps::stratum_core::channels_sv2::server::jobs::factory::JobFactory;
        let full_extranonce = 1 + 2 + super::CLIENT_EXTRANONCE as usize; // what every channel gets on this pool
        let longest = crate::util::cap_tag(&"x".repeat(200));
        assert!(JobFactory::new(true, Some(longest), None).fits_script_sig_budget(full_extranonce));
        // one byte more would make every Stratum V2 channel refuse to open, so the cap is exactly the limit
        let over = "x".repeat(crate::util::MAX_TAG + 1);
        assert!(!JobFactory::new(true, Some(over), None).fits_script_sig_budget(full_extranonce));
        assert!(JobFactory::new(true, Some("Solo45".into()), None).fits_script_sig_budget(full_extranonce));
    }

    fn job(id: &str, prev: &str, segwit: bool) -> Job {
        let mut tpl = serde_json::json!({
            "height": 978112, "previousblockhash": prev.repeat(32), "version": 0x2000_0000i64, "bits": "207fffff",
            "curtime": 1795970000u64, "mintime": 1795960000u64, "coinbasevalue": 312_500_000u64, "transactions": [],
        });
        if segwit {
            tpl["default_witness_commitment"] = format!("6a24aa21a9ed{}", "22".repeat(32)).into();
        }
        let mut j = Job::new(
            id,
            &tpl,
            &Arc::new(Wire::new("Solo45")),
            &mut crate::job::TxCache::new(),
        )
        .unwrap();
        j.branch = vec![[id.as_bytes()[0]; 32], [9u8; 32]]; // as if it had transactions: the merkle path must be used
        j
    }

    /// The block the pool rebuilds from what it sent is, byte for byte, the block the library says was found: on both
    /// kinds of channel, for a new block's job, a later job of the same block and a template without segwit.
    #[test]
    fn our_rebuilt_block_is_the_librarys_block() {
        use stratum_apps::stratum_core::bitcoin::{consensus::deserialize, Transaction};
        let mut alloc = ExtranonceAllocator::new(vec![SERVER_TAG], 1 + 2 + CLIENT_EXTRANONCE, 16).unwrap();
        let spk = hex::decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        let max = Target::from_le_bytes([0xff; 32]);
        for extended in [true, false] {
            let mut ch = if extended {
                Ch::Ext(
                    ExtendedChannel::new_for_pool(
                        1,
                        "t".into(),
                        alloc.allocate_extended(8).unwrap(),
                        max,
                        1.0,
                        true,
                        CLIENT_EXTRANONCE as u16,
                        SHARE_BATCH,
                        6.0,
                        "Solo45".into(),
                        Some(PAST_JOBS),
                    )
                    .unwrap(),
                )
            } else {
                Ch::Std(
                    StandardChannel::new_for_pool(
                        1,
                        "t".into(),
                        alloc.allocate_standard().unwrap(),
                        max,
                        1.0,
                        SHARE_BATCH,
                        6.0,
                        "Solo45".into(),
                        Some(PAST_JOBS),
                    )
                    .unwrap(),
                )
            };
            for (id, prev, segwit, new_block) in [
                ("a", "11", true, true),
                ("b", "11", true, false),
                ("c", "12", false, true),
            ] {
                let j = Arc::new(job(id, prev, segwit));
                let fed = feed(&mut ch, 1, &j, &spk, new_block).unwrap();
                assert_eq!(fed.messages.len(), if new_block { 2 } else { 1 });
                let sent = Sent {
                    diff: 1.0,
                    job: j.clone(),
                    address: String::new(),
                    cb1: fed.cb1,
                    cb2: fed.cb2,
                    rolled: fed.rolled,
                };
                let rolled = vec![0x5au8; sent.rolled];
                assert_eq!(rolled.len(), if extended { CLIENT_EXTRANONCE as usize } else { 0 });
                let (version, ntime) = (j.version | 0x0000_2000, j.curtime + 3); // a rolled version bit and time
                let (nonce, header, cb) = (0u32..)
                    .find_map(|n| {
                        let (h, cb) = sent.rebuild(&rolled, version, ntime, n).unwrap();
                        hash_meets(&sha256d(&h), &j.target).then_some((n, h, cb))
                    })
                    .unwrap();
                let res = match &mut ch {
                    Ch::Ext(x) => x.validate_share(SubmitSharesExtendedOwned {
                        channel_id: 1,
                        sequence_number: 1,
                        job_id: fed.job_id,
                        nonce,
                        ntime,
                        version,
                        extranonce: rolled.clone().try_into().unwrap(),
                    }),
                    Ch::Std(x) => x.validate_share(SubmitSharesStandardOwned {
                        channel_id: 1,
                        sequence_number: 1,
                        job_id: fed.job_id,
                        nonce,
                        ntime,
                        version,
                    }),
                };
                match res {
                    Ok(ShareValidationResult::BlockFound(hash, _, lib_cb)) => {
                        let lib_hash: &[u8] = hash.as_ref();
                        assert_eq!(lib_hash, &sha256d(&header)[..]);
                        assert_eq!(legacy_coinbase(&lib_cb).unwrap(), cb);
                    }
                    Ok(ShareValidationResult::Valid(_)) => panic!("the library saw a share, not a block"),
                    Err(e) => panic!("the library refused it: {:?}", e),
                }
                let tx: Transaction = deserialize(&cb).unwrap();
                assert_eq!(tx.lock_time.to_consensus_u32(), 978_111, "BIP 54 lock time");
                assert_eq!(tx.input[0].sequence.0, 0xffff_fffe);
                assert_eq!(tx.output[0].value.to_sat(), 312_500_000);
                assert_eq!(tx.output[0].script_pubkey.as_bytes(), &spk[..]);
                assert_eq!(tx.output.len(), if segwit { 2 } else { 1 });
                assert!(tx.input[0].script_sig.len() <= 100);
                // an extranonce of the wrong size is not a block candidate
                assert!(sent.rebuild(&[0u8; 3], version, ntime, nonce).is_none());
            }
        }
    }

    #[test]
    fn base58check_matches_the_reference_key_format() {
        // vectors checked with an independent (Python) Base58Check; the reference key_utils reads ours back
        let s = super::base58check(&[1u8; 32]);
        assert_eq!(s, "SeLqn3UAUoRymWmwW7axrzJK7JfNaBR2cHCryA6cFsgFkHEF");
        let k: stratum_apps::key_utils::Secp256k1SecretKey = s.parse().unwrap();
        assert_eq!(k.to_string(), s);
        assert_eq!(super::base58check(&[0, 0, 1]), "11BwW2qR"); // leading zeros become '1's
    }

    #[test]
    fn legacy_coinbase_drops_the_witness() {
        let legacy = [vec![2, 0, 0, 0], vec![1, 9, 9, 9], vec![0, 0, 0, 0]].concat();
        let mut segwit = vec![2, 0, 0, 0, 0, 1, 1, 9, 9, 9, 1, 0x20];
        segwit.extend([0u8; 32]);
        segwit.extend([0, 0, 0, 0]);
        assert_eq!(super::legacy_coinbase(&segwit).unwrap(), legacy);
        assert_eq!(super::legacy_coinbase(&legacy).unwrap(), legacy);
        let mut bad = segwit.clone();
        bad[20] = 7; // a witness item that isn't the zero reserved value
        assert!(super::legacy_coinbase(&bad).is_none());
    }
}
