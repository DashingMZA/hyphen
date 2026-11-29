//! Pairing of a new machine with a group member, by a 6-digit code (SPAKE2).
//!
//! Protocol, on one bidirectional stream of a `hyphen-pair/2` connection (new machine
//! N is SPAKE2 side A, member M side B; identities are the 32-byte device ids taken
//! from the TLS certificates, which binds the session key to both certificates):
//!
//! 1. N → M: `PairStart { spake, device_name }`
//! 2. M → N: `PairReply { spake }`
//! 3. N → M: `PairConfirm { confirm = HMAC-SHA256(K, "hyphen-pair/2 confirm A") }`
//! 4. M → N: `PairResult { ok, confirm = HMAC-SHA256(K, "hyphen-pair/2 confirm B"), entries }`
//!    (a refusal is `ok: false` with a `reason`: wrong code, revoked, group full,
//!    window closed or expired, too many attempts, internal error on the member)
//!
//! The member never sends anything keyed with K before it has verified N's
//! confirmation, so a wrong guess gives an attacker no offline oracle; each wrong
//! confirmation costs one of the window's attempts.
//!
//! The `Pair*` protobuf messages carry SPAKE bytes; their `Debug` (in `hyphen-proto`)
//! prints lengths only.
//!
//! Secrets we own are zeroized: the code ([`PairingCode`], also its parse buffer),
//! the SPAKE2 output and session key (`Zeroizing`), HMAC state (`hmac` with its
//! `zeroize` feature). The `spake2` crate (0.4) does not zeroize its own
//! `Password` copy nor its private scalar in `Spake2`; both live only for the
//! duration of one handshake and are dropped with it. This is accepted.

use std::fmt;
use std::time::{Duration, Instant};

use hmac::{Hmac, KeyInit, Mac};
use hyphen_proto::v1::envelope::Body;
use hyphen_proto::v1::{Envelope, PairConfirm, PairReply, PairResult, PairStart, SignedEntry};
use hyphen_proto::{write_frame, FrameError};
use sha2::Sha256;
use spake2::{Ed25519Group, Identity as SpakeId, Password, Spake2};
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::{Zeroize, Zeroizing};

use crate::identity::DeviceId;

/// How long a pairing code stays valid after the window opens.
pub const CODE_TTL: Duration = Duration::from_secs(120);
/// Wrong confirmations allowed per window.
pub const MAX_ATTEMPTS: u32 = 3;
/// Upper bound on each read or write of the handshake, so a stalled peer cannot
/// hold a pairing open forever.
pub const PAIR_STEP_TIMEOUT: Duration = Duration::from_secs(30);

const CONFIRM_A: &[u8] = b"hyphen-pair/2 confirm A";
const CONFIRM_B: &[u8] = b"hyphen-pair/2 confirm B";
const CODE_LEN: usize = 6;

type HmacSha256 = Hmac<Sha256>;

/// A 6-digit pairing code (ASCII). Its `Debug` never shows the digits.
#[derive(Clone, PartialEq)]
pub struct PairingCode([u8; CODE_LEN]);

impl PairingCode {
    /// Uniform code in 000000..=999999 from the OS random generator.
    pub fn generate() -> Self {
        const SPAN: u32 = 1_000_000;
        // Largest multiple of SPAN that fits in u32: draws at or above it are
        // rejected, so the modulo below is unbiased.
        const ZONE: u32 = (u32::MAX / SPAN) * SPAN;
        let mut n = loop {
            let mut buf = Zeroizing::new([0u8; 4]);
            getrandom::fill(buf.as_mut_slice()).expect("OS random number generator unavailable");
            let v = u32::from_le_bytes(*buf);
            if v < ZONE {
                break v % SPAN;
            }
        };
        let mut digits = [b'0'; CODE_LEN];
        for d in digits.iter_mut().rev() {
            *d = b'0' + (n % 10) as u8;
            n /= 10;
        }
        Self(digits)
    }

    /// Parses a typed code: exactly six ASCII digits, optionally grouped by single
    /// spaces or dashes between digits (`123 456`, `123-456`). Leading and trailing
    /// spaces are ignored; tabs, line breaks and any other character are refused.
    pub fn parse(s: &str) -> Option<Self> {
        let mut digits = Zeroizing::new([0u8; CODE_LEN]);
        let mut len = 0;
        let mut after_separator = true; // nothing before the first digit
        for c in s.trim_matches(' ').chars() {
            if c == ' ' || c == '-' {
                if after_separator {
                    return None;
                }
                after_separator = true;
                continue;
            }
            if !c.is_ascii_digit() || len == CODE_LEN {
                return None;
            }
            digits[len] = c as u8;
            len += 1;
            after_separator = false;
        }
        (len == CODE_LEN && !after_separator).then(|| Self(*digits))
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("pairing code is ASCII digits")
    }
}

impl fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingCode(******)")
    }
}

impl Drop for PairingCode {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairError {
    /// Wrong code, or the two sides do not agree on who they are talking to.
    WrongCode,
    /// The pairing window is older than [`CODE_TTL`].
    Expired,
    /// The window used up its [`MAX_ATTEMPTS`].
    TooManyAttempts,
    /// Malformed or unexpected message.
    Protocol,
    /// Stream closed, I/O error or step timeout.
    Io,
    /// The member refused: this machine was revoked from the group.
    Revoked,
    /// The member refused: the group already has its maximum number of machines.
    GroupFull,
    /// The member accepted the code but failed on its side (e.g. cannot save its
    /// log): not a wrong code.
    Internal,
    /// The host negotiated `hyphen-pair/1`: it runs Hyphen 0.1.x. Nothing was sent.
    OutdatedPeer,
}

impl fmt::Display for PairError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PairError::WrongCode => "wrong pairing code",
            PairError::Expired => "pairing code expired",
            PairError::TooManyAttempts => "too many pairing attempts",
            PairError::Protocol => "pairing protocol error",
            PairError::Io => "pairing connection error",
            PairError::Revoked => "this machine was revoked from the group",
            PairError::GroupFull => "the group is full",
            PairError::Internal => "internal error on the host machine",
            PairError::OutdatedPeer => "the other machine runs Hyphen 0.1",
        })
    }
}

/// `PairResult.reason` values of a refusal (`ok: false`).
pub const REASON_GENERIC: u32 = 0;
pub const REASON_REVOKED: u32 = 1;
pub const REASON_GROUP_FULL: u32 = 2;
pub const REASON_WINDOW_CLOSED: u32 = 3;
pub const REASON_TOO_MANY_ATTEMPTS: u32 = 4;
/// The member failed on its side after a correct code (additive value: older
/// joiners read it as a wrong code).
pub const REASON_INTERNAL: u32 = 5;

/// Reason code sent for a refusal caused by `e` (wrong code and anything else: generic).
pub fn reason_of(e: PairError) -> u32 {
    match e {
        PairError::Revoked => REASON_REVOKED,
        PairError::GroupFull => REASON_GROUP_FULL,
        PairError::Expired => REASON_WINDOW_CLOSED,
        PairError::TooManyAttempts => REASON_TOO_MANY_ATTEMPTS,
        PairError::Internal => REASON_INTERNAL,
        PairError::WrongCode | PairError::Protocol | PairError::Io | PairError::OutdatedPeer => {
            REASON_GENERIC
        }
    }
}

/// Joiner-side error for a received refusal reason. The reason is not
/// authenticated (it only selects the message shown); unknown values read as a
/// wrong code.
pub fn error_of_reason(reason: u32) -> PairError {
    match reason {
        REASON_REVOKED => PairError::Revoked,
        REASON_GROUP_FULL => PairError::GroupFull,
        REASON_WINDOW_CLOSED => PairError::Expired,
        REASON_TOO_MANY_ATTEMPTS => PairError::TooManyAttempts,
        REASON_INTERNAL => PairError::Internal,
        _ => PairError::WrongCode,
    }
}

impl std::error::Error for PairError {}

impl From<FrameError> for PairError {
    fn from(e: FrameError) -> Self {
        match e {
            FrameError::Io(_) | FrameError::Closed => PairError::Io,
            FrameError::TooLarge(_) | FrameError::Decode(_) => PairError::Protocol,
        }
    }
}

/// The member's pairing window: one code, an opening time and remaining attempts.
pub struct PairingWindow {
    code: PairingCode,
    opened: Instant,
    attempts_left: u32,
}

impl fmt::Debug for PairingWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingWindow")
            .field("code", &self.code)
            .field("attempts_left", &self.attempts_left)
            .finish_non_exhaustive()
    }
}

impl PairingWindow {
    pub fn open(now: Instant) -> Self {
        Self {
            code: PairingCode::generate(),
            opened: now,
            attempts_left: MAX_ATTEMPTS,
        }
    }

    pub fn code(&self) -> &PairingCode {
        &self.code
    }

    pub fn attempts_left(&self) -> u32 {
        self.attempts_left
    }

    /// Time left before the code expires (zero once expired).
    pub fn remaining(&self, now: Instant) -> Duration {
        CODE_TTL.saturating_sub(now.saturating_duration_since(self.opened))
    }

    pub fn check(&self, now: Instant) -> Result<(), PairError> {
        if self.attempts_left == 0 {
            return Err(PairError::TooManyAttempts);
        }
        if now.saturating_duration_since(self.opened) > CODE_TTL {
            return Err(PairError::Expired);
        }
        Ok(())
    }
}

/// A verified join request, held by the member between [`host_handshake`] and
/// [`host_finish`]. The session key is zeroized on drop and never printed.
pub struct JoinRequest {
    pub device_name: String,
    key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for JoinRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinRequest")
            .field("device_name", &self.device_name)
            .finish_non_exhaustive()
    }
}

/// Member side. Reads `PairStart`, sends `PairReply`, reads `PairConfirm` and checks it.
/// A wrong `PairConfirm` costs one attempt, sends `PairResult { ok: false }` and
/// returns [`PairError::WrongCode`]. A closed or invalid window is answered with
/// `PairResult { ok: false }` too, so the joiner does not hang.
pub async fn host_handshake<R, W>(
    r: &mut R,
    w: &mut W,
    window: &mut PairingWindow,
    now: Instant,
    me: DeviceId,
    peer: DeviceId,
) -> Result<JoinRequest, PairError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    host_handshake_with(r, w, window, now, me, peer, PAIR_STEP_TIMEOUT).await
}

async fn host_handshake_with<R, W>(
    r: &mut R,
    w: &mut W,
    window: &mut PairingWindow,
    now: Instant,
    me: DeviceId,
    peer: DeviceId,
    step: Duration,
) -> Result<JoinRequest, PairError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if let Err(e) = window.check(now) {
        tracing::debug!(peer = %peer.short(), error = %e, "pairing refused: window closed");
        let _ = send(w, refusal(reason_of(e)), step).await;
        return Err(e);
    }

    let start = match recv(r, step).await? {
        Body::PairStart(s) => s,
        _ => return Err(PairError::Protocol),
    };
    let password = Password::new(window.code.as_str());
    let (spake, reply) =
        Spake2::<Ed25519Group>::start_b(&password, &SpakeId::new(&peer.0), &SpakeId::new(&me.0));
    let key = session_key(spake.finish(&start.spake))?;
    send(w, Body::PairReply(PairReply { spake: reply }), step).await?;

    let confirm = match recv(r, step).await? {
        Body::PairConfirm(c) => c.confirm,
        _ => return Err(PairError::Protocol),
    };
    if !verify_confirm(&key, CONFIRM_A, &confirm) {
        window.attempts_left = window.attempts_left.saturating_sub(1);
        tracing::debug!(
            peer = %peer.short(),
            attempts_left = window.attempts_left,
            "pairing: wrong confirmation"
        );
        let _ = send(w, refusal(REASON_GENERIC), step).await;
        return Err(PairError::WrongCode);
    }
    tracing::debug!(peer = %peer.short(), "pairing: joiner confirmed");
    Ok(JoinRequest {
        device_name: start.device_name,
        key,
    })
}

/// Member side, after adding the new machine to the log: sends the log with the
/// member's own confirmation.
pub async fn host_finish<W>(
    w: &mut W,
    req: &JoinRequest,
    entries: Vec<SignedEntry>,
) -> Result<(), PairError>
where
    W: AsyncWrite + Unpin,
{
    let result = PairResult {
        ok: true,
        confirm: confirm_tag(&req.key, CONFIRM_B),
        entries,
        reason: 0,
    };
    send(w, Body::PairResult(result), PAIR_STEP_TIMEOUT).await
}

/// Member side, when the new machine cannot be added after a successful handshake:
/// sends `PairResult { ok: false }` with the reason matching `e`.
pub async fn host_refuse<W>(w: &mut W, e: PairError) -> Result<(), PairError>
where
    W: AsyncWrite + Unpin,
{
    send(w, refusal(reason_of(e)), PAIR_STEP_TIMEOUT).await
}

/// New-machine side. Returns the received log once `PairResult.confirm` checks out.
pub async fn join_handshake<R, W>(
    r: &mut R,
    w: &mut W,
    code: &PairingCode,
    me: DeviceId,
    device_name: &str,
    host: DeviceId,
) -> Result<Vec<SignedEntry>, PairError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    join_handshake_with(r, w, code, me, device_name, host, PAIR_STEP_TIMEOUT).await
}

async fn join_handshake_with<R, W>(
    r: &mut R,
    w: &mut W,
    code: &PairingCode,
    me: DeviceId,
    device_name: &str,
    host: DeviceId,
    step: Duration,
) -> Result<Vec<SignedEntry>, PairError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let password = Password::new(code.as_str());
    let (spake, start) =
        Spake2::<Ed25519Group>::start_a(&password, &SpakeId::new(&me.0), &SpakeId::new(&host.0));
    let start = PairStart {
        spake: start,
        device_name: device_name.to_string(),
    };
    send(w, Body::PairStart(start), step).await?;

    let reply = match recv(r, step).await? {
        Body::PairReply(p) => p.spake,
        // The member refuses up front when its window is closed.
        Body::PairResult(PairResult {
            ok: false, reason, ..
        }) => return Err(error_of_reason(reason)),
        _ => return Err(PairError::Protocol),
    };
    let key = session_key(spake.finish(&reply))?;
    let confirm = PairConfirm {
        confirm: confirm_tag(&key, CONFIRM_A),
    };
    send(w, Body::PairConfirm(confirm), step).await?;

    let result = match recv(r, step).await? {
        Body::PairResult(res) => res,
        _ => return Err(PairError::Protocol),
    };
    // A refusal (with its reason), or an acceptance the member cannot prove with K
    // (not the member we think, or a man in the middle), are both a failed pairing.
    if !result.ok {
        tracing::debug!(host = %host.short(), reason = result.reason, "pairing: host refused");
        return Err(error_of_reason(result.reason));
    }
    if !verify_confirm(&key, CONFIRM_B, &result.confirm) {
        tracing::debug!(host = %host.short(), "pairing: host failed to confirm");
        return Err(PairError::WrongCode);
    }
    tracing::debug!(host = %host.short(), entries = result.entries.len(), "pairing: done");
    Ok(result.entries)
}

fn refusal(reason: u32) -> Body {
    Body::PairResult(PairResult {
        ok: false,
        confirm: Vec::new(),
        entries: Vec::new(),
        reason,
    })
}

/// Copies the SPAKE2 output into a zeroizing key; a `finish` error (malformed peer
/// message) is a protocol error.
fn session_key<E>(out: Result<Vec<u8>, E>) -> Result<Zeroizing<[u8; 32]>, PairError> {
    let out = Zeroizing::new(out.map_err(|_| PairError::Protocol)?);
    let key: [u8; 32] = out.as_slice().try_into().map_err(|_| PairError::Protocol)?;
    Ok(Zeroizing::new(key))
}

fn mac(key: &[u8; 32], label: &[u8]) -> HmacSha256 {
    let mut mac =
        <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(label);
    mac
}

fn confirm_tag(key: &[u8; 32], label: &[u8]) -> Vec<u8> {
    mac(key, label).finalize().into_bytes().to_vec()
}

/// Constant-time comparison.
fn verify_confirm(key: &[u8; 32], label: &[u8], tag: &[u8]) -> bool {
    mac(key, label).verify_slice(tag).is_ok()
}

async fn send<W: AsyncWrite + Unpin>(
    w: &mut W,
    body: Body,
    step: Duration,
) -> Result<(), PairError> {
    let env = Envelope { body: Some(body) };
    match tokio::time::timeout(step, write_frame(w, &env)).await {
        Ok(res) => res.map_err(PairError::from),
        Err(_) => Err(PairError::Io),
    }
}

/// Reads one pairing message; its wire is pre-scanned before decoding (a
/// `PairResult` of more than `MAX_LOG_ENTRIES` entries, or anything the scan
/// cannot parse, is a protocol error: see [`crate::wire::frame_within_caps`]).
async fn recv<R: AsyncRead + Unpin>(r: &mut R, step: Duration) -> Result<Body, PairError> {
    let read = crate::wire::read_checked_frame(r, |_| hyphen_proto::MAX_FRAME_LEN);
    match tokio::time::timeout(step, read).await {
        Ok(Ok(Some(env))) => env.body.ok_or(PairError::Protocol),
        Ok(Ok(None)) => Err(PairError::Protocol),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Err(PairError::Io),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyphen_proto::v1::{envelope::Body, Envelope, PairResult, PairStart, SignedEntry};
    use hyphen_proto::{read_frame, write_frame};
    use spake2::{Ed25519Group, Identity as SpakeId, Password, Spake2};
    use tokio::io::{split, DuplexStream, ReadHalf, WriteHalf};

    const ID_N: DeviceId = DeviceId([0x11; 32]);
    const ID_M: DeviceId = DeviceId([0x22; 32]);
    const ID_X: DeviceId = DeviceId([0x33; 32]);

    type Half = (ReadHalf<DuplexStream>, WriteHalf<DuplexStream>);

    /// Two crossed (reader, writer) couples: what one writes, the other reads.
    fn duplex_pair() -> (Half, Half) {
        let (a, b) = tokio::io::duplex(64 * 1024);
        (split(a), split(b))
    }

    fn other_code(code: &PairingCode) -> PairingCode {
        let s = if code.as_str() == "000000" {
            "000001"
        } else {
            "000000"
        };
        PairingCode::parse(s).unwrap()
    }

    /// One full pairing attempt between a host using `win` and a joiner using `code`
    /// and believing it talks to `host_id_seen_by_joiner`.
    async fn attempt(
        win: &mut PairingWindow,
        now: Instant,
        code: &PairingCode,
        host_id_seen_by_joiner: DeviceId,
    ) -> (Result<(), PairError>, Result<Vec<SignedEntry>, PairError>) {
        let ((mut hr, mut hw), (mut jr, mut jw)) = duplex_pair();
        let host = async {
            let req = host_handshake(&mut hr, &mut hw, win, now, ID_M, ID_N).await?;
            host_finish(&mut hw, &req, vec![]).await
        };
        let join = join_handshake(&mut jr, &mut jw, code, ID_N, "pc-n", host_id_seen_by_joiner);
        tokio::join!(host, join)
    }

    #[test]
    fn code_format() {
        let c = PairingCode::generate();
        assert!(c.as_str().len() == 6 && c.as_str().bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(PairingCode::parse("123 456").unwrap().as_str(), "123456");
        assert_eq!(PairingCode::parse("123-456").unwrap().as_str(), "123456");
        assert!(PairingCode::parse("12345").is_none());
        assert!(PairingCode::parse("12345a").is_none());
    }

    #[test]
    fn code_parse_rejects_non_ascii_digits_and_long_input() {
        assert!(PairingCode::parse("1234567").is_none());
        assert!(PairingCode::parse("١٢٣٤٥٦").is_none());
        assert!(PairingCode::parse("").is_none());
    }

    #[test]
    fn code_parse_accepts_only_single_space_or_dash_grouping() {
        for ok in ["123456", "123-456", "123 456", "12 34 56", " 123 456 "] {
            assert_eq!(
                PairingCode::parse(ok).map(|c| c.as_str().to_string()),
                Some("123456".to_string()),
                "{ok:?}"
            );
        }
        for bad in [
            "12a456", "123\t456", "123\n456", "123\r456", "123  456", "123--456", "123 -456",
            "-123456", "123456-", "\t123456",
        ] {
            assert!(PairingCode::parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn generated_codes_vary_and_are_well_formed() {
        let codes: std::collections::HashSet<String> = (0..50)
            .map(|_| PairingCode::generate().as_str().to_string())
            .collect();
        assert!(codes.len() > 40);
        assert!(codes
            .iter()
            .all(|c| c.len() == 6 && c.bytes().all(|b| b.is_ascii_digit())));
    }

    #[test]
    fn debug_never_prints_secrets() {
        let code = PairingCode::parse("482913").unwrap();
        assert_eq!(format!("{code:?}"), "PairingCode(******)");
        let win = PairingWindow::open(Instant::now());
        let shown = format!("{win:?}");
        assert!(!shown.contains(win.code().as_str()), "{shown}");
        let req = JoinRequest {
            device_name: "pc-n".into(),
            key: Zeroizing::new([0xab; 32]),
        };
        let shown = format!("{req:?}");
        assert!(shown.contains("pc-n"));
        assert!(!shown.contains("ab") && !shown.contains("171"), "{shown}");
    }

    #[tokio::test]
    async fn right_code_delivers_the_log() {
        let now = Instant::now();
        let mut win = PairingWindow::open(now);
        let code = win.code().clone();
        let ((mut hr, mut hw), (mut jr, mut jw)) = duplex_pair();
        let host = tokio::spawn(async move {
            let req = host_handshake(&mut hr, &mut hw, &mut win, now, ID_M, ID_N)
                .await
                .unwrap();
            assert_eq!(req.device_name, "pc-n");
            host_finish(
                &mut hw,
                &req,
                vec![SignedEntry {
                    payload: vec![9],
                    ..Default::default()
                }],
            )
            .await
            .unwrap();
        });
        let entries = join_handshake(&mut jr, &mut jw, &code, ID_N, "pc-n", ID_M)
            .await
            .unwrap();
        assert_eq!(entries[0].payload, vec![9]);
        host.await.unwrap();
    }

    #[tokio::test]
    async fn an_oversized_pair_result_is_refused_before_decoding() {
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        let result = |n| Envelope {
            body: Some(Body::PairResult(PairResult {
                ok: true,
                confirm: vec![1; 32],
                entries: vec![SignedEntry::default(); n],
                reason: 0,
            })),
        };
        let max = crate::wire::MAX_LOG_ENTRIES;
        write_frame(&mut a, &result(max + 1)).await.unwrap();
        write_frame(&mut a, &result(max)).await.unwrap();
        let step = Duration::from_secs(2);
        assert_eq!(recv(&mut b, step).await, Err(PairError::Protocol));
        assert!(
            matches!(recv(&mut b, step).await, Ok(Body::PairResult(r)) if r.entries.len() == max)
        );
    }

    #[tokio::test]
    async fn wrong_code_fails_on_both_sides_and_costs_an_attempt() {
        let now = Instant::now();
        let mut win = PairingWindow::open(now);
        let wrong = other_code(win.code());
        let (host, join) = attempt(&mut win, now, &wrong, ID_M).await;
        assert_eq!(host, Err(PairError::WrongCode));
        assert_eq!(join, Err(PairError::WrongCode));
        assert_eq!(win.attempts_left(), 2);
    }

    #[tokio::test]
    async fn window_closes_after_three_failures() {
        let now = Instant::now();
        let mut win = PairingWindow::open(now);
        let right = win.code().clone();
        let wrong = other_code(&right);
        for left in [2, 1, 0] {
            let (host, join) = attempt(&mut win, now, &wrong, ID_M).await;
            assert_eq!(host, Err(PairError::WrongCode));
            assert_eq!(join, Err(PairError::WrongCode));
            assert_eq!(win.attempts_left(), left);
        }
        assert_eq!(win.check(now), Err(PairError::TooManyAttempts));
        // Even the right code is refused now, and the joiner does not hang.
        let (host, join) = attempt(&mut win, now, &right, ID_M).await;
        assert_eq!(host, Err(PairError::TooManyAttempts));
        assert_eq!(join, Err(PairError::TooManyAttempts));
        assert_eq!(win.attempts_left(), 0);
    }

    #[tokio::test]
    async fn host_refusal_after_confirmation_carries_its_reason() {
        for (reason, expected) in [
            (PairError::Revoked, PairError::Revoked),
            (PairError::GroupFull, PairError::GroupFull),
            (PairError::Protocol, PairError::WrongCode),
        ] {
            let now = Instant::now();
            let mut win = PairingWindow::open(now);
            let code = win.code().clone();
            let ((mut hr, mut hw), (mut jr, mut jw)) = duplex_pair();
            let host = async {
                host_handshake(&mut hr, &mut hw, &mut win, now, ID_M, ID_N)
                    .await
                    .unwrap();
                host_refuse(&mut hw, reason).await
            };
            let join = join_handshake(&mut jr, &mut jw, &code, ID_N, "pc-n", ID_M);
            let (sent, res) = tokio::join!(host, join);
            assert_eq!(sent, Ok(()));
            assert_eq!(res, Err(expected), "{reason:?}");
        }
    }

    #[test]
    fn refusal_reasons_roundtrip() {
        for e in [
            PairError::WrongCode,
            PairError::Revoked,
            PairError::GroupFull,
            PairError::Expired,
            PairError::TooManyAttempts,
            PairError::Internal,
        ] {
            assert_eq!(error_of_reason(reason_of(e)), e);
        }
        assert_eq!(reason_of(PairError::Io), REASON_GENERIC);
        assert_eq!(error_of_reason(999), PairError::WrongCode);
        assert_eq!(reason_of(PairError::Internal), 5);
    }

    #[test]
    fn confirmations_use_the_v2_labels() {
        assert_eq!(CONFIRM_A, b"hyphen-pair/2 confirm A");
        assert_eq!(CONFIRM_B, b"hyphen-pair/2 confirm B");
        // The tags are keyed with these exact labels.
        let key = [7u8; 32];
        let tag = confirm_tag(&key, CONFIRM_A);
        assert!(verify_confirm(&key, b"hyphen-pair/2 confirm A", &tag));
        assert!(!verify_confirm(&key, b"hyphen-pair/1 confirm A", &tag));
    }

    #[tokio::test]
    async fn window_expires_after_120_seconds() {
        let now = Instant::now();
        let win = PairingWindow::open(now);
        assert_eq!(win.check(now + Duration::from_secs(119)), Ok(()));
        assert_eq!(
            win.check(now + Duration::from_secs(121)),
            Err(PairError::Expired)
        );
    }

    #[tokio::test]
    async fn expired_window_refuses_the_right_code() {
        let now = Instant::now();
        let mut win = PairingWindow::open(now);
        let code = win.code().clone();
        let (host, join) = attempt(&mut win, now + Duration::from_secs(121), &code, ID_M).await;
        assert_eq!(host, Err(PairError::Expired));
        assert_eq!(join, Err(PairError::Expired));
        assert_eq!(win.attempts_left(), 3);
    }

    #[tokio::test]
    async fn mismatched_identities_fail_like_a_wrong_code() {
        let now = Instant::now();
        let mut win = PairingWindow::open(now);
        let code = win.code().clone();
        let (host, join) = attempt(&mut win, now, &code, ID_X).await;
        assert_eq!(host, Err(PairError::WrongCode));
        assert_eq!(join, Err(PairError::WrongCode));
        assert_eq!(win.attempts_left(), 2);
    }

    #[tokio::test]
    async fn truncated_stream_is_a_protocol_or_io_error() {
        let now = Instant::now();
        let mut win = PairingWindow::open(now);
        let pw = Password::new(win.code().as_str());
        let ((mut hr, mut hw), (jr, mut jw)) = duplex_pair();
        let (_s, msg) =
            Spake2::<Ed25519Group>::start_a(&pw, &SpakeId::new(&ID_N.0), &SpakeId::new(&ID_M.0));
        let start = Envelope {
            body: Some(Body::PairStart(PairStart {
                spake: msg,
                device_name: "pc-n".into(),
            })),
        };
        write_frame(&mut jw, &start).await.unwrap();
        drop(jw);
        drop(jr);
        let res = host_handshake(&mut hr, &mut hw, &mut win, now, ID_M, ID_N).await;
        assert!(
            matches!(res, Err(PairError::Io) | Err(PairError::Protocol)),
            "{res:?}"
        );
        assert_eq!(win.attempts_left(), 3);
    }

    #[tokio::test]
    async fn malformed_spake_message_is_protocol_and_free() {
        let now = Instant::now();
        let mut win = PairingWindow::open(now);
        let ((mut hr, mut hw), (_jr, mut jw)) = duplex_pair();
        let start = Envelope {
            body: Some(Body::PairStart(PairStart {
                spake: vec![0xff; 5],
                device_name: "pc-n".into(),
            })),
        };
        write_frame(&mut jw, &start).await.unwrap();
        let res = host_handshake(&mut hr, &mut hw, &mut win, now, ID_M, ID_N).await;
        assert_eq!(res.unwrap_err(), PairError::Protocol);
        assert_eq!(win.attempts_left(), 3);
    }

    #[tokio::test]
    async fn unexpected_message_type_is_protocol() {
        let now = Instant::now();
        let mut win = PairingWindow::open(now);
        let ((mut hr, mut hw), (_jr, mut jw)) = duplex_pair();
        let wrong = Envelope {
            body: Some(Body::PairResult(PairResult::default())),
        };
        write_frame(&mut jw, &wrong).await.unwrap();
        let res = host_handshake(&mut hr, &mut hw, &mut win, now, ID_M, ID_N).await;
        assert_eq!(res.unwrap_err(), PairError::Protocol);
        assert_eq!(win.attempts_left(), 3);
    }

    #[tokio::test]
    async fn stalled_peer_times_out_as_io() {
        let now = Instant::now();
        let mut win = PairingWindow::open(now);
        let code = win.code().clone();
        // The joiner halves stay alive (no EOF) but never send anything.
        let ((mut hr, mut hw), (_jr, _jw)) = duplex_pair();
        let step = Duration::from_millis(50);
        let res = host_handshake_with(&mut hr, &mut hw, &mut win, now, ID_M, ID_N, step).await;
        assert_eq!(res.unwrap_err(), PairError::Io);
        assert_eq!(win.attempts_left(), 3);
        // The joiner side too: the host never answers.
        let ((_hr2, _hw2), (mut jr2, mut jw2)) = duplex_pair();
        let res = join_handshake_with(&mut jr2, &mut jw2, &code, ID_N, "pc-n", ID_M, step).await;
        assert_eq!(res.unwrap_err(), PairError::Io);
    }

    /// A fake host that knows the code but cannot prove the final confirmation
    /// (sends `ok: true` with a bogus confirm): the joiner must refuse the log.
    #[tokio::test]
    async fn joiner_rejects_a_bad_host_confirmation() {
        let now = Instant::now();
        let mut win = PairingWindow::open(now);
        let code = win.code().clone();
        let ((mut hr, mut hw), (mut jr, mut jw)) = duplex_pair();
        let host = async {
            host_handshake(&mut hr, &mut hw, &mut win, now, ID_M, ID_N)
                .await
                .unwrap();
            let bogus = Envelope {
                body: Some(Body::PairResult(PairResult {
                    ok: true,
                    confirm: vec![0; 32],
                    entries: vec![SignedEntry::default()],
                    reason: 0,
                })),
            };
            write_frame(&mut hw, &bogus).await.unwrap();
        };
        let join = join_handshake(&mut jr, &mut jw, &code, ID_N, "pc-n", ID_M);
        let ((), res) = tokio::join!(host, join);
        assert_eq!(res, Err(PairError::WrongCode));
    }

    #[tokio::test]
    async fn host_drops_without_answer_is_io_for_joiner() {
        let code = PairingCode::parse("123456").unwrap();
        let ((hr, hw), (mut jr, mut jw)) = duplex_pair();
        let host = async move {
            let mut hr = hr;
            let _ = read_frame(&mut hr).await;
            drop(hw);
        };
        let join = join_handshake(&mut jr, &mut jw, &code, ID_N, "pc-n", ID_M);
        let ((), res) = tokio::join!(host, join);
        assert_eq!(res, Err(PairError::Io));
    }
}
