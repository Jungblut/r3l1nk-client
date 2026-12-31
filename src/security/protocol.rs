//! Decides when to run handshakes and which packets to trust.
//!
//! This does no I/O: it is told about packets and time, and returns packets to send.

use alloc::vec::Vec;

use super::certificate::{MAX_CERTIFICATE_LEN, address_uri, same_serial};
use super::handshake::{
    Failure, Incoming, Initiator, MAX_FRAGMENTS, MAX_MESSAGE_LEN, Outgoing, Responder,
};
use super::session::Session;
use super::{Random, SecurityConfig, VerifiedCertificate, verify_certificate};
use crate::error::{CertificateError, FragmentationError, Result, SecurityError};
use crate::message::{Envelope, EnvelopeContent, MAX_FRAGMENT_DATA, MessageId};
use crate::peer::PeerEvent;
use crate::transport::PeerAddress;

/// Concurrent handshakes; each needs up to about 20 KB of heap.
const MAX_HANDSHAKES: usize = 4;
/// Envelope overhead of a handshake fragment.
const FRAGMENT_OVERHEAD: usize = 30;
/// Don't contact a peer again for this long (in milliseconds) after it failed to authenticate.
const FAILURE_BACKOFF_MS: u64 = 10_000;
/// Accept packets sealed with the previous keys for this long (in milliseconds).
const PREVIOUS_SESSION_MS: u64 = 10_000;
/// Minimum age of a session (in milliseconds) before a peer can ask to replace it.
const MIN_SESSION_AGE_MS: u64 = 1_000;

enum State {
    /// We sent message 1.
    SentKey(Initiator),
    /// We sent message 3 and wait for a packet sealed with the new keys.
    SentProof(Session),
    /// We are receiving message 1.
    ReceivingKey,
    /// We sent message 2.
    SentAnswer(Responder),
}

struct Handshake {
    peer: PeerAddress,
    id: u32,
    started_at: u64,
    state: State,
    outgoing: Option<Outgoing>,
    incoming: Option<Incoming>,
}

struct Peer {
    address: PeerAddress,
    current: Session,
    /// Kept briefly for packets that were on their way during a rekey.
    previous: Option<Session>,
    last_received: u64,
}

/// What the node has to do after handling a packet or the passing of time.
#[derive(Default)]
pub(crate) struct Output {
    /// Packets to send as they are.
    pub packets: Vec<(PeerAddress, EnvelopeContent)>,
    /// A trustworthy message from the peer.
    pub opened: Option<(MessageId, EnvelopeContent)>,
    /// Peers we no longer talk to.
    pub released: Vec<PeerAddress>,
    /// What to tell the application.
    pub events: Vec<PeerEvent>,
}

pub(crate) struct Security {
    local: PeerAddress,
    config: SecurityConfig,
    chunk: usize,
    max_peers: usize,
    /// Sessions of peers silent for this long (in milliseconds) can be replaced.
    stale_ms: u64,
    peers: Vec<Peer>,
    handshakes: Vec<Handshake>,
    /// Peers that failed to authenticate, and when to try again.
    backoff: Vec<(PeerAddress, u64)>,
    /// Peers we sent something to without having a session.
    contacted: Vec<PeerAddress>,
}

impl Security {
    pub fn new(
        config: SecurityConfig,
        local: PeerAddress,
        mtu: usize,
        max_peers: usize,
        stale_ms: u64,
    ) -> Result<Self> {
        let chunk = mtu.saturating_sub(FRAGMENT_OVERHEAD).min(MAX_FRAGMENT_DATA);
        if chunk * MAX_FRAGMENTS < MAX_MESSAGE_LEN {
            return Err(FragmentationError::MtuTooSmall.into());
        }
        debug_assert!(config.identity.certificate.len() <= MAX_CERTIFICATE_LEN);

        // Our peers would reject us for these, so report them where they can be fixed
        if config.identity.address() != local {
            log::error!("Certificate must contain URI:{}", address_uri(&local));
            return Err(SecurityError::Certificate(CertificateError::WrongAddress).into());
        }
        if let Some(now) = (config.unix_time)() {
            verify_certificate(
                &config.identity.certificate,
                &config.trust_anchors,
                &config.revoked_serials,
                local,
                now,
            )
            .map_err(SecurityError::Certificate)?;
        }
        Ok(Self {
            local,
            config,
            chunk,
            max_peers,
            stale_ms,
            peers: Vec::new(),
            handshakes: Vec::new(),
            backoff: Vec::new(),
            contacted: Vec::new(),
        })
    }

    /// Addresses of all authenticated peers.
    pub fn authenticated(&self) -> Vec<PeerAddress> {
        self.peers.iter().map(|p| p.address).collect()
    }

    pub fn is_authenticated(&self, peer: &PeerAddress) -> bool {
        self.peers.iter().any(|p| p.address == *peer)
    }

    /// Replace the revocation list and end sessions with revoked peers.
    pub fn set_revoked(&mut self, serials: Vec<Vec<u8>>) -> Output {
        self.config.revoked_serials = serials;
        let revoked = &self.config.revoked_serials;
        let is_revoked = |s: &Session| revoked.iter().any(|r| same_serial(r, &s.serial));
        self.handshakes
            .retain(|h| !matches!(&h.state, State::SentProof(s) if is_revoked(s)));
        let ended: Vec<_> = self
            .peers
            .iter()
            .filter(|p| is_revoked(&p.current))
            .map(|p| p.address)
            .collect();
        self.peers.retain(|p| !ended.contains(&p.address));
        Output {
            events: ended.iter().copied().map(PeerEvent::SessionEnded).collect(),
            released: ended,
            ..Output::default()
        }
    }

    /// Forget a peer.
    pub fn remove(&mut self, peer: &PeerAddress) -> Output {
        let mut out = Output {
            released: alloc::vec![*peer],
            ..Output::default()
        };
        if self.is_authenticated(peer) {
            out.events.push(PeerEvent::SessionEnded(*peer));
        }
        self.peers.retain(|p| p.address != *peer);
        self.handshakes.retain(|h| h.peer != *peer);
        out
    }

    /// Encrypt a message fragment for a peer.
    pub fn seal(
        &mut self,
        peer: &PeerAddress,
        id: MessageId,
        content: &EnvelopeContent,
    ) -> Result<EnvelopeContent> {
        let session = self
            .peers
            .iter_mut()
            .find(|p| p.address == *peer)
            .map(|p| &mut p.current)
            .ok_or(SecurityError::NotAuthenticated)?;
        seal(session, &self.local, peer, id, content)
    }

    /// Try to get a session with a peer.
    pub fn connect(&mut self, peer: PeerAddress, now: u64) -> Output {
        let mut out = Output::default();
        self.request_session(peer, now, &mut out);
        self.note_contacts(&out);
        out
    }

    /// Handle a packet from a peer.
    pub fn handle(&mut self, peer: PeerAddress, content: EnvelopeContent, now: u64) -> Output {
        let mut out = Output::default();
        match content {
            EnvelopeContent::Hello { needs_session } => {
                let session = self.peers.iter().find(|p| p.address == peer);
                let wanted = session.is_none_or(|p| {
                    // The peer has lost the session, e.g. because it rebooted
                    needs_session
                        && now.saturating_sub(p.current.established_at) >= MIN_SESSION_AGE_MS
                });
                if wanted && self.initiates(&peer) {
                    self.start(peer, now, &mut out);
                }
            }
            EnvelopeContent::Handshake {
                handshake,
                message,
                index,
                total,
                data,
            } => self.on_fragment(
                peer,
                (handshake, message, index, total),
                &data,
                now,
                &mut out,
            ),
            EnvelopeContent::HandshakeAck {
                handshake,
                message,
                received,
            } => {
                let current = self
                    .handshakes
                    .iter_mut()
                    .find(|h| h.peer == peer && h.id == handshake);
                if let Some(outgoing) = current.and_then(|h| h.outgoing.as_mut()) {
                    outgoing.acknowledge(message, received);
                    out.packets
                        .extend(outgoing.poll(now).into_iter().map(|p| (peer, p)));
                }
            }
            EnvelopeContent::Sealed {
                session,
                counter,
                data,
            } => self.on_sealed(peer, session, counter, &data, now, &mut out),
            // Not authenticated. Accepting these would make everything else pointless.
            EnvelopeContent::Complete { .. }
            | EnvelopeContent::Fragment { .. }
            | EnvelopeContent::Data { .. }
            | EnvelopeContent::Ack { .. } => {
                log::debug!("Ignoring unauthenticated packet from {:?}", peer);
            }
        }
        self.note_contacts(&out);
        out
    }

    /// Retransmit, rekey and clean up. Call this several times per second.
    pub fn poll(&mut self, now: u64) -> Output {
        let mut out = Output::default();

        let timeout = self.config.handshake_timeout_ms;
        self.handshakes
            .retain(|h| now.saturating_sub(h.started_at) < timeout);
        for handshake in &mut self.handshakes {
            if let Some(outgoing) = &mut handshake.outgoing {
                let packets = outgoing.poll(now).into_iter();
                out.packets.extend(packets.map(|p| (handshake.peer, p)));
            }
        }

        let unix_time = (self.config.unix_time)();
        let rekey = self.config.rekey_interval_ms;
        let mut due = Vec::new();
        self.peers.retain_mut(|peer| {
            let session = &peer.current;
            let age = now.saturating_sub(session.established_at);
            if age >= PREVIOUS_SESSION_MS {
                peer.previous = None;
            }
            let expired = unix_time.is_some_and(|t| t > session.not_after);
            if expired || age >= rekey.saturating_mul(2) {
                log::info!("Session with {:?} expired", peer.address);
                out.released.push(peer.address);
                out.events.push(PeerEvent::SessionEnded(peer.address));
                return false;
            }
            if age >= rekey || session.needs_rekey() {
                due.push(peer.address);
            }
            true
        });
        for peer in due {
            if self.initiates(&peer) {
                self.start(peer, now, &mut out);
            }
        }

        self.backoff.retain(|(_, until)| *until > now);
        self.note_contacts(&out);
        let (peers, handshakes) = (&self.peers, &self.handshakes);
        self.contacted.retain(|address| {
            if peers.iter().any(|p| p.address == *address) {
                return false;
            }
            let keep = handshakes.iter().any(|h| h.peer == *address);
            if !keep {
                out.released.push(*address);
            }
            keep
        });
        out
    }

    /// Exactly one side of each pair starts handshakes, so they never collide.
    fn initiates(&self, peer: &PeerAddress) -> bool {
        self.local.as_bytes() < peer.as_bytes()
    }

    fn note_contacts(&mut self, out: &Output) {
        for (address, _) in &out.packets {
            if !self.is_authenticated(address) && !self.contacted.contains(address) {
                self.contacted.push(*address);
            }
        }
    }

    fn request_session(&mut self, peer: PeerAddress, now: u64, out: &mut Output) {
        if self.initiates(&peer) {
            self.start(peer, now, out);
        } else if self.contacted.len() < self.max_peers {
            let hello = EnvelopeContent::Hello {
                needs_session: true,
            };
            out.packets.push((peer, hello));
        }
    }

    /// Whether there is room for a session with this peer.
    fn has_room(&self, peer: &PeerAddress, now: u64) -> bool {
        self.is_authenticated(peer)
            || self.peers.len() < self.max_peers
            || self.peers.iter().any(|p| self.is_stale(p, now))
    }

    fn is_stale(&self, peer: &Peer, now: u64) -> bool {
        now.saturating_sub(peer.last_received) > self.stale_ms
    }

    fn start(&mut self, peer: PeerAddress, now: u64, out: &mut Output) {
        if self.handshakes.iter().any(|h| h.peer == peer)
            || self.handshakes.len() >= MAX_HANDSHAKES
            || self
                .backoff
                .iter()
                .any(|(p, until)| *p == peer && *until > now)
            || !self.has_room(&peer, now)
        {
            return;
        }
        let mut random = Random(self.config.fill_random);
        let mut id = [0; 4];
        (random.0)(&mut id);
        let id = u32::from_le_bytes(id);
        let Some((state, message1)) = Initiator::start(&self.local, &peer, id, &mut random) else {
            log::warn!("Failed to generate a key");
            return;
        };
        let mut outgoing = Outgoing::new(id, 1, message1, self.chunk);
        out.packets
            .extend(outgoing.poll(now).into_iter().map(|p| (peer, p)));
        self.handshakes.push(Handshake {
            peer,
            id,
            started_at: now,
            state: State::SentKey(state),
            outgoing: Some(outgoing),
            incoming: None,
        });
    }

    fn on_fragment(
        &mut self,
        peer: PeerAddress,
        (id, message, index, total): (u32, u8, u8, u8),
        data: &[u8],
        now: u64,
        out: &mut Output,
    ) {
        // Messages 1 and 3 come from the initiator, message 2 from the responder
        if !(1..=3).contains(&message) || (message == 2) != self.initiates(&peer) {
            return;
        }
        let ack = |received| EnvelopeContent::HandshakeAck {
            handshake: id,
            message,
            received,
        };

        let mut position = self
            .handshakes
            .iter()
            .position(|h| h.peer == peer && h.id == id);
        if position.is_none() {
            // The peer may have missed that we are done
            let mut peers = self.peers.iter();
            if peers.any(|p| p.address == peer && p.current.id == id) {
                if message == 3 {
                    out.packets.push((peer, ack(u64::MAX)));
                    self.confirm(peer, out);
                }
                return;
            }
            if message != 1 || !self.has_room(&peer, now) {
                return;
            }
            // A new handshake replaces an unfinished one: the peer gave up on that
            self.handshakes.retain(|h| h.peer != peer);
            if self.handshakes.len() >= MAX_HANDSHAKES {
                return; // It will be retransmitted
            }
            self.handshakes.push(Handshake {
                peer,
                id,
                started_at: now,
                state: State::ReceivingKey,
                outgoing: None,
                incoming: None,
            });
            position = Some(self.handshakes.len() - 1);
        }
        let Some(position) = position else { return };
        let handshake = &mut self.handshakes[position];

        let expected = match handshake.state {
            State::ReceivingKey => 1,
            State::SentKey(_) => 2,
            State::SentAnswer(_) => 3,
            State::SentProof(_) => 4,
        };
        if message < expected {
            out.packets.push((peer, ack(u64::MAX))); // Our last ack got lost
            return;
        }
        if message > expected {
            return;
        }
        // An answer implies that the peer has received our message
        handshake.outgoing = None;

        if handshake.incoming.is_none() {
            handshake.incoming = Incoming::new(total);
        }
        let Some(incoming) = &mut handshake.incoming else {
            return;
        };
        if !incoming.add(index, total, data) {
            return;
        }
        out.packets.push((peer, ack(incoming.received())));
        if let Some(message) = incoming.complete() {
            handshake.incoming = None;
            let handshake = self.handshakes.swap_remove(position);
            self.advance(handshake, &message, now, out);
        }
    }

    /// Process a complete handshake message.
    fn advance(&mut self, mut handshake: Handshake, message: &[u8], now: u64, out: &mut Output) {
        let (peer, id) = (handshake.peer, handshake.id);
        let mut random = Random(self.config.fill_random);
        let mut verified = None;
        let check = |der: &[u8]| {
            let certificate = self.check_certificate(der, peer)?;
            let key = certificate.key.clone();
            verified = Some(certificate);
            Ok::<_, SecurityError>(key)
        };

        let result = match &handshake.state {
            State::ReceivingKey => Responder::start(
                &self.local,
                &peer,
                id,
                message,
                &self.config.identity,
                &mut random,
            )
            .map(|(state, reply)| (State::SentAnswer(state), 2, reply))
            .ok_or(Failure::Malformed),
            State::SentKey(state) => state
                .finish(message, &self.config.identity, &mut random, check)
                .and_then(|(reply, secret, transcript)| {
                    let session = new_session(id, &secret, &transcript, true, now, verified)?;
                    Ok((State::SentProof(session), 3, reply))
                }),
            State::SentAnswer(state) => {
                let session = state
                    .finish(message, check)
                    .and_then(|(secret, transcript)| {
                        new_session(id, &secret, &transcript, false, now, verified)
                    });
                match session {
                    Ok(session) => {
                        self.install(peer, session, now, out);
                        self.confirm(peer, out);
                        return;
                    }
                    Err(e) => Err(e),
                }
            }
            State::SentProof(_) => return,
        };

        match result {
            Ok((state, number, reply)) => {
                let mut outgoing = Outgoing::new(id, number, reply, self.chunk);
                out.packets
                    .extend(outgoing.poll(now).into_iter().map(|p| (peer, p)));
                handshake.state = state;
                handshake.outgoing = Some(outgoing);
                self.handshakes.push(handshake);
            }
            Err(e) => {
                log::warn!("Peer {:?} failed to authenticate: {:?}", peer, e);
                self.backoff.push((peer, now + FAILURE_BACKOFF_MS));
                let reason = match e {
                    Failure::Certificate(e) => e,
                    Failure::Malformed | Failure::Signature => SecurityError::HandshakeFailed,
                };
                out.events
                    .push(PeerEvent::AuthenticationFailed { peer, reason });
            }
        }
    }

    fn check_certificate(
        &self,
        der: &[u8],
        peer: PeerAddress,
    ) -> core::result::Result<VerifiedCertificate, SecurityError> {
        let unix_time = (self.config.unix_time)().ok_or(SecurityError::ClockUnavailable)?;
        verify_certificate(
            der,
            &self.config.trust_anchors,
            &self.config.revoked_serials,
            peer,
            unix_time,
        )
        .map_err(SecurityError::Certificate)
    }

    /// Start using a session.
    fn install(&mut self, address: PeerAddress, session: Session, now: u64, out: &mut Output) {
        log::info!("Authenticated {:?}", address);
        if let Some(peer) = self.peers.iter_mut().find(|p| p.address == address) {
            peer.previous = Some(core::mem::replace(&mut peer.current, session));
            peer.last_received = now;
            return;
        }
        if self.peers.len() >= self.max_peers {
            let oldest = (0..self.peers.len())
                .filter(|&i| self.is_stale(&self.peers[i], now))
                .min_by_key(|&i| self.peers[i].last_received);
            let Some(oldest) = oldest else { return };
            let oldest = self.peers.swap_remove(oldest).address;
            out.released.push(oldest);
            out.events.push(PeerEvent::SessionEnded(oldest));
        }
        self.peers.push(Peer {
            address,
            current: session,
            previous: None,
            last_received: now,
        });
        out.events.push(PeerEvent::Authenticated(address));
    }

    /// Show the initiator that we have the new keys, by using them.
    fn confirm(&mut self, peer: PeerAddress, out: &mut Output) {
        if let Ok(sealed) = self.seal(&peer, 0, &EnvelopeContent::Ack { acked_id: 0 }) {
            out.packets.push((peer, sealed));
        }
    }

    fn on_sealed(
        &mut self,
        peer: PeerAddress,
        session: u32,
        counter: u32,
        data: &[u8],
        now: u64,
        out: &mut Output,
    ) {
        let aad = associated_data(&peer, &self.local, session);

        // The first packet with new keys completes our side of the handshake
        let confirmed = self.handshakes.iter_mut().position(|h| {
            h.peer == peer && matches!(&mut h.state, State::SentProof(s) if s.id == session)
        });
        if let Some(i) = confirmed {
            let State::SentProof(new) = &mut self.handshakes[i].state else {
                return;
            };
            let Some(opened) = new.open(&aad, counter, data) else {
                return;
            };
            if let State::SentProof(new) = self.handshakes.swap_remove(i).state {
                self.install(peer, new, now, out);
                out.opened = decode(&opened);
            }
            return;
        }

        let known = self.peers.iter_mut().find(|p| p.address == peer);
        let keys = known.and_then(|p| {
            let keys = if p.current.id == session {
                Some(&mut p.current)
            } else {
                p.previous.as_mut().filter(|s| s.id == session)
            };
            keys.map(|k| (k, &mut p.last_received))
        });
        match keys {
            Some((keys, last_received)) => {
                if let Some(opened) = keys.open(&aad, counter, data) {
                    *last_received = now;
                    out.opened = decode(&opened);
                }
            }
            // The peer thinks we have a session, e.g. because we rebooted
            None if !self.handshakes.iter().any(|h| h.peer == peer) => {
                self.request_session(peer, now, out);
            }
            None => {}
        }
    }
}

fn new_session<E>(
    id: u32,
    secret: &[u8; 32],
    transcript: &[u8; 32],
    is_initiator: bool,
    now: u64,
    certificate: Option<VerifiedCertificate>,
) -> core::result::Result<Session, Failure<E>> {
    let certificate = certificate.ok_or(Failure::Signature)?;
    Ok(Session::new(
        id,
        secret,
        transcript,
        is_initiator,
        now,
        certificate.not_after,
        certificate.serial,
    ))
}

/// Unencrypted packet fields that must not be altered.
fn associated_data(from: &PeerAddress, to: &PeerAddress, session: u32) -> Vec<u8> {
    let mut aad = alloc::vec![Envelope::VERSION];
    for address in [from, to] {
        aad.push(address.as_bytes().len() as u8);
        aad.extend_from_slice(address.as_bytes());
    }
    aad.extend_from_slice(&session.to_le_bytes());
    aad
}

fn seal(
    session: &mut Session,
    from: &PeerAddress,
    to: &PeerAddress,
    id: MessageId,
    content: &EnvelopeContent,
) -> Result<EnvelopeContent> {
    let plain = postcard::to_allocvec(&(id, content))
        .map_err(|_| crate::error::SerializationError::SerializeFailed)?;
    let aad = associated_data(from, to, session.id);
    let (counter, sealed) = session
        .seal(&aad, &plain)
        .ok_or(SecurityError::NotAuthenticated)?;
    Ok(EnvelopeContent::Sealed {
        session: session.id,
        counter,
        data: heapless::Vec::from_slice(&sealed)
            .map_err(|_| crate::error::SerializationError::BufferTooSmall)?,
    })
}

fn decode(opened: &[u8]) -> Option<(MessageId, EnvelopeContent)> {
    postcard::from_bytes(opened).ok()
}
