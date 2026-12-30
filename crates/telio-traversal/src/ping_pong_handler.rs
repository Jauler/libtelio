use crate::endpoint_providers::Error;
use rand::rngs::StdRng;
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    time::Duration,
};
use telio_crypto::{
    PublicKey, SecretKey,
    encryption::{decrypt_request, decrypt_response, encrypt_request, encrypt_response},
};
use telio_model::features::EndpointProvider;
use telio_proto::{
    CodecError, PacketRelayed, PacketTypeRelayed, PingerMsg, Session, Timestamp, WGPort,
};
use telio_task::io::chan;
use telio_utils::{Instant, telio_log_debug, telio_log_warn};
use tokio::{net::UdpSocket, sync::Mutex};

use crate::{connectivity_check::cross_ping_check::CPC_TIMEOUT, endpoint_providers::PongEvent};

/// PingPongHandler will send and receive encrypted Pinger and Ponger messages.
///
/// When Pinger is received it will be validated against configured set of allowed
/// keys. When Ponger message is received it will validate against the set of live
/// sessions.
pub struct PingPongHandler {
    secret_key: SecretKey,
    known_keys: HashSet<PublicKey>,
    known_sessions: HashMap<Session, PublicKey>,
    rng: Mutex<StdRng>,
    /// Timestamps of pings count from here. Peers only copy them into their pongs, so the clocks
    /// of two nodes are never compared.
    started: Instant,
}

impl PingPongHandler {
    /// Create new instance with our secret key to be used during encryption.
    pub fn new(secret_key: SecretKey) -> Self {
        Self {
            secret_key,
            known_keys: Default::default(),
            known_sessions: Default::default(),
            rng: Mutex::new(rand::make_rng()),
            started: Instant::now(),
        }
    }

    /// Configure list of allowed sessions together with maching public keys of peer.
    pub fn configure(&mut self, known_sessions: HashMap<Session, PublicKey>) {
        self.known_keys = known_sessions.values().copied().collect();
        self.known_sessions = known_sessions;
    }

    /// Microseconds since the start, including time suspended
    fn timestamp(&self) -> Timestamp {
        self.started.elapsed().as_micros() as Timestamp
    }

    /// Send a encrypted Pinger message via `udp_socket` to `addr`.
    pub async fn send_ping(
        &mut self,
        addr: SocketAddr,
        wg_port: WGPort,
        udp_socket: &UdpSocket,
        session_id: Session,
        public_key: &PublicKey,
    ) -> Result<(), Error> {
        telio_log_debug!("Sending ping to {:?}", addr);
        let buf = self.encode_ping(wg_port, session_id, public_key).await?;
        udp_socket.send_to(&buf, addr).await?;
        Ok(())
    }

    /// An encrypted Pinger message
    pub async fn encode_ping(
        &self,
        wg_port: WGPort,
        session_id: Session,
        public_key: &PublicKey,
    ) -> Result<Vec<u8>, Error> {
        let ping = PingerMsg::ping(wg_port, session_id, self.timestamp());
        let mut rng = self.rng.lock().await;

        let encrypt_transform = |b: &[u8]| {
            encrypt_request(b, &mut *rng, &self.secret_key, public_key)
                .map_err(|e| CodecError::EncryptionFailed(e.to_string()))
        };

        Ok(ping.encode_and_encrypt(encrypt_transform)?)
    }

    /// Handle incomming message of type Pinger or Ponger.
    ///
    /// Other message types are discarded.
    pub async fn handle_rx_packet(
        &self,
        encrypted_buf: &[u8],
        addr: &SocketAddr,
        wg_port: WGPort,
        udp_socket: &UdpSocket,
        pong_publisher: &Option<chan::Tx<PongEvent>>,
        endpoint_provider: EndpointProvider,
    ) -> Result<(), Error> {
        let decrypt_transform = |packet_type, buf: &[u8]| {
            match packet_type {
                PacketTypeRelayed::Pinger => {
                    decrypt_request(buf, &self.secret_key, |k| self.known_keys.contains(k))
                        .map_err(|e| CodecError::DecryptionFailed(e.to_string()))
                        .map(|(buf, pk)| (buf, Some(pk)))
                }
                // keep inner proto encrypted for now, later on we will decrypt it when we will have access to session to public key mapping
                PacketTypeRelayed::Ponger => Ok((buf.to_vec(), None)),
                _ => Err(CodecError::InvalidType),
            }
        };
        match PacketRelayed::decode_and_decrypt(encrypted_buf, decrypt_transform)? {
            (PacketRelayed::Pinger(packet), Some(remote_pk)) => {
                // Respond with pong
                telio_log_debug!(
                    "Received ping from {:?} ({}), responding from {endpoint_provider:?} ({:?})",
                    addr,
                    packet.get_session(),
                    udp_socket.local_addr()
                );
                let pong = packet
                    .pong(wg_port, &addr.ip(), endpoint_provider)
                    .ok_or(Error::FailedToBuildPongPacket)?;
                let mut rng = self.rng.lock().await;
                let encrypt_transform = |b: &[u8]| {
                    encrypt_response(b, &mut *rng, &self.secret_key, &remote_pk)
                        .map_err(|e| CodecError::EncryptionFailed(e.to_string()))
                };
                let buf = pong.encode_and_encrypt(encrypt_transform)?;
                udp_socket.send_to(&buf, addr).await?;
            }
            (PacketRelayed::Ponger(packet), _) => {
                if let Some(pong_publisher) = pong_publisher.as_ref() {
                    if let Some(remote_pk) = self.known_sessions.get(&packet.get_session()) {
                        let decrypt_transform = |b: &[u8]| {
                            decrypt_response(b, &self.secret_key, remote_pk)
                                .map_err(|e| CodecError::DecryptionFailed(e.to_string()))
                        };
                        let msg = packet.decrypt(decrypt_transform)?;
                        // A pong can wait in the socket while its provider is paused, or while the
                        // system sleeps. By then the peer may have left that address.
                        let rtt = self
                            .timestamp()
                            .checked_sub(msg.get_start_timestamp())
                            .map(Duration::from_micros);
                        let Some(rtt) = rtt.filter(|rtt| *rtt <= CPC_TIMEOUT) else {
                            telio_log_debug!(
                                "Ignoring pong from {:?}, its ping is too old: {:?}",
                                addr,
                                rtt
                            );
                            return Ok(());
                        };
                        telio_log_debug!(
                            "Received pong from {:?} after {:?}, notifying",
                            addr,
                            rtt
                        );
                        pong_publisher
                            .send(PongEvent {
                                addr: *addr,
                                rtt,
                                msg,
                            })
                            .await?;
                    } else {
                        // Such as those of the pings after a CallMeMaybe request
                        telio_log_debug!(
                            "Received pong for unknown session: {}",
                            packet.get_session()
                        );
                    }
                } else {
                    telio_log_warn!(
                        "Received pong from {:?}, No one subscribed for notifications",
                        addr
                    );
                }
            }
            p => {
                telio_log_warn!("Received unknown packet on local endpoint provider {:?}", p);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maplit::hashmap;
    use std::net::Ipv4Addr;
    use telio_task::io::Chan;
    use tokio::time;

    /// Whether a pong is passed on that comes `age` after its ping
    async fn is_pong_accepted(age: Duration) -> bool {
        let (local_sk, remote_sk) = (SecretKey::r#gen(), SecretKey::r#gen());
        let (local_pk, remote_pk) = (local_sk.public(), remote_sk.public());
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = socket.local_addr().unwrap();
        let mut handler = PingPongHandler::new(local_sk);
        handler.configure(hashmap! { 1 => remote_pk });

        // The socket sends to itself, and the test answers as the peer
        handler
            .send_ping(addr, WGPort(1), &socket, 1, &remote_pk)
            .await
            .unwrap();
        let mut buf = [0u8; 1500];
        let len = socket.recv(&mut buf).await.unwrap();
        let (ping, _) = PingerMsg::decode_and_decrypt(&buf[..len], |_, b| {
            Ok(decrypt_request(b, &remote_sk, |_| true)
                .map(|(buf, pk)| (buf, Some(pk)))
                .unwrap())
        })
        .unwrap();
        let pong = ping
            .pong(WGPort(2), &addr.ip(), EndpointProvider::Local)
            .unwrap()
            .encode_and_encrypt(|b: &[u8]| {
                Ok(encrypt_response(b, &mut rand::rng(), &remote_sk, &local_pk).unwrap())
            })
            .unwrap();

        time::pause();
        time::advance(age).await;
        let mut events = Chan::<PongEvent>::default();
        handler
            .handle_rx_packet(
                &pong,
                &addr,
                WGPort(1),
                &socket,
                &Some(events.tx),
                EndpointProvider::Local,
            )
            .await
            .unwrap();
        events.rx.try_recv().is_ok()
    }

    #[tokio::test]
    async fn pong_is_accepted_while_the_check_still_waits_for_it() {
        assert!(is_pong_accepted(Duration::ZERO).await);
    }

    #[tokio::test]
    async fn pong_waiting_for_the_next_consolidation_is_accepted() {
        assert!(is_pong_accepted(CPC_TIMEOUT - Duration::from_secs(1)).await);
    }

    #[tokio::test]
    async fn old_pong_is_ignored() {
        assert!(!is_pong_accepted(CPC_TIMEOUT + Duration::from_secs(1)).await);
    }
}
