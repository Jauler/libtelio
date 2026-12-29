//! WireGuard tunnel to a STUN server from a socket of ours, without a network interface
//!
//! The public address of a socket can only be found out by sending from it, so the request
//! can't go through the WireGuard interface, which has its own socket.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use neptun::noise::{Tunn, TunnResult};
use pnet_packet::{
    Packet,
    ip::IpNextHeaderProtocols,
    ipv4::{self, Ipv4Flags, Ipv4Packet, MutableIpv4Packet},
    udp::{self, MutableUdpPacket, UdpPacket},
};
use telio_crypto::{PublicKey, SecretKey};
use telio_utils::telio_log_debug;

use super::{Error, MAX_PACKET_SIZE};

const IPV4_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;

/// Meant for a single request: it doesn't renew its session or resend anything
pub(super) struct StunTunnel {
    tunn: Tunn,
    /// Where the encrypted packets go
    endpoint: SocketAddr,
    /// Our address inside the tunnel
    local: SocketAddrV4,
    /// Address of the STUN server inside the tunnel
    server: SocketAddrV4,
}

/// Result of a packet from the server
#[derive(Default)]
pub(super) struct Received {
    /// Packets to send to the endpoint
    pub replies: Vec<Vec<u8>>,
    /// UDP payload sent by the STUN server
    pub payload: Option<Vec<u8>>,
}

impl StunTunnel {
    pub fn new(
        secret_key: SecretKey,
        server_key: &PublicKey,
        endpoint: SocketAddr,
        local_ip: Ipv4Addr,
        server: SocketAddrV4,
    ) -> Result<Self, Error> {
        let tunn = Tunn::new(
            secret_key.into_bytes().into(),
            server_key.0.into(),
            None,
            None,
            0,
            None,
        )
        .map_err(|err| Error::StunTunnelError(err.to_owned()))?;

        Ok(Self {
            tunn,
            endpoint,
            // Nothing else uses the tunnel, so any port is free
            local: SocketAddrV4::new(local_ip, server.port()),
            server,
        })
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    pub fn server(&self) -> SocketAddr {
        self.server.into()
    }

    /// Returns the packet to send to the endpoint. The first one is a handshake, and the
    /// payload follows when the server has answered it
    pub fn send(&mut self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let packet = udp_packet(self.local, self.server, payload)?;
        let mut buf = [0; MAX_PACKET_SIZE];
        match self.tunn.encapsulate(&packet, &mut buf) {
            TunnResult::WriteToNetwork(packet) => Ok(packet.to_vec()),
            result => Err(Error::StunTunnelError(format!("{result:?}"))),
        }
    }

    pub fn receive(&mut self, packet: &[u8]) -> Received {
        let mut received = Received::default();
        let mut buf = [0; MAX_PACKET_SIZE];
        let mut packet = packet;

        loop {
            match self.tunn.decapsulate(None, packet, &mut buf) {
                TunnResult::WriteToNetwork(reply) => received.replies.push(reply.to_vec()),
                TunnResult::WriteToTunnel(inner, _) => {
                    received.payload = udp_payload(inner, self.server, self.local);
                    break;
                }
                TunnResult::Done => break,
                TunnResult::Err(err) => {
                    telio_log_debug!("Dropping packet from {}: {:?}", self.endpoint, err);
                    break;
                }
            }
            // An empty packet asks for what was waiting for the handshake
            packet = &[];
        }

        // Without this the server takes us for unreachable, and sends handshakes for 90 s
        if received.payload.is_some()
            && let TunnResult::WriteToNetwork(keepalive) = self.tunn.encapsulate(&[], &mut buf)
        {
            received.replies.push(keepalive.to_vec());
        }

        received
    }
}

fn udp_packet(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Result<Vec<u8>, Error> {
    let too_long = || Error::StunTunnelError("STUN request is too long".to_owned());
    let udp_len = UDP_HEADER_LEN + payload.len();
    let ip_len = IPV4_HEADER_LEN + udp_len;

    let mut udp_buf = vec![0; udp_len];
    let mut udp = MutableUdpPacket::new(&mut udp_buf).ok_or_else(too_long)?;
    udp.set_source(src.port());
    udp.set_destination(dst.port());
    udp.set_length(udp_len.try_into().map_err(|_| too_long())?);
    udp.set_payload(payload);
    udp.set_checksum(udp::ipv4_checksum(&udp.to_immutable(), src.ip(), dst.ip()));

    let mut ip_buf = vec![0; ip_len];
    let mut ip = MutableIpv4Packet::new(&mut ip_buf).ok_or_else(too_long)?;
    ip.set_version(4);
    ip.set_header_length(5);
    ip.set_total_length(ip_len.try_into().map_err(|_| too_long())?);
    ip.set_flags(Ipv4Flags::DontFragment);
    ip.set_ttl(64);
    ip.set_next_level_protocol(IpNextHeaderProtocols::Udp);
    ip.set_source(*src.ip());
    ip.set_destination(*dst.ip());
    ip.set_payload(udp.packet());
    ip.set_checksum(ipv4::checksum(&ip.to_immutable()));

    Ok(ip_buf)
}

/// Payload of a UDP packet, if it is one from `src` to `dst`
fn udp_payload(packet: &[u8], src: SocketAddrV4, dst: SocketAddrV4) -> Option<Vec<u8>> {
    let ip = Ipv4Packet::new(packet)?;
    if ip.get_next_level_protocol() != IpNextHeaderProtocols::Udp {
        return None;
    }
    let udp = UdpPacket::new(ip.payload())?;
    let packet_src = SocketAddrV4::new(ip.get_source(), udp.get_source());
    let packet_dst = SocketAddrV4::new(ip.get_destination(), udp.get_destination());
    (packet_src == src && packet_dst == dst).then(|| udp.payload().to_vec())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// The server's end of the tunnel
    pub struct TestServer {
        tunn: Tunn,
    }

    impl TestServer {
        pub fn new(secret_key: SecretKey, client: &PublicKey) -> Self {
            let tunn = Tunn::new(
                secret_key.into_bytes().into(),
                client.0.into(),
                None,
                None,
                0,
                None,
            );
            Self {
                tunn: tunn.expect("tunnel"),
            }
        }

        /// Returns the packet to send back, and the IP packet that came through the tunnel
        pub fn receive(&mut self, packet: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
            let mut buf = [0; MAX_PACKET_SIZE];
            match self.tunn.decapsulate(None, packet, &mut buf) {
                TunnResult::WriteToNetwork(reply) => (Some(reply.to_vec()), None),
                TunnResult::WriteToTunnel(inner, _) => (None, Some(inner.to_vec())),
                TunnResult::Done => (None, None),
                TunnResult::Err(err) => panic!("server can't read the packet: {err:?}"),
            }
        }

        /// Encrypts a UDP packet
        pub fn send(&mut self, src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
            let packet = udp_packet(src, dst, payload).expect("packet");
            let mut buf = [0; MAX_PACKET_SIZE];
            match self.tunn.encapsulate(&packet, &mut buf) {
                TunnResult::WriteToNetwork(packet) => packet.to_vec(),
                result => panic!("{result:?}"),
            }
        }
    }

    /// Splits a UDP packet into source, destination and payload, checking the checksums
    pub fn parse(packet: &[u8]) -> (SocketAddrV4, SocketAddrV4, Vec<u8>) {
        let ip = Ipv4Packet::new(packet).expect("IP packet");
        assert_eq!(ip.get_checksum(), ipv4::checksum(&ip));
        assert_eq!(ip.get_total_length() as usize, packet.len());
        let udp = UdpPacket::new(ip.payload()).expect("UDP packet");
        let (src, dst) = (ip.get_source(), ip.get_destination());
        assert_eq!(
            udp.get_checksum(),
            udp::ipv4_checksum(&udp.to_immutable(), &src, &dst)
        );
        (
            SocketAddrV4::new(src, udp.get_source()),
            SocketAddrV4::new(dst, udp.get_destination()),
            udp.payload().to_vec(),
        )
    }

    const LOCAL: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(100, 64, 1, 1), 3478);
    const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(100, 64, 0, 4), 3478);

    fn connected() -> (StunTunnel, TestServer) {
        let client_key = SecretKey::r#gen();
        let server_key = SecretKey::r#gen();
        let mut server = TestServer::new(server_key.clone(), &client_key.public());
        let mut client = StunTunnel::new(
            client_key,
            &server_key.public(),
            "192.0.2.1:3478".parse().expect("address"),
            *LOCAL.ip(),
            SERVER,
        )
        .expect("tunnel");

        let init = client.send(b"request").expect("handshake");
        let (response, inner) = server.receive(&init);
        assert_eq!(inner, None);
        let received = client.receive(&response.expect("handshake response"));
        assert_eq!(received.payload, None);

        // The request that waited for the handshake
        let inner = received.replies.iter().find_map(|p| server.receive(p).1);
        assert_eq!(
            parse(&inner.expect("request")),
            (LOCAL, SERVER, b"request".to_vec())
        );
        (client, server)
    }

    #[test]
    fn answer_is_received_and_confirmed() {
        let (mut client, mut server) = connected();
        let received = client.receive(&server.send(SERVER, LOCAL, b"answer"));
        assert_eq!(received.payload, Some(b"answer".to_vec()));

        // A keepalive: valid, but with nothing inside
        assert_eq!(received.replies.len(), 1);
        assert_eq!(server.receive(&received.replies[0]), (None, None));
    }

    #[test]
    fn packets_with_other_addresses_are_ignored() {
        let (mut client, mut server) = connected();
        let other = SocketAddrV4::new(*SERVER.ip(), 1);
        for (src, dst) in [(other, LOCAL), (SERVER, other)] {
            let received = client.receive(&server.send(src, dst, b"answer"));
            assert_eq!(received.payload, None);
            assert!(received.replies.is_empty());
        }
    }

    #[test]
    fn packets_from_others_are_ignored() {
        let (mut client, mut server) = connected();
        let mut forged = server.send(SERVER, LOCAL, b"answer");
        *forged.last_mut().expect("packet") ^= 1;
        for packet in [&forged[..], b"no wireguard", &[]] {
            let received = client.receive(packet);
            assert_eq!(received.payload, None);
            assert!(received.replies.is_empty());
        }
    }
}
