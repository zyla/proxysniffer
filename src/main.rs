use pcap::Capture;
use pnet_packet::ethernet::{EtherTypes, EthernetPacket};
use pnet_packet::ip::IpNextHeaderProtocols;
use pnet_packet::ipv4::Ipv4Packet;
use pnet_packet::ipv6::Ipv6Packet;
use pnet_packet::tcp::TcpPacket;
use pnet_packet::Packet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[cfg(unix)]
use std::os::unix::io::AsRawFd;

/// PROXY protocol v2 signature (12 bytes)
const PROXY_V2_SIGNATURE: &[u8] = b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A";

/// Address family constants
const AF_INET: u8 = 0x1; // IPv4
const AF_INET6: u8 = 0x2; // IPv6

/// Parse PROXY protocol v2 header and extract client IP address
fn parse_proxy_v2_header(payload: &[u8]) -> Option<IpAddr> {
    // Check if payload is long enough for signature
    if payload.len() < 16 {
        return None;
    }

    // Verify PROXY v2 signature
    if &payload[0..12] != PROXY_V2_SIGNATURE {
        return None;
    }

    // Parse version and command byte
    let version_command = payload[12];
    let version = (version_command >> 4) & 0x0F;

    // Verify version is 2
    if version != 2 {
        return None;
    }

    // Parse address family and protocol
    let family_protocol = payload[13];
    let family = (family_protocol >> 4) & 0x0F;

    // Parse address length (big endian)
    let addr_len = u16::from_be_bytes([payload[14], payload[15]]) as usize;

    // Check if payload contains full address data
    if payload.len() < 16 + addr_len {
        return None;
    }

    let addr_data = &payload[16..16 + addr_len];

    // Extract source IP based on address family
    match family {
        AF_INET => {
            // IPv4: source addr (4 bytes) + dest addr (4 bytes) + ports (4 bytes)
            if addr_data.len() < 12 {
                return None;
            }
            let src_ip = Ipv4Addr::new(
                addr_data[0],
                addr_data[1],
                addr_data[2],
                addr_data[3],
            );
            Some(IpAddr::V4(src_ip))
        }
        AF_INET6 => {
            // IPv6: source addr (16 bytes) + dest addr (16 bytes) + ports (4 bytes)
            if addr_data.len() < 36 {
                return None;
            }
            let src_ip = Ipv6Addr::from([
                addr_data[0], addr_data[1], addr_data[2], addr_data[3],
                addr_data[4], addr_data[5], addr_data[6], addr_data[7],
                addr_data[8], addr_data[9], addr_data[10], addr_data[11],
                addr_data[12], addr_data[13], addr_data[14], addr_data[15],
            ]);
            Some(IpAddr::V6(src_ip))
        }
        _ => None,
    }
}

/// Process a packet and check for PROXY protocol headers
fn process_packet(packet_data: &[u8]) {
    // Parse Ethernet frame
    let eth_packet = match EthernetPacket::new(packet_data) {
        Some(p) => p,
        None => return,
    };

    // Check if it's an IP packet
    match eth_packet.get_ethertype() {
        EtherTypes::Ipv4 => {
            if let Some(ipv4_packet) = Ipv4Packet::new(eth_packet.payload()) {
                process_ip_packet(ipv4_packet.get_next_level_protocol(), ipv4_packet.payload());
            }
        }
        EtherTypes::Ipv6 => {
            if let Some(ipv6_packet) = Ipv6Packet::new(eth_packet.payload()) {
                process_ip_packet(ipv6_packet.get_next_header(), ipv6_packet.payload());
            }
        }
        _ => {}
    }
}

/// Process IP packet payload and check if it's TCP
fn process_ip_packet(protocol: pnet_packet::ip::IpNextHeaderProtocol, payload: &[u8]) {
    if protocol == IpNextHeaderProtocols::Tcp {
        if let Some(tcp_packet) = TcpPacket::new(payload) {
            let tcp_payload = tcp_packet.payload();

            // Check if TCP payload contains PROXY protocol v2 header
            if let Some(client_ip) = parse_proxy_v2_header(tcp_payload) {
                println!("{}", client_ip);
            }
        }
    }
}

#[cfg(unix)]
fn main() {
    let stdin = io::stdin();

    // Open pcap capture from stdin using raw file descriptor
    let mut cap = match unsafe { Capture::from_raw_fd(stdin.as_raw_fd()) } {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error opening stdin capture: {}", e);
            std::process::exit(1);
        }
    };

    // Process packets
    loop {
        match cap.next_packet() {
            Ok(packet) => {
                process_packet(packet.data);
            }
            Err(pcap::Error::TimeoutExpired) => {
                // Timeout is normal for live captures, continue
                continue;
            }
            Err(pcap::Error::NoMorePackets) => {
                // End of stream
                break;
            }
            Err(e) => {
                eprintln!("Error reading packet: {}", e);
                break;
            }
        }
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("This program is only supported on Unix-like systems (Linux, macOS, etc.)");
    eprintln!("Reading pcap from stdin requires Unix file descriptors.");
    std::process::exit(1);
}
