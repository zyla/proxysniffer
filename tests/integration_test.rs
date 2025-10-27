use pcap::{Capture, Linktype, Packet, PacketHeader};
use pnet_base::MacAddr;
use pnet_packet::ethernet::{EtherTypes, MutableEthernetPacket};
use pnet_packet::ip::IpNextHeaderProtocols;
use pnet_packet::ipv4::MutableIpv4Packet;
use pnet_packet::ipv6::MutableIpv6Packet;
use pnet_packet::tcp::MutableTcpPacket;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;
use tempfile::NamedTempFile;

/// PROXY protocol v2 signature
const PROXY_V2_SIGNATURE: &[u8] = b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A";

/// Build a PROXY protocol v2 header for IPv4
fn build_proxy_v2_ipv4(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut header = Vec::new();

    // Signature (12 bytes)
    header.extend_from_slice(PROXY_V2_SIGNATURE);

    // Version and command (version 2, LOCAL/PROXY command)
    // Version 2 = 0x20, PROXY command = 0x01
    header.push(0x21);

    // Address family and protocol
    // AF_INET (0x1) | TCP (0x1) = 0x11
    header.push(0x11);

    // Length of address data (12 bytes for IPv4: 4+4+2+2)
    header.extend_from_slice(&12u16.to_be_bytes());

    // Source address (4 bytes)
    header.extend_from_slice(&src_ip.octets());

    // Destination address (4 bytes)
    header.extend_from_slice(&dst_ip.octets());

    // Source port (2 bytes)
    header.extend_from_slice(&src_port.to_be_bytes());

    // Destination port (2 bytes)
    header.extend_from_slice(&dst_port.to_be_bytes());

    header
}

/// Build a PROXY protocol v2 header for IPv6
fn build_proxy_v2_ipv6(src_ip: Ipv6Addr, dst_ip: Ipv6Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut header = Vec::new();

    // Signature (12 bytes)
    header.extend_from_slice(PROXY_V2_SIGNATURE);

    // Version and command (version 2, PROXY command)
    header.push(0x21);

    // Address family and protocol
    // AF_INET6 (0x2) | TCP (0x1) = 0x21
    header.push(0x21);

    // Length of address data (36 bytes for IPv6: 16+16+2+2)
    header.extend_from_slice(&36u16.to_be_bytes());

    // Source address (16 bytes)
    header.extend_from_slice(&src_ip.octets());

    // Destination address (16 bytes)
    header.extend_from_slice(&dst_ip.octets());

    // Source port (2 bytes)
    header.extend_from_slice(&src_port.to_be_bytes());

    // Destination port (2 bytes)
    header.extend_from_slice(&dst_port.to_be_bytes());

    header
}

/// Create a complete IPv4 packet with PROXY v2 header as TCP payload
fn create_ipv4_packet_with_proxy(
    client_ip: Ipv4Addr,
    proxy_ip: Ipv4Addr,
    server_ip: Ipv4Addr,
) -> Vec<u8> {
    // Build PROXY header
    let proxy_header = build_proxy_v2_ipv4(client_ip, server_ip, 54321, 80);

    // Calculate sizes
    let tcp_header_size = 20;
    let tcp_total_size = tcp_header_size + proxy_header.len();
    let ip_header_size = 20;
    let ip_total_size = ip_header_size + tcp_total_size;
    let eth_header_size = 14;
    let total_size = eth_header_size + ip_total_size;

    let mut packet_buf = vec![0u8; total_size];

    // Build Ethernet frame
    {
        let mut eth_packet = MutableEthernetPacket::new(&mut packet_buf[..]).unwrap();
        eth_packet.set_destination(MacAddr(0x00, 0x00, 0x00, 0x00, 0x00, 0x01));
        eth_packet.set_source(MacAddr(0x00, 0x00, 0x00, 0x00, 0x00, 0x02));
        eth_packet.set_ethertype(EtherTypes::Ipv4);
    }

    // Build IPv4 packet
    {
        let mut ipv4_packet = MutableIpv4Packet::new(&mut packet_buf[eth_header_size..]).unwrap();
        ipv4_packet.set_version(4);
        ipv4_packet.set_header_length(5);
        ipv4_packet.set_total_length(ip_total_size as u16);
        ipv4_packet.set_ttl(64);
        ipv4_packet.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
        ipv4_packet.set_source(proxy_ip);
        ipv4_packet.set_destination(server_ip);

        let checksum = pnet_packet::ipv4::checksum(&ipv4_packet.to_immutable());
        ipv4_packet.set_checksum(checksum);
    }

    // Build TCP packet
    {
        let tcp_start = eth_header_size + ip_header_size;

        // Copy PROXY header into TCP payload first
        let payload_start = tcp_start + tcp_header_size;
        packet_buf[payload_start..payload_start + proxy_header.len()]
            .copy_from_slice(&proxy_header);

        // Now create and configure the TCP packet
        let mut tcp_packet = MutableTcpPacket::new(&mut packet_buf[tcp_start..]).unwrap();
        tcp_packet.set_source(12345);
        tcp_packet.set_destination(80);
        tcp_packet.set_sequence(1000);
        tcp_packet.set_acknowledgement(0);
        tcp_packet.set_data_offset(5);
        tcp_packet.set_flags(0x02); // SYN flag
        tcp_packet.set_window(65535);

        let checksum = pnet_packet::tcp::ipv4_checksum(
            &tcp_packet.to_immutable(),
            &proxy_ip,
            &server_ip,
        );
        tcp_packet.set_checksum(checksum);
    }

    packet_buf
}

/// Create a complete IPv6 packet with PROXY v2 header as TCP payload
fn create_ipv6_packet_with_proxy(
    client_ip: Ipv6Addr,
    proxy_ip: Ipv6Addr,
    server_ip: Ipv6Addr,
) -> Vec<u8> {
    // Build PROXY header
    let proxy_header = build_proxy_v2_ipv6(client_ip, server_ip, 54321, 80);

    // Calculate sizes
    let tcp_header_size = 20;
    let tcp_total_size = tcp_header_size + proxy_header.len();
    let ip_header_size = 40;
    let ip_payload_size = tcp_total_size;
    let eth_header_size = 14;
    let total_size = eth_header_size + ip_header_size + ip_payload_size;

    let mut packet_buf = vec![0u8; total_size];

    // Build Ethernet frame
    {
        let mut eth_packet = MutableEthernetPacket::new(&mut packet_buf[..]).unwrap();
        eth_packet.set_destination(MacAddr(0x00, 0x00, 0x00, 0x00, 0x00, 0x01));
        eth_packet.set_source(MacAddr(0x00, 0x00, 0x00, 0x00, 0x00, 0x02));
        eth_packet.set_ethertype(EtherTypes::Ipv6);
    }

    // Build IPv6 packet
    {
        let mut ipv6_packet = MutableIpv6Packet::new(&mut packet_buf[eth_header_size..]).unwrap();
        ipv6_packet.set_version(6);
        ipv6_packet.set_traffic_class(0);
        ipv6_packet.set_flow_label(0);
        ipv6_packet.set_payload_length(ip_payload_size as u16);
        ipv6_packet.set_next_header(IpNextHeaderProtocols::Tcp);
        ipv6_packet.set_hop_limit(64);
        ipv6_packet.set_source(proxy_ip);
        ipv6_packet.set_destination(server_ip);
    }

    // Build TCP packet
    {
        let tcp_start = eth_header_size + ip_header_size;

        // Copy PROXY header into TCP payload first
        let payload_start = tcp_start + tcp_header_size;
        packet_buf[payload_start..payload_start + proxy_header.len()]
            .copy_from_slice(&proxy_header);

        // Now create and configure the TCP packet
        let mut tcp_packet = MutableTcpPacket::new(&mut packet_buf[tcp_start..]).unwrap();
        tcp_packet.set_source(12345);
        tcp_packet.set_destination(80);
        tcp_packet.set_sequence(1000);
        tcp_packet.set_acknowledgement(0);
        tcp_packet.set_data_offset(5);
        tcp_packet.set_flags(0x02); // SYN flag
        tcp_packet.set_window(65535);

        let checksum = pnet_packet::tcp::ipv6_checksum(
            &tcp_packet.to_immutable(),
            &proxy_ip,
            &server_ip,
        );
        tcp_packet.set_checksum(checksum);
    }

    packet_buf
}

/// Write packets to a pcap file
fn write_test_pcap(packets: &[Vec<u8>]) -> NamedTempFile {
    let temp_file = NamedTempFile::new().expect("Failed to create temp file");
    let path = temp_file.path().to_str().unwrap();

    let cap = Capture::dead(Linktype::ETHERNET).expect("Failed to create dead capture");
    let mut savefile = cap.savefile(path).expect("Failed to create savefile");

    for packet_data in packets {
        // Create a PacketHeader for this packet
        let header = PacketHeader {
            ts: libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
            caplen: packet_data.len() as u32,
            len: packet_data.len() as u32,
        };

        // Create a Packet with the header and data
        let packet = Packet::new(&header, packet_data);
        savefile.write(&packet);
    }

    temp_file
}

/// Run proxysniffer with a pcap file and return the output
fn run_proxysniffer(pcap_path: &str) -> String {
    let output = Command::new("sh")
        .arg("-c")
        .arg(format!("cat {} | cargo run --release --quiet 2>/dev/null", pcap_path))
        .output()
        .expect("Failed to run proxysniffer");

    String::from_utf8(output.stdout).expect("Invalid UTF-8 output")
}

#[test]
fn test_ipv4_single_client() {
    let client_ip = Ipv4Addr::new(192, 168, 1, 100);
    let proxy_ip = Ipv4Addr::new(10, 0, 0, 1);
    let server_ip = Ipv4Addr::new(10, 0, 0, 2);

    let packet = create_ipv4_packet_with_proxy(client_ip, proxy_ip, server_ip);
    let temp_file = write_test_pcap(&[packet]);

    let output = run_proxysniffer(temp_file.path().to_str().unwrap());

    assert!(output.contains("192.168.1.100"), "Expected to find client IP 192.168.1.100 in output");
}

#[test]
fn test_ipv4_multiple_clients() {
    let proxy_ip = Ipv4Addr::new(10, 0, 0, 1);
    let server_ip = Ipv4Addr::new(10, 0, 0, 2);

    let packets = vec![
        create_ipv4_packet_with_proxy(Ipv4Addr::new(192, 168, 1, 100), proxy_ip, server_ip),
        create_ipv4_packet_with_proxy(Ipv4Addr::new(10, 0, 0, 50), proxy_ip, server_ip),
        create_ipv4_packet_with_proxy(Ipv4Addr::new(172, 16, 0, 1), proxy_ip, server_ip),
    ];

    let temp_file = write_test_pcap(&packets);
    let output = run_proxysniffer(temp_file.path().to_str().unwrap());

    assert!(output.contains("192.168.1.100"), "Expected to find 192.168.1.100");
    assert!(output.contains("10.0.0.50"), "Expected to find 10.0.0.50");
    assert!(output.contains("172.16.0.1"), "Expected to find 172.16.0.1");

    // Verify output format (one IP per line)
    let lines: Vec<&str> = output.trim().lines().collect();
    assert_eq!(lines.len(), 3, "Expected exactly 3 lines of output");
}

#[test]
fn test_ipv6_single_client() {
    let client_ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x1234);
    let proxy_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let server_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);

    let packet = create_ipv6_packet_with_proxy(client_ip, proxy_ip, server_ip);
    let temp_file = write_test_pcap(&[packet]);

    let output = run_proxysniffer(temp_file.path().to_str().unwrap());

    assert!(output.contains("2001:db8::1234"), "Expected to find client IP 2001:db8::1234 in output");
}

#[test]
fn test_mixed_ipv4_and_ipv6() {
    let ipv4_packet = create_ipv4_packet_with_proxy(
        Ipv4Addr::new(192, 168, 1, 100),
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
    );

    let ipv6_packet = create_ipv6_packet_with_proxy(
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x5678),
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
    );

    let temp_file = write_test_pcap(&[ipv4_packet, ipv6_packet]);
    let output = run_proxysniffer(temp_file.path().to_str().unwrap());

    assert!(output.contains("192.168.1.100"), "Expected to find IPv4 address");
    assert!(output.contains("2001:db8::5678"), "Expected to find IPv6 address");

    let lines: Vec<&str> = output.trim().lines().collect();
    assert_eq!(lines.len(), 2, "Expected exactly 2 lines of output");
}
