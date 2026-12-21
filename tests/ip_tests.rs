use whasint::ip::{
    read_ip_version,
    read_ip_protocol,
    IpProtocol,
};

/// Recognize IPv4 from the high nibble of a standard 20-byte header's first byte.
#[test]
fn test_ipv4_version() {
    assert_eq!(read_ip_version(&[0x45]), Some(4));
}

/// Identify IPv6 from the first byte alone.
#[test]
fn test_ipv6_version() {
    assert_eq!(read_ip_version(&[0x60]), Some(6));
}

/// Increasing the IPv4 header length from five to six words leaves the version unchanged.
#[test]
fn test_ipv4_other_ihl(){
    assert_eq!(read_ip_version(&[0x46]), Some(4));
}

/// Reject an unsupported version even when the first byte is present.
#[test]
fn test_unknown_version() {
    assert_eq!(read_ip_version(&[0x90]), None);
}

/// Return `None` when there is no version byte to read.
#[test]
fn test_empty_packet() {
    assert_eq!(read_ip_version(&[]), None);
}


/// Check protocol number mapping, preservation of unknown values, and the
/// different field offsets in IPv4 and IPv6.
#[test]
fn test_read_ip_protocol() {
    let mut packet = [0u8; 20];
    packet[0] = 0x45; // IPv4
    packet[9] = 17; // UDP protocol number
    assert_eq!(read_ip_protocol(&packet), IpProtocol::Udp);
    packet[9] = 6; // TCP protocol number
    assert_eq!(read_ip_protocol(&packet), IpProtocol::Tcp);
    packet[9] = 1; // ICMP protocol number
    assert_eq!(read_ip_protocol(&packet), IpProtocol::Icmp);
    packet[9] = 47; // GRE protocol number
    assert_eq!(read_ip_protocol(&packet), IpProtocol::Gre);
    packet[9] = 50; // ESP protocol number
    assert_eq!(read_ip_protocol(&packet), IpProtocol::Esp);
    packet[9] = 58; // ICMPv6 protocol number
    assert_eq!(read_ip_protocol(&packet), IpProtocol::Icmpv6);
    packet[9] = 99; // Unknown protocol number
    assert_eq!(read_ip_protocol(&packet), IpProtocol::Other(99));

    // IPv6 stores Next Header at offset 6.
    let mut ipv6_packet = [0u8; 40];
    ipv6_packet[0] = 0x60; // IPv6
    ipv6_packet[6] = 17; // UDP protocol number for IPv6
    assert_eq!(read_ip_protocol(&ipv6_packet), IpProtocol::Udp);
    // The zero version nibble makes this input invalid before the protocol lookup.
    let ipv6_invalid = [0u8; 6];
    assert_eq!(read_ip_protocol(&ipv6_invalid), IpProtocol::Invalid);
}
