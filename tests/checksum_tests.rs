//! Exercise checksum arithmetic, IP pseudo-header layout, and UDP payload boundaries.
//! Both IP versions use the same ports and payload so the checksum cases differ
//! only in their pseudo-headers and the received checksum field.

use whasint::udp::{
    ChecksumStatus,
    build_ipv4_pseudo_header,
    build_ipv6_pseudo_header,
    get_udp_payload,
    internet_checksum,
    read_udp_header,
    verify_ipv4_udp_checksum,
    verify_ipv6_udp_checksum,
};

const IPV4_SRC: [u8; 4] = [0xC0, 0x00, 0x02, 0x01]; // 192.0.2.1
const IPV4_DST: [u8; 4] = [0xC6, 0x33, 0x64, 0x02]; // 198.51.100.2


// The IPv6 fixtures use 2001:db8::1 and 2001:db8::2 in network byte order.
const IPV6_SRC: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];
const IPV6_DST: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
];

/// Compute the one's complement checksum over two aligned 16-bit words.
#[test]
fn test_checksum_basic() {
    let data = [0x12, 0x34, 0x56, 0x78];
    assert_eq!(internet_checksum(&data), 0x9753);
}

/// Fold the carry from 0x10468 into the low word to obtain 0x0469.
#[test]
fn test_checksum_carry() {
    let data = [0xF2, 0x34, 0x12, 0x34];
    assert_eq!(internet_checksum(&data), 0xFB96);
}

/// Pad the final byte on the right so 0x56 contributes the word 0x5600.
#[test]
fn test_checksum_odd_length() {
    let data = [0x12, 0x34, 0x56];
    assert_eq!(internet_checksum(&data), 0x97CB);
}

/// Inverting a single zero word sets every checksum bit.
#[test]
fn test_checksum_zero() {
    let data = [0x00, 0x00];
    assert_eq!(internet_checksum(&data), 0xFFFF);
}

/// With no input words, the initial sum stays zero until inversion.
#[test]
fn test_checksum_empty() {
    let data: [u8; 0] = [];
    assert_eq!(internet_checksum(&data), 0xFFFF);
}

/// Verify address order, the reserved byte, the UDP protocol number, and
/// the network-order length for an eight-byte header and four payload bytes.
#[test]
fn test_ipv4_pseudo_header() {
    let length = 12;
    let expected = [
        192, 0, 2, 1,
        198, 51, 100, 2,
        0, 17, // Reserved byte and UDP protocol number
        0, 12, // UDP datagram length in network byte order
    ];

    assert_eq!(
        build_ipv4_pseudo_header(IPV4_SRC, IPV4_DST, length),
        expected
    );
}

/// Verify address order, the 32-bit network-order length, the three zero bytes,
/// and the UDP next-header value (17) in the 40-byte IPv6 pseudo-header.
#[test]
fn test_build_ipv6_pseudo_header() {
    let udp_length: u16 = 0x1234;
    let expected: [u8; 40] = [
        // Source IPv6 address (16 bytes)
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        // Destination IPv6 address (16 bytes)
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        // UDP length in 32-bit big-endian format (4 bytes)
        0x00, 0x00, 0x12, 0x34,
        // Three zero padding bytes + Next Header UDP = 17 (0x11)
        0x00, 0x00, 0x00, 0x11,
    ];

    assert_eq!(
        build_ipv6_pseudo_header(IPV6_SRC, IPV6_DST, udp_length),
        expected
    );
}

/// Check the received checksum against the IPv4 address pair and the four-byte payload.
#[test]
fn test_verify_ipv4_udp_checksum_valid() {
    let data = [
        0x13, 0x88, // Source port (5000)
        0x23, 0x28, // Destination port (9000)
        0x00, 0x0C, // Length: 12 bytes
        0x58, 0x68, // Valid checksum
        0x41, 0x42, 0x43, 0x44, // Payload ("ABCD")
    ];
    let header = read_udp_header(&data).expect("Failed to parse UDP header");

    assert_eq!(
        verify_ipv4_udp_checksum(IPV4_SRC, IPV4_DST, &data, header),
        ChecksumStatus::Valid
    );
}

/// Flip the low bit of the IPv4 checksum while keeping both ports and the payload intact.
#[test]
fn test_verify_ipv4_udp_checksum_invalid() {
    let data = [
        0x13, 0x88, // Source port (5000)
        0x23, 0x28, // Destination port (9000)
        0x00, 0x0C, // Length: 12 bytes
        0x58, 0x69, // Corrupted checksum (valid is 0x5868)
        0x41, 0x42, 0x43, 0x44, // Payload ("ABCD")
    ];
    let header = read_udp_header(&data).expect("Failed to parse UDP header");

    assert_eq!(
        verify_ipv4_udp_checksum(IPV4_SRC, IPV4_DST, &data, header),
        ChecksumStatus::Invalid
    );
}

/// Distinguish an omitted IPv4 checksum from a failed verification.
#[test]
fn test_verify_ipv4_udp_checksum_not_present() {
    let data = [
        0x13, 0x88, // Source port (5000)
        0x23, 0x28, // Destination port (9000)
        0x00, 0x0C, // Length: 12 bytes
        0x00, 0x00, // Zero checksum (omitted in IPv4)
        0x41, 0x42, 0x43, 0x44, // Payload ("ABCD")
    ];
    let header = read_udp_header(&data).expect("Failed to parse UDP header");

    assert_eq!(
        verify_ipv4_udp_checksum(IPV4_SRC, IPV4_DST, &data, header),
        ChecksumStatus::NotPresent
    );
}

/// Check the same UDP payload with the checksum for the IPv6 address pair.
#[test]
fn test_verify_ipv6_udp_checksum_valid() {
    let data = [
        0x13, 0x88, // Source port (5000)
        0x23, 0x28, // Destination port (9000)
        0x00, 0x0C, // Length: 12 bytes
        0xE9, 0x2A, // Valid IPv6 UDP checksum
        0x41, 0x42, 0x43, 0x44, // Payload ("ABCD")
    ];
    let header = read_udp_header(&data).expect("Failed to parse UDP header");

    assert_eq!(
        verify_ipv6_udp_checksum(IPV6_SRC, IPV6_DST, &data, header),
        ChecksumStatus::Valid
    );
}

/// A one-bit change in the received IPv6 checksum must invalidate the datagram.
#[test]
fn test_verify_ipv6_udp_checksum_invalid() {
    let data = [
        0x13, 0x88, // Source port (5000)
        0x23, 0x28, // Destination port (9000)
        0x00, 0x0C, // Length: 12 bytes
        0xE9, 0x2B, // Corrupted checksum (valid is 0xE92A)
        0x41, 0x42, 0x43, 0x44, // Payload ("ABCD")
    ];
    let header = read_udp_header(&data).expect("Failed to parse UDP header");

    assert_eq!(
        verify_ipv6_udp_checksum(IPV6_SRC, IPV6_DST, &data, header),
        ChecksumStatus::Invalid
    );
}

/// The IPv6 verifier rejects the zero value that signals omission over IPv4.
#[test]
fn test_verify_ipv6_udp_checksum_zero_is_invalid() {
    let data = [
        0x13, 0x88, // Source port (5000)
        0x23, 0x28, // Destination port (9000)
        0x00, 0x0C, // Length: 12 bytes
        0x00, 0x00, // Zero checksum field
        0x41, 0x42, 0x43, 0x44, // Payload ("ABCD")
    ];
    let header = read_udp_header(&data).expect("Failed to parse UDP header");

    assert_eq!(
        verify_ipv6_udp_checksum(IPV6_SRC, IPV6_DST, &data, header),
        ChecksumStatus::Invalid
    );
}

/// Extract payload bytes up to the declared datagram length, ignoring trailing padding.
#[test]
fn test_get_udp_payload_normal() {
    let data = [
        0x13, 0x88, // Source port (5000)
        0x23, 0x28, // Destination port (9000)
        0x00, 0x0C, // Length: 12 bytes (8-byte header + 4-byte payload)
        0x58, 0x68, // Checksum
        0x41, 0x42, 0x43, 0x44, // Payload ("ABCD")
        0xFF, 0xFF, // Trailing link-layer padding (must be excluded)
    ];
    let header = read_udp_header(&data).expect("Failed to parse UDP header");
    let datagram = get_udp_payload(&data, header);

    assert_eq!(datagram.header, header);
    assert_eq!(datagram.payload, &[0x41, 0x42, 0x43, 0x44]);
}

/// Extract an empty payload when the declared length equals the eight-byte header.
#[test]
fn test_get_udp_payload_empty() {
    let data = [
        0x13, 0x88, // Source port (5000)
        0x23, 0x28, // Destination port (9000)
        0x00, 0x08, // Length: 8 bytes (header only)
        0x00, 0x00, // Checksum
    ];
    let header = read_udp_header(&data).expect("Failed to parse UDP header");
    let datagram = get_udp_payload(&data, header);

    assert_eq!(datagram.header, header);
    assert!(datagram.payload.is_empty());
}
