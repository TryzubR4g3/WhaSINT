use whasint::udp::{
    read_udp_header,
    UdpHeader,
};

/// Decode a header-only datagram. Distinct port values expose swapped
/// fields and incorrect byte order.
#[test]
fn test_read_udp_header() {
    let data: [u8; 8] = [
        0x13, 0x88, // Source port 5000
        0x23, 0x28, // Destination port 9000
        0x00, 0x08, // Eight bytes for the header, no payload
        0x00, 0x00, // Raw checksum field
    ];
    let udp_header: UdpHeader = read_udp_header(&data);
    assert_eq!(udp_header.source_port, 5000);
    assert_eq!(udp_header.destination_port, 9000);
    assert_eq!(udp_header.length, 8);
    assert_eq!(udp_header.checksum, 0);
}
