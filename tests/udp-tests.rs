use core::panic;

use whasint::udp::{
    read_udp_header,
    UdpHeader,
    PartialUdpHeader
};

/// Accept the minimum UDP length and preserve a captured checksum of zero.
/// Distinct port values expose swapped fields and incorrect byte order.
#[test]
fn test_read_udp_header() {

    let data: [u8; 8] = [
        0x13, 0x88, // Source port 5000
        0x23, 0x28, // Destination port 9000
        0x00, 0x08, // Eight bytes for the header, no payload
        0x00, 0x00, // Raw checksum field
    ];
    let Ok(udp_header): Result<UdpHeader, PartialUdpHeader> = read_udp_header(&data)
    else {
        panic!("failed to read UDP header");
    };
    assert_eq!(udp_header.source_port, 5000);
    assert_eq!(udp_header.destination_port, 9000);
    assert_eq!(udp_header.length, 8);
    assert_eq!(udp_header.checksum, 0);


}


/// A six-byte capture preserves both ports and the declared length.
/// The checksum is `None` because its two bytes lie beyond the capture.
#[test]
fn test_read_partial_udp_header() {
    let partial_data : [u8; 6] = [
        0x13, 0x88, // Source port 5000
        0x23, 0x28, // Destination port 9000
        0x00, 0x08, // Declared length of eight bytes, six captured
    ];
    let Err (partial_udp_header): Result<UdpHeader, PartialUdpHeader> =read_udp_header(&partial_data) else{
        panic!("Failed to read partial UDP header");
    };
    assert_eq!(partial_udp_header.source_port, Some(5000));
    assert_eq!(partial_udp_header.destination_port, Some(9000));
    assert_eq!(partial_udp_header.length, Some(8));
    assert_eq!(partial_udp_header.checksum, None);
}
