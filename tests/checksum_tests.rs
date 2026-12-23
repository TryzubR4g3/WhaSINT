use whasint::udp::internet_checksum;
use whasint::udp::build_ipv4_pseudo_header;

/// The two network-order words sum to 0x68AC before inversion.
#[test]
fn test_checksum_basic() {
    let data = [0x12, 0x34, 0x56, 0x78];

    assert_eq!(internet_checksum(&data), 0x9753);
}


/// Fold the carry from 0x10468 into the low word to obtain 0x0469.
#[test]
fn test_checksum_carry() {
    let data =[0xF2, 0x34, 0x12, 0x34];
    assert_eq!(internet_checksum(&data), 0xFB96);
}


/// Pad the final byte on the right so 0x56 contributes the word 0x5600.
#[test]
fn test_checksum_odd_length() {
    let data =[0x12, 0x34, 0x56];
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
let source = [192, 0, 2, 1];
let destination = [198, 51, 100, 2];
let length = 12;
let expected = [
    192, 0, 2, 1,
    198, 51, 100, 2,
    0, 17, // Reserved byte and UDP protocol number
    0, 12, // UDP datagram length in network byte order
];

assert_eq!(build_ipv4_pseudo_header(source,destination,length), expected);
}
