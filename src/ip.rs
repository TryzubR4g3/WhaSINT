//! Read IP headers from slices that start at the IP version byte.
//! The capture layer removes the Ethernet header before calling these functions.

use crate::ethernet::EtherType;

/// Read the version from the high four bits of the first byte.
/// Return `None` for empty input or a version other than 4 or 6.
pub fn read_ip_version(data: &[u8]) -> Option<u8> {
    let first_byte = data.first().copied()?;
    let ip_value = first_byte >> 4;

    match ip_value {
        4 => Some(4),
        6 => Some(6),
        _ => None,
    }
}

/// Borrow the first `bytes_length` bytes, or return `None` if the capture is shorter.
/// Use [`obtain_ip_header`] to determine the length from the protocol.
pub fn get_ip_header(data: &[u8], bytes_length: usize) -> Option<&[u8]> {
    data.get(..bytes_length)
}

/// Read the declared IPv4 header length in bytes, including any options.
///
/// The low four bits encode the Internet Header Length (IHL) in 32-bit words.
/// Values below five are invalid. [`get_ip_header`] checks that the bytes are present.
pub fn read_ipv4_header_len(data: &[u8]) -> Option<usize> {
    let ip_version: u8 = read_ip_version(data)?;

    if ip_version != 4 {
        return None;
    }

    let first_byte = data.first().copied()?;
    let header_len = (first_byte & 0x0F) as usize;
    if header_len < 5 {
        None
    } else {
        Some(header_len * 4)
    }
}

/// Return 40 if the slice starts with IPv6 and contains the complete base header.
/// Extension headers follow the base header and are excluded from this length.
pub fn read_ipv6_header_len(data: &[u8]) -> Option<usize> {
    let ip_version: u8 = read_ip_version(data)?;
    if ip_version != 6 {
        return None;
    }
    if data.len() < 40 { None } else { Some(40) }
}

/// Borrow the IPv4 header (including options) or the IPv6 base header.
///
/// Return `None` for unsupported EtherTypes, a mismatched IP version, an
/// invalid IPv4 IHL, or a truncated header. The payload stays outside the slice.
///
/// For example, an IPv4 packet starting with `0x46` has a 24-byte header
/// because its IHL is six words. IPv6 always uses a 40-byte base header.
pub fn obtain_ip_header(data: &[u8], ip_type: EtherType) -> Option<&[u8]> {
    if ip_type == EtherType::IPv4 {
        let header_len = read_ipv4_header_len(data)?;
        get_ip_header(data, header_len)
    } else if ip_type == EtherType::IPv6 {
        let header_len: usize = read_ipv6_header_len(data)?;
        get_ip_header(data, header_len)
    } else {
        None
    }
}
