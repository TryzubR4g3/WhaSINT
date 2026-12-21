
//! Read IP headers from slices that start at the IP version byte.
//! The capture layer removes the Ethernet header before calling these functions.

/// Classification of the IPv4 Protocol or IPv6 Next Header field.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum IpProtocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Gre,
    Esp,
    /// The IP version is unsupported or the required byte is missing.
    Invalid,
    /// The field is present. Preserve its value when no named variant matches.
    Other(u8),
}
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


/// Identify the protocol named by the IP header at the start of `data`.
///
/// For IPv6, this reads only the base header's Next Header field. If it points
/// to an extension header, the result describes that extension. The function
/// does not follow the chain to find the transport protocol.
///
/// A missing field or unsupported IP version yields [`IpProtocol::Invalid`].
/// Unrecognized protocol numbers are preserved in [`IpProtocol::Other`].
pub fn read_ip_protocol(data :&[u8]) -> IpProtocol {

    let Some(ip_version) = read_ip_version(data) else {
    return IpProtocol::Invalid;
    };

    let Some(protocol) = obtain_ip_protocol_byte(ip_version, data) else {
        return IpProtocol::Invalid;
    };

    match protocol {
        1 => IpProtocol::Icmp,
        6 => IpProtocol::Tcp,
        17 => IpProtocol::Udp,
        47 => IpProtocol::Gre,
        50 => IpProtocol::Esp,
        58 => IpProtocol::Icmpv6,
        _ => IpProtocol::Other(protocol)
    }

}

/// Read the raw IPv4 Protocol byte at offset 9 or IPv6 Next Header byte at offset 6.
///
/// Offsets are relative to the first IP byte. The caller supplies `ip_version`,
/// typically from [`read_ip_version`]. Only the selected byte needs to be present.
/// Return `None` if that byte is missing or the version is neither 4 nor 6.
pub fn obtain_ip_protocol_byte(ip_version: u8, data: &[u8]) -> Option<u8> {
    match ip_version {
        4 => data.get(9).copied(),
        6 => data.get(6).copied(),
        _ => None,
    }
}
