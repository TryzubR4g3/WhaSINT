use crate::{ethernet::EtherType};
pub fn read_ip_version(data: &[u8]) -> Option<u8> {

    let first_byte = data.first().copied()?;
    let ip_value = first_byte >> 4;

    match ip_value  {
    4 => Some(4),
    6 => Some(6),
    _ => None
    }
}

// Obtain the full ip Packet
pub fn get_ip_packet(data: &[u8], bytes_length: usize) -> Option<&[u8]> {
    data.get(14..14 + bytes_length)
}

/// Obtain the headers
/// IPv4
pub fn read_ipv4_header_len(data: &[u8]) -> Option<usize> {
     let ip_version: u8 = read_ip_version(data.get(14..).unwrap_or(&[]))?;

    if ip_version != 4 {
        return None;
    }

    let first_byte = data.get(14)?;
    let header_len = (first_byte & 0x0F) as usize;
    // Check if the header length is valid (minimum 5, which corresponds to 20 bytes)
    if header_len < 5 {
        None
    } else {
        Some(header_len * 4) // Header length is in 32-bit words
    }
}
//IPv6
pub fn read_ipv6_header_len(data: &[u8]) -> Option<usize> {
     let ip_version: u8 = read_ip_version(data)?;
    if ip_version != 6 {
        return None;
    }
    if data.get(14..).unwrap_or(&[]).len() < 40 {
        None
    } else {
        Some(40) // IPv6 header length is fixed at 40 bytes
    }
}


//Obtain the full ip packet based on the protocol
pub fn obtain_ip_packet(data: &[u8] ,ip_type: EtherType) -> Option<&[u8]>{
    if ip_type == EtherType::IPv4 {
        let header_len = read_ipv4_header_len(data)?;
        get_ip_packet(data, header_len)


    } else if ip_type == EtherType::IPv6 {

        let header_len: usize = read_ipv6_header_len(data)?;
        get_ip_packet(data, header_len)

    } else {
        None
    }
}
