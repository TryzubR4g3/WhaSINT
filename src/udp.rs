//! Decode UDP headers from slices that begin at the source port field.

/// The four 16-bit fields of an eight-byte UDP header, in host byte order.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct UdpHeader {
    /// Port used by the sender, or zero when no source port is specified.
    pub source_port: u16,
    /// Port on the receiving host.
    pub destination_port: u16,
    /// Datagram length in bytes as declared by the sender, including the header.
    pub length: u16,
    /// Checksum copied from the header without verification.
    pub checksum: u16,
}

/// Decode the first eight bytes of a UDP datagram in network byte order.
///
/// Pass the slice starting immediately after the IP headers. The payload may
/// be absent because this function reads only the header. It does not check
/// the declared length against the capture or verify the checksum.
///
/// If fewer than eight bytes are available, all four fields are set to zero.
/// Check `data.len()` before calling to distinguish a truncated capture from
/// a complete header containing eight zero bytes.
pub fn read_udp_header(data: &[u8]) -> UdpHeader {
    if data.len() < 8 {
        return UdpHeader {
            source_port: 0,
            destination_port: 0,
            length: 0,
            checksum: 0,
        };
    }

    let  source_port = u16::from_be_bytes([data[0], data[1]]);
    let destination_port = u16::from_be_bytes([data[2], data[3]]);
    let length = u16::from_be_bytes([data[4], data[5]]);
    let checksum = u16::from_be_bytes([data[6], data[7]]);

    UdpHeader {
        source_port,
        destination_port,
        length,
        checksum,
    }
}
