//! Decode UDP datagrams and prepare checksum inputs for UDP over IPv4.
//!
//! Pass a slice starting at the source port to [`read_udp_header`], then use
//! the returned header with [`get_udp_payload`] on the same slice.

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

/// Fields recovered when the captured datagram fails length validation.
///
/// Each complete two-byte field is preserved as `Some`, including zero values.
/// All four fields can be present when the declared length exceeds the capture.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct PartialUdpHeader {
    /// Sender port from bytes 0 and 1.
    pub source_port: Option<u16>,
    /// Receiver port from bytes 2 and 3.
    pub destination_port: Option<u16>,
    /// Declared datagram length from bytes 4 and 5, even if out of range.
    pub length: Option<u16>,
    /// Raw checksum from bytes 6 and 7.
    pub checksum: Option<u16>,
}

/// A decoded UDP header paired with a payload borrowed from the capture.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct UdpDatagram<'a> {
    /// Header fields decoded from the first eight bytes.
    pub header: UdpHeader,
    /// Bytes after the header up to the declared end of the datagram.
    pub payload: &'a [u8],
}

/// Decode the four UDP fields in network byte order and validate the datagram length.
///
/// The slice starts at the source port and includes the captured payload.
/// Bytes beyond the declared length are allowed.
///
/// # Errors
///
/// Return [`PartialUdpHeader`] if the header is truncated, the declared length
/// is below eight bytes, or the datagram extends beyond the captured slice.
pub fn read_udp_header(data: &[u8]) -> Result<UdpHeader, PartialUdpHeader> {

    // Read each pair independently so a partial final field leaves earlier values intact.
    let source_port_raw = data.get(0..2).map(|bytes| u16::from_be_bytes([bytes[0],bytes[1]]));
    let destination_port_raw = data.get(2..4).map(|bytes| u16::from_be_bytes([bytes[0],bytes[1]]));
    let length_raw = data.get(4..6).map(|bytes| u16::from_be_bytes([bytes[0],bytes[1]]));
    let checksum_raw = data.get(6..8).map(|bytes| u16::from_be_bytes([bytes[0],bytes[1]]));

     let header = PartialUdpHeader {
        source_port: source_port_raw,
        destination_port: destination_port_raw,
        length: length_raw,
        checksum: checksum_raw,
    };

    let is_valid = is_valid_udp_length(&header, data);

    // A valid length guarantees that the slice contains all four fields.
    if is_valid {
        let source_port_unwrap = source_port_raw.unwrap_or(0);
        let destination_port_unwrap = destination_port_raw.unwrap_or(0);
        let length_unwrap = length_raw.unwrap_or(0);
        let checksum_unwrap = checksum_raw.unwrap_or(0);

        Ok(UdpHeader {
        source_port: source_port_unwrap,
        destination_port: destination_port_unwrap,
        length: length_unwrap,
        checksum: checksum_unwrap})
    } else {
        Err(header)
        }
    }


/// Borrow the payload using the header returned by [`read_udp_header`] for this slice.
///
/// The range starts after the eight-byte header and excludes trailing padding.
/// A header-only datagram or an out-of-bounds range yields an empty payload.
pub fn get_udp_payload<'a>(data: &'a[u8], udp_header:UdpHeader) -> UdpDatagram<'a> {
    let declared_legth = usize::from(udp_header.length);

    let payload = data.get(8..declared_legth);
    let payload_unwrap = payload.unwrap_or(&[]);

    UdpDatagram { header:udp_header, payload:payload_unwrap}
}

/// Check that the declared length covers the eight-byte UDP header and fits
/// within the captured slice. A longer slice may contain trailing padding.
pub fn is_valid_udp_length(
    header: & PartialUdpHeader,
    data: &[u8],
) -> bool {

    if data.len() < 8 {
        return false
    };

    let Some(length) = header.length else {
    return false;
    };

   let declared_length = usize::from(length);

    declared_length <= data.len() && declared_length >= 8

}


/// Compute the Internet checksum over the supplied bytes in network order.
///
/// Sum 16-bit words using one's complement arithmetic, then invert the result.
/// An odd final byte occupies the high half of a word with a zero low byte.
pub fn internet_checksum(data: &[u8]) -> u16 {

    let mut sum : u32 = 0;

    for chunks in data.chunks(2) {
        let word = if chunks.len() == 2 {
            u16::from_be_bytes([chunks[0], chunks[1]])
        } else {
            u16::from_be_bytes([chunks[0], 0])
        };
        sum += u32::from(word);
        // Add the carry from bit 16 back into the low 16 bits.
        sum = (sum & 0xFFFF) + (sum >> 16);
    };
    !(sum as u16)
}


/// Build the 12-byte IPv4 pseudo-header used in the UDP checksum calculation.
///
/// The source and destination addresses are followed by a zero byte, the UDP
/// protocol number (17), and the big-endian length of the UDP header plus payload.
/// The pseudo-header precedes the datagram only in the checksum input.
pub fn build_ipv4_pseudo_header(
    source: [u8; 4],
    destination: [u8; 4],
    udp_length: u16,
) -> [u8; 12] {

    let mut pseudo_header = [0u8; 12];
    pseudo_header[0..4].copy_from_slice(&source);
    pseudo_header[4..8].copy_from_slice(&destination);
    pseudo_header[8] = 0;
    pseudo_header[9] = 17;
    let length = udp_length.to_be_bytes();
    pseudo_header[10..].copy_from_slice(&length);

    pseudo_header
}
