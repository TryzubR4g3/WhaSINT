use pcap::Linktype;

/// Protocol identifier from the Ethernet frame's EtherType field.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum EtherType {
    IPv4,
    IPv6,
    Arp,
    Vlan,
    Unknown(u16),
}

/// Read the outer EtherType from bytes 12 and 13 in network byte order.
/// Frames shorter than 14 bytes yield `EtherType::Unknown(0)`.
pub fn read_ether_type(data: &[u8]) -> EtherType {
    let Some(ethertype_bytes) = data.get(12..14) else {
        return EtherType::Unknown(0);
    };

    let value = u16::from_be_bytes([ethertype_bytes[0], ethertype_bytes[1]]);

    match value {
        0x0800 => EtherType::IPv4,
        0x86DD => EtherType::IPv6,
        0x0806 => EtherType::Arp,
        0x8100 => EtherType::Vlan,
        other => EtherType::Unknown(other),
    }
}

/// Check whether the capture uses Ethernet framing.
pub fn is_ether(linktype: Linktype) -> bool {
    linktype == pcap::Linktype::ETHERNET
}
