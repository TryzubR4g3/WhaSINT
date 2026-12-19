use pcap::Linktype;

// EtherType Enum
#[derive(Debug, PartialEq, Eq)]
pub enum EtherType {
    IPv4,
    IPv6,
    Arp,
    Vlan,
    Unknown(u16),
}

pub fn read_ether_type(data: &[u8]) -> Option<EtherType> {
    if data.len() < 14 {
        return None;
    }
    // Extract Bytes 12 and 13
    let ethertype_bytes = data.get(12..14).unwrap_or(data);

    let value = u16::from_be_bytes([ethertype_bytes[0], ethertype_bytes[1]]);

    let ether_type = match value {
        0x0800 => EtherType::IPv4,
        0x86DD => EtherType::IPv6,
        0x0806 => EtherType::Arp,
        0x8100 => EtherType::Vlan,
        other => EtherType::Unknown(other),
    };
    Some(ether_type)
}

pub fn is_ether(linktype: Linktype) -> bool {
    linktype == pcap::Linktype::ETHERNET
}
