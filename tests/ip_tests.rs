use whasint::ip::read_ip_version;
#[cfg(test)]
mod tests {
    use super::*;

#[test]
fn test_ipv4_version() {
    assert_eq!(read_ip_version(&[0x45]), Some(4));
}

#[test]
fn test_ipv6_version() {
    assert_eq!(read_ip_version(&[0x60]), Some(6));
}

#[test]
fn test_ipv4_other_ihl(){
    assert_eq!(read_ip_version(&[0x46]), Some(4));
}

#[test]
fn test_unknown_version() {
    assert_eq!(read_ip_version(&[0x90]), None);
}

#[test]
fn test_empty_packet() {
    assert_eq!(read_ip_version(&[]), None);
}

}
