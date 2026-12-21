use crate::colors;
use crate::ethernet;
use crate::ip;
use crate::print;

use pcap::{Activated, Capture};
use std::io::{self, Write};
use termcolor::{ColorChoice, StandardStream};

/// Read packets from a live interface or an offline capture.
///
/// For untagged Ethernet frames carrying IPv4 or IPv6, print the IP header
/// separately from the full frame shown by [`print::capture_debug`].
pub fn read_traffic<T: Activated>(cap: &mut Capture<T>) -> io::Result<()> {
    let mut stdout = StandardStream::stdout(ColorChoice::Auto);
    let mut packet_count: usize = 0;
    let link_type = cap.get_datalink();

    while let Ok(packet) = cap.next_packet() {
        packet_count += 1;

        let ether = ethernet::is_ether(link_type);

        if ether {
            let ether_type = ethernet::read_ether_type(packet.data);
            colors::print_field(&mut stdout, "PROTOCOL: ", format!("{:?}", ether_type))?;
            write!(&mut stdout, " | ")?;

            let ip_header = match ether_type {
                ethernet::EtherType::IPv4 | ethernet::EtherType::IPv6 => {
                    // Skip the 14-byte Ethernet header once so IP parsing starts at byte zero.
                    let Some(ip_data) = packet.data.get(14..) else {
                        continue;
                    };

                    ip::obtain_ip_header(ip_data, ether_type)
                }

                _ => {
                    colors::print_field(&mut stdout, "INFO: ", "Unknown Packet")?;
                    writeln!(&mut stdout)?;
                    continue;
                }
            };

            colors::print_field(&mut stdout, "IP HEADER : ", format!("{:?}", ip_header))?;
        }

        print::capture_debug(&mut stdout, &packet, packet_count, link_type)?;
    }

    Ok(())
}
