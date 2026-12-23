use crate::colors;
use crate::ethernet;
use crate::ip;
use crate::print;

use pcap::{Activated, Capture};
use std::io::{self, Write};
use termcolor::{ColorChoice, StandardStream};

/// Read packets from a live interface or an offline capture.
///
/// Print the link type once and number packets in capture order. For untagged
/// IPv4 and IPv6 Ethernet frames, show the IP header and its protocol when
/// the complete header is available. Skip other Ethernet types after labeling them.
///
/// Set `debug_mode` to include capture metadata and a hex dump via
/// [`print::capture_debug`]. The IP header and protocol remain visible in both modes.
pub fn read_traffic<T: Activated>(cap: &mut Capture<T>, debug_mode: bool) -> io::Result<()> {

    let mut stdout = StandardStream::stdout(ColorChoice::Auto);
    let mut packet_count: usize = 0;
    let link_type = cap.get_datalink();

    colors::print_field(&mut stdout, "Linktype: ", format!("{:?}", Some(link_type)))?;
    write!(stdout, " | ")?;

    while let Ok(packet) = cap.next_packet() {
        packet_count += 1;
        colors::print_field(&mut stdout, "Packet Nº: ", packet_count)?;
        write!(stdout, " | ")?;

        let ether = ethernet::is_ether(link_type);

        if ether {
            let ether_type = ethernet::read_ether_type(packet.data);
            colors::print_field(&mut stdout, "PROTOCOL: ", format!("{:?}", ether_type))?;
            write!(&mut stdout, " | ")?;

            let ip_header: Option<&[u8]> = match ether_type {
                ethernet::EtherType::IPv4 | ethernet::EtherType::IPv6 => {
                    // Skip the 14-byte Ethernet header once so IP parsing starts at byte zero.
                    let Some(ip_data) = packet.data.get(14..) else {
                        continue
                    };

                    ip::obtain_ip_header(ip_data, ether_type)
                }

                _ => {
                    colors::print_field(&mut stdout, "INFO: ", "Unknown Packet")?;
                    writeln!(&mut stdout)?;
                    continue
                }
            };

            if ip_header.is_some() {
                // Keep the IP header and protocol on one line above any debug output.
                colors::print_field(&mut stdout, "IP HEADER : ", format!("{:?}",  ip_header.unwrap_or(&[])))?;
                write!(stdout, " | ")?;

                let ip_protocol = ip::read_ip_protocol(ip_header.unwrap_or(&[]));

                colors::print_field(&mut stdout, "IP PROTOCOL: ", format!("{:?}", ip_protocol))?;
                writeln!(&mut stdout)?;
            }

        }

        print::capture_debug(&mut stdout, &packet, debug_mode)?;
        writeln!(&mut stdout)?;

    }

    Ok(())
}
