use crate::colors;
use crate::ethernet;
use crate::print;

use pcap::{Activated, Capture};
use std::io::{self, Write};
use termcolor::{ColorChoice, StandardStream};

/// Reads packets from either a live interface (`Active`) or a capture file (`Offline`)
pub fn read_traffic<T: Activated>(cap: &mut Capture<T>) -> io::Result<()> {
    // Initialize standard output with automatic color detection
    let mut stdout = StandardStream::stdout(ColorChoice::Auto);
    let mut packet_count: usize = 0;
    // Capture type of link
    let link_type = cap.get_datalink();

    while let Ok(packet) = cap.next_packet() {
        packet_count += 1;

        // Check if linktype is ETHERNET
        let ether = ethernet::is_ether(link_type);

        if ether {
            let header_type = ethernet::read_ether_type(packet.data);
            colors::print_field(&mut stdout, "PROTOCOL: ", format!("{:?}", header_type))?;
            write!(&mut stdout, " | ")?;
        }
        print::capture_debug(&mut stdout, &packet, packet_count, link_type)?;
    }

    Ok(())
}
