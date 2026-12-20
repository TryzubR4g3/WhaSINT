use crate::colors;
use crate::ethernet;
use crate::print;
use crate::ip;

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
            //Obtain the Protocol
            let ether_type = ethernet::read_ether_type(packet.data);
            colors::print_field(&mut stdout, "PROTOCOL: ", format!("{:?}", ether_type))?;
            write!(&mut stdout, " | ")?;

            //Obtain the full payload depends on the protocol
            let network_payload= match ether_type {
                ethernet::EtherType::IPv4 | ethernet::EtherType::IPv6 => {
                let Some(ip_data) = packet.data.get(14..)else {
                        continue;
                    };

                ip::obtain_ip_packet(ip_data, ether_type)
                }

            _ => {
                colors::print_field(&mut stdout, "INFO: ", "Unknown Packet")?;
                writeln!(&mut stdout)?;
                continue;
            }
          };


          colors::print_field(&mut stdout, "Network_Payload : ", format!("{:?}",network_payload))?;
        }


        print::capture_debug(&mut stdout, &packet, packet_count, link_type)?;
    }

    Ok(())
}
