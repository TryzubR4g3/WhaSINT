use crate::colors;
use pcap::{Linktype, Packet};
use std::io::{self, Write};
use termcolor::{StandardStream, WriteColor};

pub fn capture_debug(
    stdout: &mut StandardStream,
    packet: &Packet,
    packet_count: usize,
    link_type: Linktype,
) -> io::Result<()> {
    // Safely slice the first 10 bytes (avoids panic if a packet is shorter than 10 bytes)
    let first_10_bytes = packet.data.get(..10).unwrap_or(packet.data);

    writeln!(stdout)?;

    colors::print_field(stdout, "Packet Nº: ", packet_count)?;
    write!(stdout, " | ")?;

    colors::print_field(stdout, "Original Length: ", packet.header.len)?;
    write!(stdout, " | ")?;

    colors::print_field(stdout, "Captured Length: ", packet.header.caplen)?;
    write!(stdout, " | ")?;

    colors::print_field(stdout, "Linktype: ", format!("{:?}", link_type))?;
    write!(stdout, " | ")?;

    colors::print_field(
        stdout,
        "First 10 Bytes: ",
        format!("{:02X?}", first_10_bytes),
    )?;
    write!(stdout, " | ")?;

    colors::print_field(stdout, "Capture Time: ", format!("{:?}", packet.header.ts))?;
    writeln!(stdout)?;

    colors::print_field(stdout, "Bytes: ", format!("{:02X?}", packet.data))?;

    stdout.reset()?;
    writeln!(stdout)?;

    Ok(())
}
