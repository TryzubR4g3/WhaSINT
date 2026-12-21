use crate::colors;
use pcap::{Packet};
use std::io::{self, Write};
use termcolor::{StandardStream, WriteColor};

/// Append the original and captured lengths, a preview of up to 14 bytes,
/// the capture timestamp, and a hex dump of all captured bytes.
///
/// When `debug_mode` is false, return successfully without writing to `stdout`.
pub fn capture_debug(
    stdout: &mut StandardStream,
    packet: &Packet,
    debug_mode: bool,
) -> io::Result<()> {
    if !debug_mode {
        return Ok(());
    }
    // Short captures use all available bytes for the preview.
    let first_14_bytes = packet.data.get(..14).unwrap_or(packet.data);

    colors::print_field(stdout, "Original Length: ", packet.header.len)?;
    write!(stdout, " | ")?;

    colors::print_field(stdout, "Captured Length: ", packet.header.caplen)?;
    write!(stdout, " | ")?;

    colors::print_field(
        stdout,
        "First 14 Bytes: ",
        format!("{:02X?}", first_14_bytes),
    )?;
    write!(stdout, " | ")?;

    colors::print_field(stdout, "Capture Time: ", format!("{:?}", packet.header.ts))?;
    writeln!(stdout)?;

    colors::print_field(stdout, "Bytes: ", format!("{:02X?}", packet.data))?;

    stdout.reset()?;
    writeln!(stdout)?;

    Ok(())
}
