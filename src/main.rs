mod capture;
mod colors;
mod ethernet;
mod ip;
mod print;
mod stun;
mod udp;

use pcap::Capture;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Open the capture file from the project root
    let mut cap = Capture::from_file("whatssap.pcapng")?;

    // Show IP headers and protocols with the full packet dump disabled.
    capture::read_traffic(&mut cap, false)?;

    Ok(())
}
