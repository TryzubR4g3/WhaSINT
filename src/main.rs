mod capture;
mod colors;
mod ethernet;
mod ip;
mod print;
mod stun;

use pcap::Capture;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Open the capture file from the project root
    let mut cap = Capture::from_file("whatssap.pcapng")?;

    // Process and print packets
    capture::read_traffic(&mut cap)?;

    Ok(())
}
