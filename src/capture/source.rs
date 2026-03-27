pub trait PacketSource {
    fn next(&mut self) -> Result<Option<super::RawPacket>, pcap::Error>;
}
