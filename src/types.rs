#[derive(Debug, Hash, Eq, PartialEq, Clone, Copy)]
pub enum Protocol {
    TCP,
    UDP,
    ICMP,
}
