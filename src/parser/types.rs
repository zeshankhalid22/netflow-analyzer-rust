use crate::types::Protocol;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy)]
pub enum AppProtocol {
    DNS,
    HTTP,
}

#[derive(Debug, Clone)]
pub struct ParsedPacket {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: Protocol,
    pub length: usize,

    pub tcp_syn: bool,
    pub tcp_fin: bool,
    pub tcp_rst: bool,

    pub app_protocol: Option<AppProtocol>,

    pub payload: Vec<u8>,
}
