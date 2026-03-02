pub mod header;
pub mod options;

use std::io;
use crate::packet::header::{parse_header, Header};

pub struct Packet {
    pub header: Header,
}

pub fn parse(buffer: &[u8]) -> Result<Packet, io::Error> {
    let (header, options) = buffer.split_at(268);
    Ok(Packet {
        header: match parse_header(header) {
            Ok(x) => x,
            Err(e) => {
                return Err(e)
            }
        }
    })
}