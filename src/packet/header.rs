use std::io;
use std::io::ErrorKind;

const PACKET_PADDING_LEN: u8 = 192;
const DHCP_MAGIC_NUMBER: u32 = 0x63825363;

pub enum DHCPMessageType {
    DHCPDISCOVER = 1,
    DHCPOFFER = 2,
    DHCPREQUEST = 3,
    DHCPDECLINE = 4,
    DHCPACK = 5,
    DHCPNAK = 6,
    DHCPRELEASE = 7,
    DHCPINFORM = 8,
    DHCPFORCERENEW = 9,
    DHCPLEASEQUERY = 10,
    DHCPLEASEUNASSIGNED = 11,
    DHCPLEASEUNKNOWN = 12,
    DHCPLEASEACTIVE = 13,
    DHCPBULKLEASEQUERY = 14,
    DHCPLEASEQUERYDONE = 15,
    DHCPACTIVELEASEQUERY = 16,
    DHCPLEASEQUERYSTATUS = 17,
    DHCPTLS = 18,
}

pub struct Header {
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub hops: u8,

    pub xid: u32,

    pub secs: u16,
    pub flags: u16,

    pub ciaddr: u32,
    pub yiaddr: u32,
    pub siaddr: u32,
    pub giaddr: u32,

    pub chaddr: u128,
}

pub fn parse_header(buffer: &[u8]) -> Result<Header, io::Error> {
    let (mut chunk, mut rest) = buffer.split_at(4);
    let (op, htype, hlen, hops, xid, secs, flags);
    let (ciaddr, yiaddr, siaddr, giaddr);
    let chaddr;
    let magic_number;

    magic_number = rest.last_chunk::<4>();
    if magic_number.is_some() {
        if (u32::from_be_bytes(match chunk.try_into() {
            Ok(x) => x,
            Err(_) => return Err(io::Error::new(ErrorKind::InvalidData, "Failed to parse magic number")),
        }) != DHCP_MAGIC_NUMBER) {
            return Err(io::Error::new(ErrorKind::InvalidData, "Invalid magic number"));
        }
    } else {
        return Err(io::Error::new(ErrorKind::InvalidData, "Could not find magic number"));
    }

    match chunk {
        &[op_byte, htype_byte, hlen_byte, hops_byte ] => {
            op = op_byte;
            htype = htype_byte;
            hlen = hlen_byte;
            hops = hops_byte;
        }
        _ => {
            return Err(io::Error::new(ErrorKind::InvalidData, "Failed to parse packet"))
        }
    }

    (chunk, rest) = rest.split_at(4);
    xid = u32::from_be_bytes(match chunk.try_into() {
        Ok(x) => x,
        Err(_) => return Err(io::Error::new(ErrorKind::InvalidData, "Failed to parse xid")),
    });

    (chunk, rest) = rest.split_at(2);
    secs = u16::from_be_bytes(match chunk.try_into() {
        Ok(x) => x,
        Err(_) => return Err(io::Error::new(ErrorKind::InvalidData, "Failed to parse secs")),
    });

    (chunk, rest) = rest.split_at(2);
    flags = u16::from_be_bytes(match chunk.try_into() {
        Ok(x) => x,
        Err(_) => return Err(io::Error::new(ErrorKind::InvalidData, "Failed to parse flags")),
    });

    (chunk, rest) = rest.split_at(4);
    ciaddr = u32::from_be_bytes(match chunk.try_into() {
        Ok(x) => x,
        Err(_) => return Err(io::Error::new(ErrorKind::InvalidData, "Failed to parse ciaddr")),
    });
    (chunk, rest) = rest.split_at(4);
    yiaddr = u32::from_be_bytes(match chunk.try_into() {
        Ok(x) => x,
        Err(_) => return Err(io::Error::new(ErrorKind::InvalidData, "Failed to parse yiaddr")),
    });
    (chunk, rest) = rest.split_at(4);
    siaddr = u32::from_be_bytes(match chunk.try_into() {
        Ok(x) => x,
        Err(_) => return Err(io::Error::new(ErrorKind::InvalidData, "Failed to parse siaddr")),
    });
    (chunk, rest) = rest.split_at(4);
    giaddr = u32::from_be_bytes(match chunk.try_into() {
        Ok(x) => x,
        Err(_) => return Err(io::Error::new(ErrorKind::InvalidData, "Failed to parse giaddr")),
    });

    (chunk, _) = rest.split_at(16);
    chaddr = u128::from_be_bytes(match chunk.try_into() {
        Ok(x) => x,
        Err(_) => return Err(io::Error::new(ErrorKind::InvalidData, "Failed to parse chaddr")),
    });

    Ok(Header {
        op,
        htype,
        hlen,
        hops,
        xid,
        secs,
        flags,
        ciaddr,
        yiaddr,
        siaddr,
        giaddr,
        chaddr
    })
}