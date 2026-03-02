extern crate core;

use std::net::UdpSocket;

pub mod packet;

fn main() {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();

    let mut buf = [0; 1024];
    loop {
        match socket.recv_from(&mut buf) {
            Ok((amt, src)) => {
            }
            Err(e) => {
            }
        }
    }
}
