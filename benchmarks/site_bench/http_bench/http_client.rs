use std::env;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Instant;

fn main() {
    let port: u16 = env::args()
        .nth(1)
        .expect("usage: http_client <port>")
        .parse()
        .expect("valid port");
    let addr = format!("127.0.0.1:{}", port);
    let req = format!(
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        port
    );
    let req_bytes = req.as_bytes();

    let n = 200usize;
    let t0 = Instant::now();
    let mut total_bytes: usize = 0;
    let mut h: u64 = 2166136261;
    let mut buf = Vec::with_capacity(512);

    for i in 0..n {
        let mut stream =
            TcpStream::connect(&addr).unwrap_or_else(|e| panic!("connect {}: {}", i, e));
        stream.write_all(req_bytes).expect("write");
        buf.clear();
        stream.read_to_end(&mut buf).expect("read");
        if !buf.starts_with(b"HTTP/1.1 200") {
            panic!("bad status at {}", i);
        }
        let sep = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("header separator");
        let body = &buf[sep + 4..];
        total_bytes += body.len();
        for &b in body {
            h = ((h ^ (b as u64)).wrapping_mul(16777619)) & 0x7FFF_FFFF;
        }
    }
    let elapsed_us = t0.elapsed().as_micros();
    println!("TOTAL_BYTES {}", total_bytes);
    println!("CHECKSUM {}", h);
    println!("ELAPSED_US {}", elapsed_us);
}
