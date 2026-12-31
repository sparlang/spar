use std::hint::black_box;
use std::time::Instant;

fn main() {
    let t0 = Instant::now();
    let mut acc: i64 = 0;
    for i in 0..50_000i64 {
        let mut buf = Vec::<u8>::with_capacity(4096);
        let mut hist = vec![0i64; 512];
        let mut h: u64 = 2166136261;
        for k in 0..128i64 {
            let v = ((i + (k * 13)) & 255) as u64;
            buf.push(v as u8);
            h = ((h ^ v).wrapping_mul(16777619)) & 0x7FFF_FFFF;
            let slot = (v & 511) as usize;
            hist[slot] += 1;
        }
        let req_id = format!("req-{}", i);
        black_box(&buf);
        acc = (acc + (h & 65535) as i64 + hist[(i & 255) as usize] + req_id.len() as i64)
            & 0x7FFF_FFFF;
    }
    let elapsed_us = t0.elapsed().as_micros();
    println!("CHECKSUM {}", acc);
    println!("ELAPSED_US {}", elapsed_us);
}
