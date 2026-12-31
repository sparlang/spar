use std::thread;
use std::time::Instant;

struct TelemetryEvent {
    id: i64,
    latency_us: i64,
    status: i64,
    payload_bytes: i64,
}

#[inline]
fn mod_pow_item(x: i64) -> i64 {
    let mut base = (x % 65521) + 3;
    let mut exp: i64 = 65537;
    let mut res: i64 = 1;
    for _ in 0..17 {
        if (exp & 1) == 1 {
            res = (res * base) % 65521;
        }
        base = (base * base) % 65521;
        exp >>= 1;
    }
    res
}

fn stage1_sieve(limit: usize) -> i64 {
    let mut flags = vec![0u8; limit + 1];
    let mut i = 2usize;
    while i * i <= limit {
        if flags[i] == 0 {
            let mut j = i * i;
            while j <= limit {
                flags[j] = 1;
                j += i;
            }
        }
        i += 1;
    }
    let mut count: i64 = 0;
    let mut prev: usize = 0;
    let mut gap_hash: u64 = 17;
    for p in 2..=limit {
        if flags[p] == 0 {
            count += 1;
            if prev > 0 {
                let gap = (p - prev) as u64;
                gap_hash = (gap_hash.wrapping_mul(31).wrapping_add(gap)) & 0x7FFF_FFFF_FFFF_FFFF;
            }
            prev = p;
        }
    }
    (count * 1_000_000) + (gap_hash % 1_000_000) as i64
}

fn stage2_parallel_crypto(n: usize) -> i64 {
    let xs: Vec<i64> = (1..=(n as i64)).collect();
    let mut out = vec![0i64; n];
    let threads = thread::available_parallelism().map(|p| p.get()).unwrap_or(1);
    let chunk = (n + threads - 1) / threads;
    thread::scope(|s| {
        for (in_c, out_c) in xs.chunks(chunk).zip(out.chunks_mut(chunk)) {
            s.spawn(move || {
                for (a, b) in in_c.iter().zip(out_c.iter_mut()) {
                    *b = mod_pow_item(*a);
                }
            });
        }
    });
    out.iter().copied().sum()
}

fn stage3_matmul(dim: usize, rounds: usize) -> i64 {
    let elems = dim * dim;
    let mut a = vec![0.0f64; elems];
    let mut b = vec![0.0f64; elems];
    let mut c = vec![0.0f64; elems];
    for i in 0..dim {
        for j in 0..dim {
            a[i * dim + j] = (((i * 131 + j * 17) % 97) as f64) * 0.01;
            b[i * dim + j] = (((i * 37 + j * 101) % 89) as f64) * 0.01;
        }
    }
    let threads = thread::available_parallelism().map(|p| p.get()).unwrap_or(1);
    let rows_per = (dim + threads - 1) / threads;
    let mut diag_sum = 0.0f64;
    for _ in 0..rounds {
        c.fill(0.0);
        let a_ref = &a;
        let b_ref = &b;
        thread::scope(|s| {
            for (t_idx, c_chunk) in c.chunks_mut(rows_per * dim).enumerate() {
                let row_start = t_idx * rows_per;
                s.spawn(move || {
                    let row_count = c_chunk.len() / dim;
                    for ri in 0..row_count {
                        let i = row_start + ri;
                        let c_row = &mut c_chunk[ri * dim..(ri + 1) * dim];
                        for k in 0..dim {
                            let aik = a_ref[i * dim + k];
                            let b_row = &b_ref[k * dim..(k + 1) * dim];
                            for j in 0..dim {
                                c_row[j] += aik * b_row[j];
                            }
                        }
                    }
                });
            }
        });
        for i in 0..dim {
            diag_sum += c[i * dim + i];
        }
    }
    (diag_sum * 1000.0) as i64
}

#[inline]
fn fnv_mix(h: u64, v: i64) -> u64 {
    let x = (h ^ (v as u64)) & 0x7FFF_FFFF_FFFF_FFFF;
    x.wrapping_mul(1_099_511_628_211) & 0x7FFF_FFFF_FFFF_FFFF
}

fn stage4_telemetry(n: i64) -> i64 {
    let mut h: u64 = 1469598103934665603;
    let mut anomalies: i64 = 0;
    let mut max_lat: i64 = 0;
    for i in 0..n {
        let lat = ((i * 73) + 19) % 400;
        let mut st = 200;
        if (i % 19) == 0 {
            st = 503;
        }
        if (i % 37) == 0 {
            st = 429;
        }
        let plen = 64 + ((i * 11) % 4096);
        let ev = TelemetryEvent {
            id: i,
            latency_us: lat,
            status: st,
            payload_bytes: plen,
        };
        if ev.latency_us > 250 || ev.status >= 500 {
            anomalies += 1;
        }
        if ev.latency_us > max_lat {
            max_lat = ev.latency_us;
        }
        h = fnv_mix(h, ev.id);
        h = fnv_mix(h, ev.latency_us);
        h = fnv_mix(h, ev.status);
        h = fnv_mix(h, ev.payload_bytes);
    }
    ((anomalies * 10_000) + max_lat) ^ ((h & 0xFFFF_FFFF) as i64)
}

fn main() {
    let t0 = Instant::now();
    let c1 = stage1_sieve(2_000_000);
    let t1 = Instant::now();
    let c2 = stage2_parallel_crypto(500_000);
    let t2 = Instant::now();
    let c3 = stage3_matmul(256, 3);
    let t3 = Instant::now();
    let c4 = stage4_telemetry(100_000);
    let t4 = Instant::now();

    println!("CHECKSUMS {} {} {} {}", c1, c2, c3, c4);
    println!(
        "TIMINGS_US {} {} {} {} {}",
        (t1 - t0).as_micros(),
        (t2 - t1).as_micros(),
        (t3 - t2).as_micros(),
        (t4 - t3).as_micros(),
        (t4 - t0).as_micros()
    );
}
