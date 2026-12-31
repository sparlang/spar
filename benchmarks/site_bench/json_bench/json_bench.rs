use std::time::Instant;

struct TelemetryDoc {
    id: i64,
    service: String,
    latency_us: i64,
    status: i64,
    ok: bool,
    payload_bytes: i64,
}

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.b.len() {
            match self.b[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.pos >= self.b.len() || self.b[self.pos] != b'"' {
            return Err("expected quote");
        }
        self.pos += 1;
        let start = self.pos;
        let mut has_escape = false;
        while self.pos < self.b.len() {
            let c = self.b[self.pos];
            if c == b'"' {
                let end = self.pos;
                self.pos += 1;
                if !has_escape {
                    let s = std::str::from_utf8(&self.b[start..end]).map_err(|_| "utf8")?;
                    return Ok(s.to_string());
                } else {
                    return self.unescape(start, end);
                }
            } else if c == b'\\' {
                has_escape = true;
                self.pos += 2;
            } else if c < 0x20 {
                return Err("ctrl char");
            } else {
                self.pos += 1;
            }
        }
        Err("unterminated string")
    }

    fn unescape(&self, start: usize, end: usize) -> Result<String, &'static str> {
        let mut out = String::with_capacity(end - start);
        let mut i = start;
        while i < end {
            if self.b[i] == b'\\' {
                i += 1;
                if i >= end {
                    return Err("bad escape");
                }
                match self.b[i] {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => return Err("unsupported escape"),
                }
            } else {
                out.push(self.b[i] as char);
            }
            i += 1;
        }
        Ok(out)
    }

    fn parse_i64(&mut self) -> Result<i64, &'static str> {
        let mut neg = false;
        if self.pos < self.b.len() && self.b[self.pos] == b'-' {
            neg = true;
            self.pos += 1;
        }
        if self.pos >= self.b.len() || !self.b[self.pos].is_ascii_digit() {
            return Err("expected digit");
        }
        if self.b[self.pos] == b'0'
            && self.pos + 1 < self.b.len()
            && self.b[self.pos + 1].is_ascii_digit()
        {
            return Err("leading zero");
        }
        let mut acc: i64 = 0;
        while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
            acc = acc * 10 + (self.b[self.pos] - b'0') as i64;
            self.pos += 1;
        }
        Ok(if neg { -acc } else { acc })
    }

    fn parse_bool(&mut self) -> Result<bool, &'static str> {
        if self.b[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.b[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err("expected bool")
        }
    }

    fn parse_doc(&mut self) -> Result<TelemetryDoc, &'static str> {
        self.skip_ws();
        if self.pos >= self.b.len() || self.b[self.pos] != b'{' {
            return Err("expected {");
        }
        self.pos += 1;
        let mut doc = TelemetryDoc {
            id: 0,
            service: String::new(),
            latency_us: 0,
            status: 0,
            ok: false,
            payload_bytes: 0,
        };
        let mut seen = 0u8;
        loop {
            self.skip_ws();
            if self.pos < self.b.len() && self.b[self.pos] == b'}' {
                self.pos += 1;
                break;
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.pos >= self.b.len() || self.b[self.pos] != b':' {
                return Err("expected :");
            }
            self.pos += 1;
            self.skip_ws();
            match key.as_str() {
                "id" => {
                    doc.id = self.parse_i64()?;
                    seen |= 1;
                }
                "service" => {
                    doc.service = self.parse_string()?;
                    seen |= 2;
                }
                "latency_us" => {
                    doc.latency_us = self.parse_i64()?;
                    seen |= 4;
                }
                "status" => {
                    doc.status = self.parse_i64()?;
                    seen |= 8;
                }
                "ok" => {
                    doc.ok = self.parse_bool()?;
                    seen |= 16;
                }
                "payload_bytes" => {
                    doc.payload_bytes = self.parse_i64()?;
                    seen |= 32;
                }
                _ => return Err("unknown key"),
            }
            self.skip_ws();
            if self.pos < self.b.len() && self.b[self.pos] == b',' {
                self.pos += 1;
                continue;
            }
            if self.pos < self.b.len() && self.b[self.pos] == b'}' {
                self.pos += 1;
                break;
            }
            return Err("expected , or }");
        }
        self.skip_ws();
        if self.pos != self.b.len() || seen != 63 {
            return Err("incomplete or trailing");
        }
        Ok(doc)
    }
}

fn main() {
    let n = 5000usize;
    let mut docs = Vec::with_capacity(n);
    let mut in_bytes = 0usize;
    for i in 0..n {
        let lat = ((i * 73) + 19) % 400;
        let mut st = 200;
        if (i % 19) == 0 {
            st = 503;
        }
        if (i % 37) == 0 {
            st = 429;
        }
        let ok = st == 200;
        let plen = 64 + ((i * 11) % 4096);
        let s = format!(
            "{{\"id\":{},\"service\":\"svc-{}\",\"latency_us\":{},\"status\":{},\"ok\":{},\"payload_bytes\":{}}}",
            i,
            i % 16,
            lat,
            st,
            ok,
            plen
        );
        in_bytes += s.len();
        docs.push(s);
    }

    let t0 = Instant::now();
    let mut acc: i64 = 0;
    for doc in &docs {
        let mut p = Parser {
            b: doc.as_bytes(),
            pos: 0,
        };
        let d = p.parse_doc().expect("parse failed");
        let ok_bit = if d.ok { 1 } else { 0 };
        let v = (d.id
            + d.latency_us * 3
            + d.status * 7
            + ok_bit * 13
            + (d.service.len() as i64) * 17
            + d.payload_bytes * 5)
            & 0x7FFF_FFFF;
        acc = (acc + v) & 0x7FFF_FFFF;
    }
    let elapsed_us = t0.elapsed().as_micros();
    println!("INPUT_BYTES {}", in_bytes);
    println!("CHECKSUM {}", acc);
    println!("ELAPSED_US {}", elapsed_us);
}
