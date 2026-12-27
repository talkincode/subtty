//! Measure both sides on their own monotonic clocks. The residual includes
//! transport, buffering and unmeasured work; it is not a one-way wire time.
use serde_json::{Map, Value};
use std::io::{self, Read};
use std::time::Instant;

pub(super) struct FirstRead<R> {
    pub reader: R,
    pub first: Option<Instant>,
}
impl<R: Read> Read for FirstRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.reader.read(buf)?;
        if n != 0 && self.first.is_none() {
            self.first = Some(Instant::now());
        }
        Ok(n)
    }
}

#[derive(Default)]
pub(super) struct Timing {
    pub connect: u64,
    pub write: u64,
    pub first: u64,
    pub body: u64,
    pub attempts: u32,
    pub reused: bool,
}
impl Timing {
    pub fn attach(&self, t: &mut Map<String, Value>) {
        for (key, v) in [
            ("remote_connect_us", self.connect),
            ("remote_write_us", self.write),
            ("remote_ttfb_us", self.first),
            ("remote_body_us", self.body),
        ] {
            t.insert(key.into(), v.into());
        }
        t.insert("remote_attempts".into(), self.attempts.into());
        t.insert("remote_reused".into(), self.reused.into());
        if self.attempts == 1 {
            if let Some(agent) = t.get("agent_us").and_then(Value::as_u64) {
                t.insert(
                    "remote_residual_us".into(),
                    self.first.saturating_sub(agent).into(),
                );
            }
        }
    }
}

#[test]
fn response_keeps_first_byte_across_split_reads() {
    let mut r = FirstRead {
        reader: &b"hello"[..],
        first: None,
    };
    assert_eq!(r.read(&mut []).unwrap(), 0);
    assert!(r.first.is_none());
    r.read_exact(&mut [0]).unwrap();
    let first = r.first.unwrap();
    r.read_exact(&mut [0; 4]).unwrap();
    assert_eq!(first, r.first.unwrap());
    let mut map = Map::new();
    map.insert("agent_us".into(), 20.into());
    Timing {
        first: 10,
        attempts: 1,
        ..Default::default()
    }
    .attach(&mut map);
    assert_eq!(map["remote_residual_us"], 0);
    let mut retry = Map::new();
    retry.insert("agent_us".into(), 10.into());
    Timing {
        first: 50,
        attempts: 2,
        ..Default::default()
    }
    .attach(&mut retry);
    assert!(!retry.contains_key("remote_residual_us"));
}
