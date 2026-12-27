//! Split complete TCP flows before encryption. Each channel remains FIFO,
//! including across a change of role. Both lanes share the pacing budget.
use super::*;
#[derive(Default)]
pub(super) struct Priority {
    urgent: VecDeque<Vec<u8>>,
    feedback: VecDeque<Vec<u8>>,
    frames: u8,
    streak: u8,
}

impl Priority {
    pub fn split(
        &mut self,
        normal: &mut VecDeque<Vec<u8>>,
        peers: &[([u8; 4], u16)],
        frames: &[([u8; 4], u16)],
    ) {
        if peers.is_empty() && frames.is_empty() {
            return;
        }
        for _ in 0..normal.len() {
            let pkt = normal.pop_front().unwrap();
            let dest = destination(&pkt);
            if dest.is_some_and(|peer| peers.contains(&peer)) {
                self.urgent.push_back(pkt)
            } else if dest.is_some_and(|peer| frames.contains(&peer)) {
                self.feedback.push_back(pkt)
            } else {
                normal.push_back(pkt)
            }
        }
    }
    pub fn next(&mut self, normal: &mut VecDeque<Vec<u8>>) -> Option<Vec<u8>> {
        if !self.urgent.is_empty()
            && (self.streak < 4 || (normal.is_empty() && self.feedback.is_empty()))
        {
            self.streak = self.streak.saturating_add(1);
            return self.urgent.pop_front();
        }
        self.streak = 0;
        if !self.feedback.is_empty() && (self.frames < 4 || normal.is_empty()) {
            self.frames = self.frames.saturating_add(1);
            return self.feedback.pop_front();
        }
        self.frames = 0;
        normal.pop_front()
    }
    pub fn restore(&mut self, normal: &mut VecDeque<Vec<u8>>) {
        while let Some(pkt) = self.feedback.pop_back() {
            normal.push_front(pkt)
        }
        while let Some(pkt) = self.urgent.pop_back() {
            normal.push_front(pkt)
        }
    }
}

fn destination(packet: &[u8]) -> Option<([u8; 4], u16)> {
    if packet.len() < 40
        || packet[0] >> 4 != 4
        || packet[9] != 6
        || packet[6] & 0x3f != 0
        || packet[7] != 0
    {
        return None;
    }
    let h = usize::from(packet[0] & 15) * 4;
    if h < 20 || h + 20 > packet.len() {
        return None;
    }
    Some((
        packet[16..20].try_into().ok()?,
        u16::from_be_bytes([packet[h + 2], packet[h + 3]]),
    ))
}

#[test]
fn priority_is_per_flow_bounded_and_fifo_after_deferred_flush() {
    let mut lane = Priority::default();
    let mut queue = VecDeque::new();
    for i in 0..9 {
        let mut p = vec![0; 40];
        p[0] = 0x45;
        p[9] = 6;
        p[23] = if i < 2 { 7 } else { 8 };
        p[39] = i;
        queue.push_back(p)
    }
    let peer = [([0; 4], 8)];
    lane.split(&mut queue, &peer, &[]);
    let mut out = Vec::new();
    for _ in 0..2 {
        out.push(lane.next(&mut queue).unwrap()[39])
    }
    lane.restore(&mut queue);
    lane.split(&mut queue, &peer, &[]);
    while let Some(p) = lane.next(&mut queue) {
        out.push(p[39])
    }
    assert_eq!(out, [2, 3, 4, 5, 0, 6, 7, 8, 1]);
    assert!(destination(&[0; 12]).is_none());
}

#[test]
fn feedback_precedes_ordinary_traffic_but_yields_to_input() {
    let mut lane = Priority::default();
    let mut q = VecDeque::new();
    for port in 1..=3 {
        let mut p = vec![0; 40];
        p[0] = 0x45;
        p[9] = 6;
        p[23] = port;
        q.push_back(p);
    }
    lane.split(&mut q, &[([0; 4], 3)], &[([0; 4], 2)]);
    for port in [3, 2, 1] {
        assert_eq!(lane.next(&mut q).unwrap()[23], port);
    }
}
