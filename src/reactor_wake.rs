//! A level-triggered wake survives a worker enqueue between draining its
//! channel and entering poll. An unavailable eventfd retains the old timer.
use rustix::event::{eventfd, poll, EventfdFlags, PollFd, PollFlags};
use std::{net::UdpSocket, os::fd::OwnedFd, sync::Arc, time::Duration};

#[derive(Clone)]
pub(super) struct ReactorWake(Option<Arc<OwnedFd>>);
impl ReactorWake {
    pub fn new() -> Self {
        Self(
            if std::env::var_os("SUBTTY_DISABLE_EVENT_BLOCK").is_none() {
                eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
                    .ok()
                    .map(Arc::new)
            } else {
                None
            },
        )
    }
    pub fn notify(&self) {
        if let Some(fd) = &self.0 {
            let _ = rustix::io::write(fd.as_ref(), &1u64.to_ne_bytes());
        }
    }
    pub fn wait(&self, udp: &UdpSocket, timeout: Duration) -> bool {
        let Some(fd) = &self.0 else { return false };
        let mut fds = [
            PollFd::new(udp, PollFlags::IN),
            PollFd::new(fd.as_ref(), PollFlags::IN),
        ];
        if poll(&mut fds, Some(&timeout.try_into().unwrap())).is_err() {
            return false;
        }
        if fds[1].revents().contains(PollFlags::IN) {
            let _ = rustix::io::read(fd.as_ref(), &mut [0; 8]);
        }
        true
    }
}
#[test]
fn queued_work_and_udp_both_interrupt_wait() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let wake = ReactorWake::new();
    if wake.0.is_none() {
        return;
    }
    let start = std::time::Instant::now();
    wake.notify();
    assert!(wake.wait(&socket, Duration::from_secs(2)));
    socket.send_to(&[1], socket.local_addr().unwrap()).unwrap();
    assert!(wake.wait(&socket, Duration::from_secs(2)));
    assert!(start.elapsed() < Duration::from_secs(1));
}

// The socket and worker eventfd remain armed in every phase. The short
// post-input deadline also bounds handoff latency for work without a signal.
pub(super) fn wait_limit(idle: Duration, request: Option<Duration>) -> u64 {
    if request.is_some_and(|age| age < Duration::from_millis(48)) {
        4_000
    } else if idle < Duration::from_millis(80) {
        20_000
    } else {
        100_000
    }
}
#[test]
fn idle_deadlines_follow_recent_input() {
    let ms = Duration::from_millis;
    assert_eq!(wait_limit(ms(20), Some(ms(24))), 4000);
    assert_eq!(wait_limit(ms(65), Some(ms(65))), 20000);
    assert_eq!(wait_limit(ms(100), None), 100000);
}
