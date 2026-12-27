//! One pending, independently owned X11 capture. Encoded references never
//! enter this slot. The signal channel also reports consumer disconnects.
use super::Captured;
use std::sync::{mpsc, Arc, Mutex};
type Sample = Result<Captured, String>;
type Slot = Arc<Mutex<Option<Sample>>>;
pub(super) struct Sender(Slot, mpsc::SyncSender<()>);
pub(super) struct Receiver(Slot, mpsc::Receiver<()>);

pub(super) fn channel() -> (Sender, Receiver) {
    let slot = Arc::new(Mutex::new(None));
    let (tx, rx) = mpsc::sync_channel(1);
    (Sender(slot.clone(), tx), Receiver(slot, rx))
}
impl Sender {
    pub fn send(&self, mut sample: Sample) -> Result<(), ()> {
        let mut pending = self.0.lock().unwrap();
        if let (Some(Ok(old)), Ok(new)) = (pending.as_ref(), &mut sample) {
            new.refresh_skips = old.refresh_skips.saturating_add(1);
        }
        *pending = Some(sample);
        match self.1.try_send(()) {
            Err(mpsc::TrySendError::Disconnected(())) => Err(()),
            _ => Ok(()),
        }
    }
}
impl Receiver {
    pub fn recv(&self) -> Result<Sample, mpsc::RecvError> {
        loop {
            self.1.recv()?;
            if let Some(s) = self.0.lock().unwrap().take() {
                return Ok(s);
            }
        }
    }
    pub fn recv_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> Result<Sample, mpsc::RecvTimeoutError> {
        let start = std::time::Instant::now();
        loop {
            self.1
                .recv_timeout(timeout.saturating_sub(start.elapsed()))?;
            if let Some(s) = self.0.lock().unwrap().take() {
                return Ok(s);
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn newest_raw_sample_wins() {
        let (tx, rx) = channel();
        let mut source = super::super::Source::default();
        for slot in 0..3 {
            tx.send(super::super::grab(&mut source, slot, 1., true))
                .unwrap();
        }
        let f = rx.recv().unwrap().unwrap();
        assert_eq!((f.slot, f.refresh_skips), (2, 2));
        drop(rx);
        assert!(tx.send(Err("closed".into())).is_err());
    }
}
