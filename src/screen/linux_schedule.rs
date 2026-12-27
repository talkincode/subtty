//! Limit contention within the inherited CPU set. Leave CPU selection to
//! the kernel on small machines and restore the calling thread on exit.
use rustix::thread::{sched_getaffinity, sched_setaffinity, CpuSet};

pub(crate) enum Role {
    Input,
    Capture,
    Encode,
}
pub(crate) struct Guard(CpuSet);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = sched_setaffinity(None, &self.0);
    }
}

fn subset(mut allowed: CpuSet, role: Role) -> Option<CpuSet> {
    let n = allowed.count();
    if n < 4 {
        return None;
    }
    let mut i = 0;
    for cpu in 0..CpuSet::MAX_CPU {
        if !allowed.is_set(cpu) {
            continue;
        }
        // Input can use either of the first two CPUs. Encoding workers
        // inherit the remaining set, with capture overlapping both groups.
        let keep = match role {
            Role::Input => i < 2,
            Role::Capture => i < n - 1,
            Role::Encode => i > 0,
        };
        if !keep {
            allowed.unset(cpu)
        }
        i += 1;
    }
    Some(allowed)
}

pub(crate) fn enter(role: Role) -> Option<Guard> {
    if std::env::var_os("SUBTTY_DISABLE_THREAD_SCHEDULE").is_some() {
        return None;
    }
    let old = sched_getaffinity(None).ok()?;
    let mask = subset(old, role)?;
    sched_setaffinity(None, &mask).ok()?;
    Some(Guard(old))
}

#[test]
fn respects_sparse_cpu_sets() {
    let mut allowed = CpuSet::new();
    for i in [2, 4, 7] {
        allowed.set(i)
    }
    assert!(subset(allowed, Role::Encode).is_none());
    allowed.set(9);
    let enc = subset(allowed, Role::Encode).unwrap();
    assert!(!enc.is_set(2) && enc.count() == 3 && enc.is_set(9));
    assert!(!subset(allowed, Role::Capture).unwrap().is_set(9));
    let input = subset(allowed, Role::Input).unwrap();
    assert!(input.count() == 2 && input.is_set(2) && input.is_set(4));
}
