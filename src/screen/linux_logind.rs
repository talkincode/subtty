//! Persist only the transport. Resolve "auto" on every call so that a
//! logout, seat switch or lock cannot reuse a previous permission decision.
use std::{
    cell::RefCell,
    collections::HashMap,
    time::{Duration, Instant},
};
use zbus::{blocking::Connection, zvariant::OwnedValue};

#[derive(Default)]
struct Bus {
    conn: Option<Connection>,
    failed: Option<Instant>,
    used: bool,
}
thread_local! { static BUS:RefCell<Bus>=RefCell::new(Bus::default()); }

fn properties(map: &HashMap<String, OwnedValue>) -> Option<String> {
    let text = |name: &str| {
        <&str>::try_from(map.get(name)?)
            .ok()
            .filter(|v| !v.contains(['\r', '\n']))
    };
    let flag = |name: &str| {
        Some(if bool::try_from(map.get(name)?).ok()? {
            "yes"
        } else {
            "no"
        })
    };
    let id = text("Id")?;
    if id.is_empty() {
        return None;
    }
    Some(format!(
        "Id={id}\nType={}\nActive={}\nLockedHint={}\nDisplay={}",
        text("Type")?,
        flag("Active")?,
        flag("LockedHint")?,
        text("Display")?
    ))
}

impl Bus {
    fn read(&mut self) -> Option<String> {
        if self.conn.is_none() {
            self.conn = Some(
                zbus::blocking::connection::Builder::address(
                    "unix:path=/run/dbus/system_bus_socket",
                )
                .ok()?
                .method_timeout(Duration::from_millis(250))
                .build()
                .ok()?,
            );
        }
        let msg = self
            .conn
            .as_ref()?
            .call_method(
                Some("org.freedesktop.login1"),
                "/org/freedesktop/login1/session/auto",
                Some("org.freedesktop.DBus.Properties"),
                "GetAll",
                &("org.freedesktop.login1.Session",),
            )
            .ok()?;
        properties(&msg.body().deserialize().ok()?)
    }
}

pub(super) fn query() -> Option<String> {
    BUS.with(|cell| {
        let mut bus = cell.borrow_mut();
        bus.used = false;
        if std::env::var_os("SUBTTY_DISABLE_LOGIND_BUS").is_some()
            || bus
                .failed
                .is_some_and(|t| t.elapsed() < Duration::from_secs(5))
        {
            return None;
        }
        let result = bus.read();
        bus.used = result.is_some();
        if !bus.used {
            bus.conn = None;
            bus.failed = Some(Instant::now());
        }
        result
    })
}
pub(crate) fn used() -> bool {
    BUS.with(|b| b.borrow().used)
}

#[test]
fn requires_complete_typed_session_and_preserves_lock() {
    use zbus::zvariant::Str;
    let mut map = HashMap::new();
    for (k, v) in [("Id", "2"), ("Display", ":0"), ("Type", "x11")] {
        map.insert(k.into(), OwnedValue::from(Str::from(v)));
    }
    map.insert("Active".into(), true.into());
    assert!(properties(&map).is_none());
    map.insert("LockedHint".into(), true.into());
    let mut state = super::State {
        managed: true,
        display_set: true,
        ..Default::default()
    };
    state.parse(&properties(&map).unwrap(), ":0");
    assert!(state.check().is_err());
    map.insert("LockedHint".into(), false.into());
    state.parse(&properties(&map).unwrap(), ":0");
    assert!(state.check().is_ok());
    map.insert(
        "Display".into(),
        OwnedValue::from(Str::from(":0\nActive=yes")),
    );
    assert!(properties(&map).is_none());
}
