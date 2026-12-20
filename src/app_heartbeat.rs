//! Headless fixture comparing real Dalvik scheduling and callback bytecode.
use crate::{
    apk, dex,
    event_scheduler::{EventKind, Timeline},
    heartbeat_vm, lifecycle_vm, manifest,
};

#[derive(Debug, PartialEq, Eq)]
pub struct TickReport {
    pub due_ms: u64,
    pub counter: i32,
}

pub struct HeartbeatFixture {
    pub package: String,
    pub activity: String,
    timeline: Timeline,
    methods: dex::Heartbeat,
    count: i32,
}

impl HeartbeatFixture {
    pub fn from_apk(apk: &[u8], fuel: u64) -> Result<Self, String> {
        let xml = apk::read_manifest(apk).map_err(|e| format!("APK manifest: {e:?}"))?;
        let info =
            manifest::inspect_manifest(xml.as_ref()).map_err(|e| format!("manifest: {e:?}"))?;
        let activity = info.launcher.ok_or("missing Activity")?;
        let descriptor = format!("L{};", activity.replace('.', "/"));
        let data = apk::read_classes_dex(apk).map_err(|e| format!("APK DEX: {e:?}"))?;
        let methods = dex::find_heartbeat(data.as_ref(), &descriptor)
            .map_err(|e| format!("heartbeat bytecode: {e:?}"))?;
        lifecycle_vm::run(
            lifecycle_vm::Phase::Constructor,
            methods.activity.constructor.registers,
            methods.activity.constructor.incoming,
            &methods.activity.constructor.code,
            methods.activity.super_ctor,
            fuel,
        )
        .map_err(|e| format!("constructor: {e:?}"))?;
        let posted = heartbeat_vm::plan(&methods, fuel).map_err(|e| format!("onCreate: {e:?}"))?;
        let mut timeline = Timeline::new();
        for delay in posted {
            timeline
                .schedule(delay, EventKind::Runnable(1))
                .map_err(|e| format!("timer: {e:?}"))?;
        }
        Ok(Self {
            package: info.package,
            activity,
            timeline,
            methods,
            count: 0,
        })
    }

    pub fn poll(&mut self, horizon_ms: u64, callback_fuel: u64) -> Result<Vec<TickReport>, String> {
        let mut events = Vec::new();
        let mut timeline = self.timeline.clone();
        let mut count = self.count;
        while let Some(event) = timeline
            .next_due(horizon_ms)
            .map_err(|e| format!("timeline: {e:?}"))?
        {
            if event.kind != EventKind::Runnable(1) {
                return Err("unknown guest callback".into());
            }
            count = heartbeat_vm::tick(&self.methods, count, callback_fuel)
                .map_err(|e| format!("Runnable.run: {e:?}"))?;
            events.push(TickReport {
                due_ms: event.due_ms,
                counter: count,
            });
        }
        self.timeline = timeline;
        self.count = count;
        Ok(events)
    }
}
