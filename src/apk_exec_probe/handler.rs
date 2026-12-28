//! Guest-only Handler delivery on the same bounded UI clock as Runnable posts.
//! https://developer.android.com/reference/android/os/Handler
//! https://developer.android.com/reference/android/os/Message#what
use super::*;

const MESSAGE: &str = "Landroid/os/Message;";

pub(super) enum UiAction {
    Runnable(Value),
    // Materialize empty messages only when delivered, not on canceled sends.
    Message { what: i32, id: Option<usize> },
}

impl UiAction {
    pub(super) fn is_callback(&self, task: &Value) -> bool {
        matches!(self, Self::Runnable(r) if r.same_ref(task))
    }

    fn what(&self) -> i32 {
        match self {
            Self::Runnable(_) => 0,
            Self::Message { what, .. } => *what,
        }
    }
}

impl Vm<'_> {
    pub(super) fn handler_message(
        &mut self,
        name: &str,
        args: &[Value],
    ) -> Result<CallOutcome, ProbeError> {
        self.record_call(format!("hook Handler.{name}"));
        let [owner @ Value::Obj(h), arg, ..] = args else {
            return Ok(CallOutcome::Thrown(
                self.alloc_exception("Ljava/lang/NullPointerException;", "handler")?,
            ));
        };
        if !self
            .heap
            .get(*h)
            .is_some_and(|o| self.is_assignable_to(&o.class, "Landroid/os/Handler;"))
        {
            return err("invalid Handler receiver");
        }
        if matches!(name, "hasMessages" | "removeMessages") {
            let matches =
                |item: &UiTask| item.owner.same_ref(owner) && item.task.what() == arg.as_i32();
            if name == "removeMessages" {
                self.ui_runnables.retain(|item| !matches(item));
                return Ok(CallOutcome::Returned(None));
            }
            let found = self.ui_runnables.iter().any(matches);
            return Ok(CallOutcome::Returned(Some(Value::Int(found.into()))));
        }
        let task = if name.starts_with("sendEmpty") {
            UiAction::Message {
                what: arg.as_i32(),
                id: None,
            }
        } else {
            let Value::Obj(id) = arg else {
                return Ok(CallOutcome::Thrown(
                    self.alloc_exception("Ljava/lang/NullPointerException;", "message")?,
                ));
            };
            let Some(msg) = self.heap.get(*id).filter(|o| o.class == MESSAGE) else {
                return err("invalid Message argument");
            };
            if self.ui_runnables.iter().any(
                |item| matches!(&item.task, UiAction::Message { id: Some(mid), .. } if mid == id),
            ) {
                return Ok(CallOutcome::Thrown(self.alloc_exception(
                    "Ljava/lang/IllegalStateException;",
                    "message already in use",
                )?));
            }
            let what = msg
                .fields
                .get(&(MESSAGE.into(), "what".into()))
                .map_or(0, Value::as_i32);
            UiAction::Message {
                what,
                id: Some(*id),
            }
        };
        let millis = match args.get(2) {
            Some(Value::Wide(w)) => *w,
            _ => arg_wide(args, 2),
        };
        let delay = (millis as i64).max(0) as u64;
        let delay = if name == "sendEmptyMessageAtTime" {
            delay.saturating_sub(self.uptime_ms())
        } else {
            delay
        };
        let queued = self.queue_ui_action(
            Some(owner),
            task,
            delay,
            name == "sendMessageAtFrontOfQueue",
        );
        Ok(CallOutcome::Returned(Some(Value::Int(queued.into()))))
    }

    pub(super) fn dispatch_ui_action(
        &mut self,
        item: UiTask,
        run: &MethodSig,
    ) -> Result<(&'static str, CallOutcome), ProbeError> {
        match item.task {
            UiAction::Runnable(r) => Ok((
                "Runnable.run()V",
                self.invoke("<ui-loop>", "pump", 0, 0x72, run, &[r], 0)?,
            )),
            UiAction::Message { what, id } => {
                let Some(class) = self.value_class_desc(&item.owner) else {
                    return err("invalid Handler receiver");
                };
                let sig = MethodSig {
                    class,
                    name: "handleMessage".into(),
                    proto: "(Landroid/os/Message;)V".into(),
                };
                let mid = if let Some(id) = id {
                    id
                } else {
                    let id = self.alloc(MESSAGE)?;
                    self.heap[id]
                        .fields
                        .insert((MESSAGE.into(), "what".into()), Value::Int(what));
                    id
                };
                let args = [item.owner, Value::Obj(mid)];
                Ok((
                    "Handler.handleMessage(Landroid/os/Message;)V",
                    self.invoke("<ui-loop>", "pump", 0, 0x6e, &sig, &args, 0)?,
                ))
            }
        }
    }
}
