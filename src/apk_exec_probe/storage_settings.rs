use super::*;

// Out of heap range. Only accepted while our own settings surface is visible.
const ALLOW: usize = usize::MAX;
const DENY: usize = usize::MAX - 1;

impl Vm<'_> {
    pub(super) fn storage_settings_request(&self, args: &[Value]) -> bool {
        let [_, Value::Obj(intent), ..] = args else {
            return false;
        };
        let Some(obj) = self.heap.get(*intent) else {
            return false;
        };
        let field = |name: &str| {
            obj.fields
                .get(&("Landroid/content/Intent;".into(), name.into()))
        };
        let Some(Value::Str(action)) = field("action") else {
            return false;
        };
        if action != "android.settings.MANAGE_APP_ALL_FILES_ACCESS_PERMISSION" {
            return false;
        }
        let Some(Value::Obj(uri)) = field("data") else {
            return false;
        };
        let raw = self
            .heap
            .get(*uri)
            .and_then(|o| o.fields.get(&("Landroid/net/Uri;".into(), "raw".into())));
        matches!(raw,Some(Value::Str(s)) if s.strip_prefix("package:")==Some(self.package.as_str()))
            && !self.package.is_empty()
            && apk::read_manifest(self.archive)
                .is_ok_and(|xml| manifest::declares_manage_storage(&xml) == Ok(true))
    }

    pub(super) fn storage_choice(
        &mut self,
        button: Option<usize>,
        fuel: u64,
    ) -> Result<bool, ProbeError> {
        if !self.storage_prompt || self.stop.is_some() || !matches!(button, Some(ALLOW | DENY)) {
            return Ok(false);
        }
        let Some(id) = self.activity_obj else {
            return Ok(false);
        };
        self.storage_prompt = false;
        self.storage_granted = button == Some(ALLOW);
        // Returning from Settings continues startup. A click must not discard
        // the remaining launch budget while idle workers are still queued.
        let remaining = self.fuel.saturating_sub(self.steps);
        self.prepare_interactive_turn(remaining.max(fuel));
        let class = self.heap[id].class.clone();
        self.activity_phases(
            &class,
            id,
            &["onResume", "onPostResume", "onActivityPostResumed"],
        )?;
        if self.stop.is_none() {
            self.pump_ui_runnables()?;
        }
        self.refresh_ui_tree();
        Ok(true)
    }
}

#[test]
fn storage_access_is_modal_and_session_local() {
    for (button, granted) in [(DENY, false), (ALLOW, true)] {
        let mut vm = Vm::new("test.app".into(), &[], &[], None, 4096).unwrap();
        let id = vm.alloc("Landroid/app/Activity;").unwrap();
        vm.activity_obj = Some(id);
        assert!(!vm.storage_granted);
        assert!(!vm.storage_choice(Some(ALLOW), 100).unwrap());
        vm.storage_prompt = true;
        assert!(!vm.dispatch_live_click(Some(id), None, 100).unwrap());
        assert!(vm.storage_prompt);
        assert!(vm.dispatch_live_click(Some(button), None, 100).unwrap());
        assert_eq!(vm.fuel, 4096);
        assert_eq!(vm.storage_granted, granted);
        assert!(!vm.storage_prompt);
        assert!(!vm.storage_choice(Some(ALLOW), 100).unwrap());
    }
}

pub(super) fn settings_rows(
    w: i32,
    boxes: &mut Vec<crate::guest_gles_bridge::UiBox>,
    targets: &mut Vec<UiHitTarget>,
) {
    for (label, button) in [
        ("SETTINGS: ALL FILES IN VIRTUAL STORAGE ONLY", None),
        ("DENY", Some(DENY)),
        ("ALLOW IN SANDBOX", Some(ALLOW)),
    ] {
        boxes.push(crate::guest_gles_bridge::UiBox {
            x: 8,
            y: 42 + (boxes.len() as i32 - 1) * 42,
            w: w - 16,
            h: 34,
            bg_rgba: [24, 48, 68, 255],
            border_rgba: [91, 166, 220, 255],
            label: label.into(),
            text_rgba: [255; 4],
        });
        targets.push(UiHitTarget {
            view_obj: button,
            res_id: None,
            raw_text: String::new(),
            editable: false,
            is_leaf: button.is_some(),
        });
    }
}
