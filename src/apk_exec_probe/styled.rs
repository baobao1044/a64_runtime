//! Resource-valued XML attributes for DEX view constructors.
//! https://developer.android.com/reference/android/content/res/TypedArray#getResourceId(int,int)
use super::*;
const ATTRS: &str = "Landroid/util/AttributeSet;";
const TYPED: &str = "Landroid/content/res/TypedArray;";
const ID: u32 = 0x0101_00d0;
type Row = Vec<(u32, u32)>;
#[derive(Default)]
pub(super) struct References(HashMap<u32, Option<Row>>);
impl References {
    pub(super) fn collect(&mut self, xml: &[u8]) {
        if let Ok(rows) = axml_layout::resource_attrs_preorder(xml) {
            for row in rows {
                if let Some(&(_, id)) = row.iter().find(|&&(key, _)| key == ID) {
                    self.0
                        .entry(id)
                        .and_modify(|old| {
                            if old.as_ref() != Some(&row) {
                                *old = None;
                            }
                        })
                        .or_insert(Some(row));
                }
            }
        }
    }
    pub(super) fn for_view(
        &self,
        vm: &mut Vm<'_>,
        view: usize,
        empty: usize,
    ) -> Result<usize, ProbeError> {
        let Some(id) = vm.heap[view]
            .fields
            .get(&("Landroid/view/View;".into(), "id".into()))
        else {
            return Ok(empty);
        };
        let Some(Some(row)) = self.0.get(&(id.as_i32() as u32)) else {
            return Ok(empty);
        };
        let id_value = id.as_i32() as u32;
        let obj = vm.alloc(ATTRS)?;
        // Only expose structural references. Selectors need Resources.getXml.
        for &(key, value) in row {
            if !matches!(key, ID | 0x0101_00f2 | 0x0101_00f3)
                && value >> 16 != id_value >> 16
                && !matches!(vm.resolve_arsc_layout_path(value), Some(Ok(_)))
            {
                continue;
            }
            vm.heap[obj]
                .fields
                .insert((ATTRS.into(), key.to_string()), Value::Int(value as i32));
        }
        Ok(obj)
    }
}
impl Vm<'_> {
    pub(super) fn bind_style_references(&mut self, ta: usize, args: &[Value]) {
        let [_, Value::Obj(attrs), Value::Arr(ids), ..] = args else {
            return;
        };
        let Some(array) = self.arrays.get(*ids) else {
            return;
        };
        for (index, key) in array.items.iter().take(MAX_COLLECTION_ITEMS).enumerate() {
            let field = (ATTRS.into(), (key.as_i32() as u32).to_string());
            if let Some(Value::Int(id)) = self
                .heap
                .get(*attrs)
                .and_then(|o| o.fields.get(&field))
                .cloned()
            {
                self.heap[ta]
                    .fields
                    .insert((TYPED.into(), index.to_string()), Value::Int(id));
            }
        }
    }
    pub(super) fn style_reference(&self, args: &[Value]) -> Option<i32> {
        let [Value::Obj(ta), Value::Int(index), ..] = args else {
            return None;
        };
        self.heap
            .get(*ta)?
            .fields
            .get(&(TYPED.into(), index.to_string()))
            .map(Value::as_i32)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn styleable_positions_follow_requested_order_and_default_on_missing() {
        let mut vm = Vm::new(String::new(), &[], &[], None, 4096).unwrap();
        let view = vm.alloc("Landroid/view/View;").unwrap();
        vm.heap[view]
            .fields
            .insert(("Landroid/view/View;".into(), "id".into()), Value::Int(12));
        let refs = References(HashMap::from([(12, Some(vec![(99, 1234), (42, 0x7f03_0001)]))]));
        let attrs = refs.for_view(&mut vm, view, 0).unwrap();
        let ids = vm.alloc_array("[I", 2).unwrap();
        vm.arrays[ids].items = vec![Value::Int(42), Value::Int(99)];
        let ta = vm.alloc(TYPED).unwrap();
        vm.bind_style_references(ta, &[Value::Null, Value::Obj(attrs), Value::Arr(ids)]);
        let get = MethodSig {
            class: TYPED.into(),
            name: "getResourceId".into(),
            proto: "(II)I".into(),
        };
        for (i, expected) in [(0, -1), (1, 1234)] {
            let args = [Value::Obj(ta), Value::Int(i), Value::Int(-1)];
            let out = vm
                .try_framework_hook("LTest;", "run", 0, &get, &args, 0)
                .unwrap();
            assert!(matches!(out,Some(CallOutcome::Returned(Some(Value::Int(v)))) if v==expected));
        }
    }
}
