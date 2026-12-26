use super::*;

impl Vm<'_> {
    pub(super) fn generic_method_type(
        &mut self,
        signature: &str,
        params: bool,
    ) -> Result<Value, ProbeError> {
        if signature.len() > 8192 || !signature.starts_with('(') {
            return err("oversized or unsupported generic method signature");
        }
        let mut s = &signature[1..];
        let start = (self.heap.len(), self.arrays.len());
        let mut keep = start;
        let result = (|| {
            let mut args = Vec::new();
            while !s.starts_with(')') {
                if args.len() >= 256 {
                    return err("too many generic method parameters");
                }
                args.push(self.signature_type(&mut s, 0)?);
            }
            s = &s[1..];
            if params {
                keep = (self.heap.len(), self.arrays.len());
            } else {
                self.heap.truncate(start.0);
                self.arrays.truncate(start.1);
            }
            let ret = if let Some(rest) = s.strip_prefix('V') {
                s = rest;
                Value::Class("V".into())
            } else {
                self.signature_type(&mut s, 0)?
            };
            if !s.is_empty() {
                return err("unsupported generic method signature suffix");
            }
            if !params {
                return Ok(ret);
            }
            self.heap.truncate(keep.0);
            self.arrays.truncate(keep.1);
            self.generic_types(args)
        })();
        if result.is_err() {
            self.heap.truncate(start.0);
            self.arrays.truncate(start.1);
        }
        result
    }

    fn generic_types(&mut self, values: Vec<Value>) -> Result<Value, ProbeError> {
        let id = self.alloc_array("[Ljava/lang/reflect/Type;", values.len())?;
        self.arrays[id].items = values;
        Ok(Value::Arr(id))
    }

    fn generic_object(&mut self, class: &str, fields: impl IntoIterator<Item = (&'static str, Value)>) -> Result<Value, ProbeError> {
        let id = self.alloc(class)?;
        for (name, value) in fields {
            self.heap[id].fields.insert((class.into(), name.into()), value);
        }
        Ok(Value::Obj(id))
    }

    fn signature_type(&mut self, s: &mut &str, depth: usize) -> Result<Value, ProbeError> {
        if depth >= 32 {
            return err("generic signature nesting exceeds limit");
        }
        match s.as_bytes().first().copied() {
            Some(b'[') => {
                *s = &s[1..];
                return match self.signature_type(s, depth + 1)? {
                    Value::Class(c) => Ok(Value::Class(format!("[{c}"))),
                    component => self.generic_object("Ljava/lang/reflect/GenericArrayType;", [("getGenericComponentType", component)]),
                };
            }
            Some(b'L') => {}
            Some(c) if b"BCDFIJSZ".contains(&c) => {
                *s = &s[1..];
                return Ok(Value::Class(char::from(c).to_string()));
            }
            _ => return err("missing or unsupported generic type"),
        }
        let end = s.find([';', '<']).ok_or_else(|| ProbeError("unterminated generic class".into()))?;
        let name = &s[1..end];
        if name.split('/').any(str::is_empty) || name.contains(['.', '[', '>', ':', '(', ')']) {
            return err("invalid or unsupported generic class name");
        }
        let raw = Value::Class(format!("L{name};"));
        let parameterized = s.as_bytes()[end] == b'<';
        *s = &s[end + 1..];
        if !parameterized {
            return Ok(raw);
        }
        let mut args = Vec::new();
        while !s.starts_with('>') {
            if args.len() >= 256 {
                return err("too many generic type arguments");
            }
            let variance = s.as_bytes().first().copied().filter(|c| b"+-*".contains(c));
            if variance.is_some() {
                *s = &s[1..];
            }
            let bound = if variance == Some(b'*') {
                Value::Class("Ljava/lang/Object;".into())
            } else if s.starts_with(['L', '[']) {
                self.signature_type(s, depth + 1)?
            } else {
                return err("missing or unsupported generic reference type");
            };
            if variance.is_none() {
                args.push(bound);
                continue;
            }
            let (upper, lower) = if variance == Some(b'-') {
                (Value::Class("Ljava/lang/Object;".into()), vec![bound])
            } else {
                (bound, vec![])
            };
            let upper = self.generic_types(vec![upper])?;
            let lower = self.generic_types(lower)?;
            args.push(self.generic_object("Ljava/lang/reflect/WildcardType;", [("getUpperBounds", upper), ("getLowerBounds", lower)])?);
        }
        if args.is_empty() || !s.starts_with(">;") {
            return err("empty generic arguments or unsupported class suffix");
        }
        *s = &s[2..];
        let args = self.generic_types(args)?;
        self.generic_object("Ljava/lang/reflect/ParameterizedType;", [
            ("getRawType", raw), ("getActualTypeArguments", args), ("getOwnerType", Value::Null),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_method_types_and_bounds() {
        let mut vm = Vm::new(String::new(), &[], &[], None, 4096).unwrap();
        let sig = "([ILBox<+LA;-LB;*>;)[LBox<LC;>;";
        let Value::Arr(params) = vm.generic_method_type(sig, true).unwrap() else { panic!() };
        assert_eq!(vm.arrays[params].items[0], Value::Class("[I".into()));
        let Value::Obj(obj) = vm.arrays[params].items[1] else { panic!() };
        let key = ("Ljava/lang/reflect/ParameterizedType;".into(), "getActualTypeArguments".into());
        let Value::Arr(args) = vm.heap[obj].fields[&key] else { panic!() };
        assert_eq!(vm.arrays[args].items.len(), 3);
        let Value::Obj(wild) = vm.arrays[args].items[1] else { panic!() };
        let key = ("Ljava/lang/reflect/WildcardType;".into(), "getLowerBounds".into());
        let Value::Arr(lower) = vm.heap[wild].fields[&key] else { panic!() };
        assert_eq!(vm.arrays[lower].items, [Value::Class("LB;".into())]);
        let Value::Obj(ret) = vm.generic_method_type(sig, false).unwrap() else { panic!() };
        assert_eq!(vm.heap[ret].class, "Ljava/lang/reflect/GenericArrayType;");
        let before = (vm.heap.len(), vm.arrays.len());
        for bad in ["(LBox<*>;)TT;", "()LBox<I>;", "([V)V", "()Vjunk", "()LBox<+;"] {
            assert!(vm.generic_method_type(bad, true).is_err());
            assert_eq!((vm.heap.len(), vm.arrays.len()), before);
        }
    }
}
