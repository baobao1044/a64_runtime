use super::*;

type Annotation = (String, Vec<(String, Value)>);

impl Vm<'_> {
    pub(super) fn reflect_method_metadata(
        &mut self,
        method: &MethodSig,
        name: &str,
    ) -> Result<Value, ProbeError> {
        let (params, _) = parse_jni_param_descriptors(&method.proto)
            .ok_or_else(|| ProbeError("invalid method parameters".into()))?;
        if name == "getParameterTypes" {
            let a = self.alloc_array("[Ljava/lang/Class;", params.len())?;
            self.arrays[a].items = params.into_iter().map(|p| Value::Class(p.into())).collect();
            return Ok(Value::Arr(a));
        }
        let owner = *self
            .class_owner
            .get(&method.class)
            .ok_or_else(|| ProbeError("missing annotation owner".into()))?;
        if matches!(name, "getGenericParameterTypes" | "getGenericReturnType") {
            let signature = self.images[owner].generic_signature(method)?;
            return self.generic_method_type(signature.as_deref().unwrap_or(&method.proto), name == "getGenericParameterTypes");
        }
        let parameters = name == "getParameterAnnotations";
        let mut groups = self.images[owner].runtime_annotations(method, parameters)?;
        if parameters {
            if groups.is_empty() {
                groups.resize_with(params.len(), Vec::new);
            }
            if groups.len() != params.len() {
                return err("DEX parameter annotation count mismatch");
            }
        }
        let outer = if parameters {
            Some(self.alloc_array("[[Ljava/lang/annotation/Annotation;", groups.len())?)
        } else {
            None
        };
        for (i, group) in groups.into_iter().enumerate() {
            let row = self.alloc_array("[Ljava/lang/annotation/Annotation;", group.len())?;
            for (j, (ty, fields)) in group.into_iter().enumerate() {
                let id = self.alloc(&ty)?;
                let obj = &mut self.heap[id];
                obj.is_annotation = true;
                for (key, value) in fields {
                    obj.fields.insert((ty.clone(), key), value);
                }
                self.arrays[row].items[j] = Value::Obj(id);
            }
            let Some(a) = outer else {
                return Ok(Value::Arr(row));
            };
            self.arrays[a].items[i] = Value::Arr(row);
        }
        outer
            .map(Value::Arr)
            .ok_or_else(|| ProbeError("missing method annotation set".into()))
    }
}

impl DexImage<'_> {
    fn annotation_offset(
        &self,
        sig: &MethodSig,
        parameters: bool,
    ) -> Result<usize, ProbeError> {
        let Some(meta) = self.classes.get(&sig.class) else {
            return Ok(0);
        };
        let dir = meta.annotations_off;
        if dir == 0 {
            return Ok(0);
        }
        let fields = u32_at(self.b, dir + 4)? as usize;
        let methods = u32_at(self.b, dir + 8)? as usize;
        let params = u32_at(self.b, dir + 12)? as usize;
        if fields > 65536 || methods > 65536 || params > 65536 {
            return err("DEX annotation directory exceeds limit");
        }
        let start = dir + 16 + 8 * (fields + if parameters { methods } else { 0 });
        let count = if parameters { params } else { methods };
        let mut budget = 1024 * 1024usize;
        for i in 0..count {
            let entry = start + 8 * i;
            let candidate = self.method_sig(u32_at(self.b, entry)? as usize)?;
            charge(
                &mut budget,
                candidate.class.len() + candidate.name.len() + candidate.proto.len(),
            )?;
            if candidate.class != sig.class
                || candidate.name != sig.name
                || candidate.proto != sig.proto
            {
                continue;
            }
            let off = u32_at(self.b, entry + 4)? as usize;
            if off == 0 {
                return err("null DEX annotation directory entry");
            }
            return Ok(off);
        }
        Ok(0)
    }

    fn generic_signature(&self, sig: &MethodSig) -> Result<Option<String>, ProbeError> {
        let off = self.annotation_offset(sig, false)?;
        if off == 0 { return Ok(None); }
        let n = u32_at(self.b, off)? as usize;
        if n > 256 { return err("too many method annotations"); }
        for i in 0..n {
            let mut p = u32_at(self.b, off + 4 + i * 4)? as usize;
            match self.b.get(p) {
                Some(0 | 1) if p != 0 => continue,
                Some(2) if p != 0 => p += 1,
                _ => return err("invalid annotation visibility"),
            }
            if self.type_name(uleb128(self.b, &mut p)? as usize)? != "Ldalvik/annotation/Signature;" { continue; }
            if uleb128(self.b, &mut p)? != 1 || self.string(uleb128(self.b, &mut p)? as usize)? != "value" || self.b.get(p) != Some(&0x1c) {
                return err("invalid DEX Signature array");
            }
            p += 1;
            let count = uleb128(self.b, &mut p)? as usize;
            if count > MAX_COLLECTION_ITEMS { return err("too many DEX signature fragments"); }
            let mut signature = String::new();
            for _ in 0..count {
                let Value::Str(part) = self.annotation_value(&mut p)? else { return err("non-string DEX signature fragment") };
                if signature.len() + part.len() > MAX_STRING_BYTES { return err("DEX signature too long"); }
                signature.push_str(&part);
            }
            return Ok(Some(signature));
        }
        Ok(None)
    }

    fn runtime_annotations(&self, sig: &MethodSig, parameters: bool) -> Result<Vec<Vec<Annotation>>, ProbeError> {
        let off = self.annotation_offset(sig, parameters)?;
        let mut budget = 1024 * 1024usize;
        if !parameters { return Ok(vec![self.runtime_set(off, &mut budget)?]); }
        if off == 0 { return Ok(vec![]); }
            let n = u32_at(self.b, off)? as usize;
            if n > 256 {
                return err("too many DEX annotation parameter sets");
            }
            (0..n)
                .map(|j| {
                    let set = u32_at(self.b, off + 4 + 4 * j)? as usize;
                    self.runtime_set(set, &mut budget)
                })
                .collect()
    }

    fn runtime_set(&self, off: usize, budget: &mut usize) -> Result<Vec<Annotation>, ProbeError> {
        let mut out = Vec::new();
        if off == 0 {
            return Ok(out);
        }
        let n = u32_at(self.b, off)? as usize;
        if n > 256 {
            return err("too many DEX annotations in set");
        }
        charge(budget, 64 * n)?;
        for i in 0..n {
            let mut p = u32_at(self.b, off + 4 + 4 * i)? as usize;
            match self.b.get(p) {
                Some(0 | 2) if p != 0 => continue, // BUILD or SYSTEM
                Some(1) if p != 0 => p += 1,
                _ => return err("invalid DEX annotation offset or visibility"),
            }
            let ty = self.type_name(uleb128(self.b, &mut p)? as usize)?;
            charge(budget, ty.len())?;
            let size = uleb128(self.b, &mut p)? as usize;
            if size > 256 {
                return err("too many DEX annotation elements");
            }
            charge(budget, 64 * size)?;
            let mut fields = Vec::with_capacity(size);
            for _ in 0..size {
                let name = self.string(uleb128(self.b, &mut p)? as usize)?;
                let value = self.annotation_value(&mut p)?;
                let len = match &value {
                    Value::Str(s) | Value::Class(s) => s.len(),
                    _ => 0,
                };
                charge(budget, name.len() + len)?;
                fields.push((name, value));
            }
            out.push((ty, fields));
        }
        Ok(out)
    }

    fn annotation_value(&self, p: &mut usize) -> Result<Value, ProbeError> {
        let header = *self
            .b
            .get(*p)
            .ok_or_else(|| ProbeError("missing DEX annotation value".into()))?;
        *p += 1;
        let kind = header & 31;
        let arg = header >> 5;
        let max_arg = match kind {
            0x00 => 0,
            0x02 | 0x03 => 1,
            0x04 | 0x10 | 0x17 | 0x18 => 3,
            0x06 | 0x11 => 7,
            0x1f if arg <= 1 => return Ok(Value::Int(arg.into())),
            0x1f => return err("invalid DEX annotation boolean"),
            _ => return err(format!("unsupported DEX annotation value type {kind:#x}")),
        };
        if arg > max_arg {
            return err("invalid DEX annotation value width");
        }
        let width = usize::from(arg) + 1;
        let bytes = self
            .b
            .get(*p..*p + width)
            .ok_or_else(|| ProbeError("truncated DEX annotation value".into()))?;
        *p += width;
        let mut raw = [0; 8];
        raw[..width].copy_from_slice(bytes);
        let bits = u64::from_le_bytes(raw);
        let shift = 64 - 8 * width;
        let signed = ((bits << shift) as i64) >> shift;
        Ok(match kind {
            0x00 | 0x02 | 0x04 => Value::Int(signed as i32),
            0x03 => Value::Int(bits as i32),
            0x06 => Value::Wide(signed as u64),
            0x10 => Value::Int((bits << (32 - 8 * width)) as i32),
            0x11 => Value::Wide(bits << shift),
            0x17 => Value::Str(self.string(bits as usize)?),
            0x18 => Value::Class(self.type_name(bits as usize)?),
            _ => unreachable!(),
        })
    }
}

fn charge(budget: &mut usize, size: usize) -> Result<(), ProbeError> {
    *budget = budget
        .checked_sub(size)
        .ok_or_else(|| ProbeError("DEX annotation budget exceeded".into()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Vec<u8> {
        let mut b = vec![0; 320];
        b[..8].copy_from_slice(b"dex\n035\0");
        for (off, word) in [
            (32, 320u32),
            (36, 112),
            (40, 0x1234_5678),
            (56, 6),
            (60, 112),
            (64, 3),
            (68, 136),
            (72, 1),
            (76, 148),
            (88, 1),
            (92, 160),
            (96, 1),
            (100, 168),
            (140, 1),
            (144, 2),
            (152, 1),
            (156, 200),
            (164, 3),
            (176, u32::MAX),
            (188, 208),
            (200, 2),
            (216, 1),
            (220, 1),
            (228, 240),
            (236, 252),
            (240, 2),
            (244, 264),
            (248, 265),
            (252, 2),
            (260, 240),
        ] {
            b[off..off + 4].copy_from_slice(&word.to_le_bytes());
        }
        b[264..274].copy_from_slice(&[2, 1, 2, 2, 4, 0x04, 0xff, 5, 0x17, 3]);
        let mut p = 280;
        for (i, s) in ["LC;", "V", "LA;", "m", "a", "b"].iter().enumerate() {
            b[112 + i * 4..116 + i * 4].copy_from_slice(&(p as u32).to_le_bytes());
            b[p] = s.len() as u8;
            b[p + 1..p + 1 + s.len()].copy_from_slice(s.as_bytes());
            p += s.len() + 2;
        }
        b
    }

    #[test]
    fn runtime_method_and_parameter_sets() {
        let b = fixture();
        let dex = DexImage::parse(0, &b).unwrap();
        let sig = dex.method_sig(0).unwrap();
        let set = vec![(
            "LA;".into(),
            vec![
                ("a".into(), Value::Int(-1)),
                ("b".into(), Value::Str("m".into())),
            ],
        )];
        assert_eq!(
            dex.runtime_annotations(&sig, false).unwrap(),
            vec![set.clone()]
        );
        assert_eq!(
            dex.runtime_annotations(&sig, true).unwrap(),
            vec![vec![], set]
        );
    }

    #[test]
    fn invalid_annotation_data_is_not_silently_dropped() {
        for (offset, byte) in [(269, 0x1c), (269, 0x84), (241, 0xff), (251, 0xff)] {
            let mut b = fixture();
            b[offset] = byte;
            let dex = DexImage::parse(0, &b).unwrap();
            assert!(
                dex.runtime_annotations(&dex.method_sig(0).unwrap(), false)
                    .is_err()
            );
        }
    }
}
