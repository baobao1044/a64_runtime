//! Offline proxy selection and endpoint metadata. No DNS or socket operations.
//! https://developer.android.com/reference/java/net/Proxy
//! https://developer.android.com/reference/java/net/Proxy.Type
//! https://developer.android.com/reference/java/net/InetSocketAddress
use super::*;

const PROXY: &str = "Ljava/net/Proxy;";
const TYPE: &str = "Ljava/net/Proxy$Type;";
const ADDRESS: &str = "Ljava/net/InetSocketAddress;";
const TYPES: [&str; 3] = ["DIRECT", "HTTP", "SOCKS"];

pub(super) fn init(heap: &mut Vec<HeapObj>, statics: &mut HashMap<(String, String), Value>) {
    for (ordinal, name) in TYPES.into_iter().enumerate() {
        let fields = HashMap::from([
            (
                ("Ljava/lang/Enum;".into(), "name".into()),
                Value::Str(name.into()),
            ),
            (
                ("Ljava/lang/Enum;".into(), "ordinal".into()),
                Value::Int(ordinal as i32),
            ),
        ]);
        statics.insert((TYPE.into(), name.into()), Value::Obj(heap.len()));
        heap.push(HeapObj::plain(TYPE, fields));
    }
    let direct = statics[&(TYPE.into(), "DIRECT".into())].clone();
    statics.insert((PROXY.into(), "NO_PROXY".into()), Value::Obj(heap.len()));
    heap.push(HeapObj::plain(PROXY, proxy_fields(direct, Value::Null)));
}

fn proxy_fields(kind: Value, address: Value) -> HashMap<(String, String), Value> {
    HashMap::from([
        ((PROXY.into(), "type".into()), kind),
        ((PROXY.into(), "address".into()), address),
    ])
}

impl Vm<'_> {
    pub(super) fn handle_proxy(
        &mut self,
        key: (&str, &str, &str),
        args: &[Value],
    ) -> Result<Option<CallOutcome>, ProbeError> {
        let (class, name, proto) = key;
        let result = match key {
            (TYPE, "values", "()[Ljava/net/Proxy$Type;") => {
                let id = self.alloc_array("[Ljava/net/Proxy$Type;", TYPES.len())?;
                for (slot, kind) in self.arrays[id].items.iter_mut().zip(TYPES) {
                    *slot = self.statics[&(TYPE.into(), kind.into())].clone();
                }
                Some(Value::Arr(id))
            }
            (PROXY, "<init>", "(Ljava/net/Proxy$Type;Ljava/net/SocketAddress;)V") => {
                let [Value::Obj(id), kind, address] = args else {
                    return err("invalid Proxy constructor arguments");
                };
                if !["HTTP", "SOCKS"]
                    .iter()
                    .any(|k| self.statics.get(&(TYPE.into(), (*k).into())) == Some(kind))
                    || !self
                        .value_class_desc(address)
                        .is_some_and(|c| self.is_assignable_to(&c, ADDRESS))
                {
                    self.record_call("hook Proxy.<init> invalid proxy".into());
                    return Ok(Some(CallOutcome::Thrown(self.alloc_exception(
                        "Ljava/lang/IllegalArgumentException;",
                        "invalid proxy type or address",
                    )?)));
                }
                self.heap
                    .get_mut(*id)
                    .ok_or_else(|| ProbeError("bad Proxy receiver".into()))?
                    .fields
                    .extend(proxy_fields(kind.clone(), address.clone()));
                None
            }
            (ADDRESS, "<init>", "(Ljava/lang/String;I)V")
            | (ADDRESS, "createUnresolved", "(Ljava/lang/String;I)Ljava/net/InetSocketAddress;") => {
                let (receiver, params) = if name == "<init>" {
                    let [Value::Obj(id), rest @ ..] = args else {
                        return err("bad InetSocketAddress receiver");
                    };
                    (Some(*id), rest)
                } else {
                    (None, args)
                };
                let [host, Value::Int(port)] = params else {
                    return err("bad InetSocketAddress arguments");
                };
                if host.is_null_ref() || !(0..=65535).contains(port) {
                    self.record_call(format!("hook InetSocketAddress.{name} invalid endpoint"));
                    return Ok(Some(CallOutcome::Thrown(self.alloc_exception(
                        "Ljava/lang/IllegalArgumentException;",
                        "invalid hostname or port",
                    )?)));
                }
                let id = match receiver {
                    Some(id) => id,
                    None => self.alloc(ADDRESS)?,
                };
                let fields = &mut self
                    .heap
                    .get_mut(id)
                    .ok_or_else(|| ProbeError("bad InetSocketAddress".into()))?
                    .fields;
                fields.insert((ADDRESS.into(), "host".into()), host.clone());
                fields.insert((ADDRESS.into(), "port".into()), Value::Int(*port));
                receiver.is_none().then_some(Value::Obj(id))
            }
            (PROXY, "type", "()Ljava/net/Proxy$Type;")
            | (PROXY, "address", "()Ljava/net/SocketAddress;")
            | (ADDRESS, "getHostName" | "getHostString", "()Ljava/lang/String;")
            | (ADDRESS, "getPort", "()I")
            | (ADDRESS, "isUnresolved", "()Z")
            | (ADDRESS, "getAddress", "()Ljava/net/InetAddress;") => {
                let Some(Value::Obj(id)) = args.first() else {
                    self.record_call(format!("hook {class}->{name} null receiver"));
                    return Ok(Some(CallOutcome::Thrown(
                        self.alloc_exception("Ljava/lang/NullPointerException;", name)?,
                    )));
                };
                let fields = &self
                    .heap
                    .get(*id)
                    .ok_or_else(|| ProbeError("bad proxy receiver".into()))?
                    .fields;
                let field = match name {
                    "getHostName" | "getHostString" | "isUnresolved" | "getAddress" => "host",
                    "getPort" => "port",
                    _ => name,
                };
                let Some(value) = fields.get(&(class.into(), field.into())) else {
                    return Ok(None);
                };
                Some(match name {
                    "isUnresolved" => Value::Int(1),
                    "getAddress" => Value::Null,
                    _ => value.clone(),
                })
            }
            _ => return Ok(None),
        };
        self.record_call(format!("hook {class}->{name}{proto} [sandboxed]"));
        Ok(Some(CallOutcome::Returned(result)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(vm: &mut Vm<'_>, class: &str, name: &str, proto: &str, args: &[Value]) -> CallOutcome {
        let sig = MethodSig {
            class: class.into(),
            name: name.into(),
            proto: proto.into(),
        };
        let op = match name {
            "<init>" => 0x70,
            "values" | "getAllByName" | "createUnresolved" => 0x71,
            _ => 0x6e,
        };
        vm.invoke("LTest;", "test", 0, op, &sig, args, 0).unwrap()
    }

    fn get(vm: &mut Vm<'_>, class: &str, name: &str, proto: &str, receiver: &Value) -> Value {
        let CallOutcome::Returned(Some(v)) =
            call(vm, class, name, proto, std::slice::from_ref(receiver))
        else {
            panic!("{name} failed")
        };
        v
    }

    #[test]
    fn selector_preserves_direct_singleton_and_dns_stays_offline() {
        let mut vm = Vm::new(String::new(), &[], &[], None, 4096).unwrap();
        let selector = Value::Obj(vm.alloc("Ljava/net/ProxySelector;").unwrap());
        let uri = Value::Obj(vm.alloc("Ljava/net/URI;").unwrap());
        let CallOutcome::Returned(Some(Value::Obj(list))) = call(
            &mut vm,
            "Ljava/net/ProxySelector;",
            "select",
            "(Ljava/net/URI;)Ljava/util/List;",
            &[selector, uri],
        ) else {
            panic!()
        };
        let p = vm.statics[&(PROXY.into(), "NO_PROXY".into())].clone();
        assert_eq!(vm.lists[&list], vec![p.clone()]);
        let kind = get(&mut vm, PROXY, "type", "()Ljava/net/Proxy$Type;", &p);
        assert_eq!(kind, vm.statics[&(TYPE.into(), "DIRECT".into())]);
        assert_eq!(
            get(&mut vm, PROXY, "address", "()Ljava/net/SocketAddress;", &p),
            Value::Null
        );
        let CallOutcome::Thrown(exc) = call(
            &mut vm,
            "Ljava/net/InetAddress;",
            "getAllByName",
            "(Ljava/lang/String;)[Ljava/net/InetAddress;",
            &[Value::Str("offline.invalid".into())],
        ) else {
            panic!()
        };
        assert_eq!(
            vm.value_class_desc(&exc).as_deref(),
            Some("Ljava/net/UnknownHostException;")
        );
    }

    #[test]
    fn explicit_proxies_retain_unresolved_endpoints_and_reject_direct() {
        let mut vm = Vm::new(String::new(), &[], &[], None, 4096).unwrap();
        let host = Value::Str("proxy.invalid".into());
        let factory = "(Ljava/lang/String;I)Ljava/net/InetSocketAddress;";
        assert!(matches!(
            call(
                &mut vm,
                ADDRESS,
                "createUnresolved",
                factory,
                &[host.clone(), Value::Int(65536)]
            ),
            CallOutcome::Thrown(_)
        ));
        let CallOutcome::Returned(Some(addr)) = call(
            &mut vm,
            ADDRESS,
            "createUnresolved",
            factory,
            &[host.clone(), Value::Int(8080)],
        ) else {
            panic!()
        };
        assert_eq!(
            get(
                &mut vm,
                ADDRESS,
                "getHostString",
                "()Ljava/lang/String;",
                &addr
            ),
            host
        );
        assert_eq!(
            get(&mut vm, ADDRESS, "getPort", "()I", &addr),
            Value::Int(8080)
        );
        assert_eq!(
            get(&mut vm, ADDRESS, "isUnresolved", "()Z", &addr),
            Value::Int(1)
        );
        assert_eq!(
            get(
                &mut vm,
                ADDRESS,
                "getAddress",
                "()Ljava/net/InetAddress;",
                &addr
            ),
            Value::Null
        );
        let CallOutcome::Returned(Some(Value::Arr(id))) =
            call(&mut vm, TYPE, "values", "()[Ljava/net/Proxy$Type;", &[])
        else {
            panic!()
        };
        let kinds = vm.arrays[id].items.clone();
        assert_eq!(kinds.len(), 3);
        for (i, kind) in kinds.into_iter().enumerate() {
            assert_eq!(
                get(&mut vm, TYPE, "ordinal", "()I", &kind),
                Value::Int(i as i32)
            );
            let p = Value::Obj(vm.alloc(PROXY).unwrap());
            let result = call(
                &mut vm,
                PROXY,
                "<init>",
                "(Ljava/net/Proxy$Type;Ljava/net/SocketAddress;)V",
                &[p.clone(), kind.clone(), addr.clone()],
            );
            if i == 0 {
                assert!(matches!(result, CallOutcome::Thrown(_)));
                continue;
            }
            assert!(matches!(result, CallOutcome::Returned(None)));
            assert_eq!(
                get(&mut vm, PROXY, "type", "()Ljava/net/Proxy$Type;", &p),
                kind
            );
            assert_eq!(
                get(&mut vm, PROXY, "address", "()Ljava/net/SocketAddress;", &p),
                addr
            );
        }
    }
}
