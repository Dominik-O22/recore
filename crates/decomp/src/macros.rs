//! Types that a kernel's macros fix and its BTF does not tell.
//!
//! `TRACE_EVENT(call, ...)` of `include/trace/trace_events.h` writes the functions of an event,
//! which take what they work on as `void *`, and makes a struct of the event's name for its
//! record. `DEFINE_TRACE(name)` makes the `struct tracepoint` that `__tracepoint_<name>` is. And
//! on arm64 `current` is what `sp_el0` holds. BTF has these structs and not where they are used.

use recore::Image;
use recore::image::Machine;

use crate::types::{Global, Type, TypeId, Types, VOID};

/// The functions of an event by how their names start, with the struct their `void *__data` is.
/// The one that prints a record is handed it by the `trace_iterator` it takes.
const EVENT_FUNCTIONS: [(&str, Option<&str>); 3] = [("trace_event_raw_event_", Some("trace_event_file")), ("perf_trace_", Some("trace_event_call")), ("trace_raw_output_", None)];

/// Adds to `types`, those of the kernel `image`, what its macros say.
pub fn add(image: &Image, types: &mut Types) {
    events(types);
    tracepoints(image, types);
    // Since 4.10 `sp_el0` holds the task, whose first member is the `thread_info` it held before.
    let holds_thread_info = |task: &TypeId| matches!(types.get(*task), Type::Composite { fields, .. } if fields.first().is_some_and(|first| Some(types.untypedef(first.kind)) == types.composite("thread_info")));
    types.current = types.composite("task_struct").filter(holds_thread_info).filter(|_| image.machine == Machine::Aarch64);
}

fn events(types: &mut Types) {
    for index in 0..types.functions.len() {
        let function = &types.functions[index];
        let Some((event, data)) = EVENT_FUNCTIONS.iter().find_map(|(prefix, data)| Some((function.name.strip_prefix(prefix)?, *data))) else { continue };
        // `perf_trace_add` and other functions written by hand have no record of their name.
        let Some(record) = types.composite(&format!("trace_event_raw_{event}")) else { continue };
        let (addr, Type::Function(declared)) = (function.addr, types.get(function.prototype)) else { continue };
        if let Some(data) = data {
            let is_data = |param: &(String, TypeId)| param.0 == "__data" && matches!(types.get(param.1), Type::Pointer(to) if types.resolve(*to) == VOID);
            let Some(data) = types.composite(data).filter(|_| declared.params.first().is_some_and(is_data)) else { continue };
            let mut prototype = declared.clone();
            prototype.params[0].1 = types.add(Type::Pointer(data));
            types.functions[index].prototype = types.add(Type::Function(prototype));
        }
        types.records.insert(addr, record);
    }
}

fn tracepoints(image: &Image, types: &mut Types) {
    let Some(tracepoint) = types.composite("tracepoint") else { return };
    let mut data: Vec<(u64, &str)> = image.symbol_names.iter().filter(|(addr, _)| !image.is_code(**addr)).map(|(&addr, name)| (addr, name.as_str())).collect();
    data.sort_unstable();
    for (index, &(addr, name)) in data.iter().enumerate() {
        // `__tracepoint_ptr_<name>` is a word that leads to one.
        let has_room = data.get(index + 1).is_none_or(|next| next.0 - addr >= types.size(tracepoint));
        if name.starts_with("__tracepoint_") && has_room {
            types.globals.push(Global { addr, name: name.to_string(), kind: tracepoint });
        }
    }
    types.finish();
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use recore::image::{Format, Section};

    use super::*;
    use crate::types::{Base, Field, Function, Importer, Named, Prototype};

    const CODE: u64 = 0xffff_ffc0_8000_0000;
    const DATA: u64 = CODE + 0x1000;

    /// The C of the function `name` in a kernel with these functions, each with its code:
    /// `trace_event_raw_event_ping(void *__data, int order)`, which adds the flags of its file to
    /// `order` and puts the sum in the record it reserves, `trace_raw_output_ping(iter)` and
    /// `trace_raw_output_other(iter)`, which return a word of the record `iter` leads to,
    /// `__traceiter_ping()`, which returns the data of the first function of `__tracepoint_ping`,
    /// `canary()` and `__kvm_nvhe_canary()`, which read the second word `sp_el0` leads to, and
    /// `either(void *other, int order)`, which reads that of `other` or, where `order` is not 0,
    /// of `sp_el0`.
    fn decompiled(name: &str) -> String {
        const RET: u32 = 0xd65f_03c0;
        // `ldr x8, [x0, #8]; ldr w0, [x8, #8]` and `mrs x8, sp_el0; ldr x0, [x8, #8]`.
        const OUTPUT: &[u32] = &[0xf940_0408, 0xb940_0900, RET];
        const CANARY: &[u32] = &[0xd538_4108, 0xf940_0500, RET];
        // `mov x8, x0; cbz w1, 1f; mrs x8, sp_el0; 1: ldr x0, [x8, #8]`.
        const EITHER: &[u32] = &[0xaa00_03e8, 0x3400_0041, 0xd538_4108, 0xf940_0500, RET];
        // `stp x29, x30, [sp, #-32]!; str x19, [sp, #16]; ldr x8, [x0, #8]; add w19, w1, w8;
        // bl trace_event_buffer_reserve; str w19, [x0, #8]; ldr x19, [sp, #16];
        // ldp x29, x30, [sp], #32`.
        const FILL: &[u32] = &[0xa9be_7bfd, 0xf900_0bf3, 0xf940_0408, 0x0b08_0033, 0x97ff_fffb, 0xb900_0813, 0xf940_0bf3, 0xa8c2_7bfd, RET];
        // `adrp x8, DATA; ldr x8, [x8, #8]; ldr x0, [x8, #8]`.
        const ITERATE: &[u32] = &[0xb000_0008, 0xf940_0508, 0xf940_0500, RET];
        let bodies: [(&str, &[u32]); 8] = [
            ("trace_event_buffer_reserve", &[RET]),
            ("trace_event_raw_event_ping", FILL),
            ("trace_raw_output_ping", OUTPUT),
            ("trace_raw_output_other", OUTPUT),
            ("__traceiter_ping", ITERATE),
            ("canary", CANARY),
            ("__kvm_nvhe_canary", CANARY),
            ("either", EITHER),
        ];

        let mut types = Types::new(8);
        let word = types.add(Type::Base { base: Base::Uint, size: 8 });
        let int = types.add(Type::Base { base: Base::Int, size: 4 });
        let any = types.add(Type::Pointer(VOID));
        // A struct of two words, or of one and an `int`.
        let pair = |types: &mut Types, name: &str, first: (&str, TypeId), second: (&str, TypeId)| {
            let id = types.named(Named::Struct, name, 16).0;
            types.set_fields(id, [(first, 0), (second, 8)].map(|((name, kind), offset)| Field { name: name.into(), offset, kind, bits: None }).to_vec());
            id
        };
        let entry = types.named(Named::Struct, "trace_entry", 8).0;
        types.set_fields(entry, vec![Field { name: "type".into(), offset: 0, kind: int, bits: None }]);
        let to_entry = types.add(Type::Pointer(entry));
        pair(&mut types, "trace_event_raw_ping", ("ent", entry), ("order", int));
        pair(&mut types, "trace_event_file", ("list", word), ("flags", word));
        let iterator = pair(&mut types, "trace_iterator", ("tr", word), ("ent", to_entry));
        let hook = pair(&mut types, "tracepoint_func", ("func", any), ("data", any));
        let hooks = types.add(Type::Pointer(hook));
        pair(&mut types, "tracepoint", ("name", word), ("funcs", hooks));
        let info = types.named(Named::Struct, "thread_info", 8).0;
        types.set_fields(info, vec![Field { name: "flags".into(), offset: 0, kind: word, bits: None }]);
        pair(&mut types, "task_struct", ("thread_info", info), ("stack_canary", word));
        let to_iterator = types.add(Type::Pointer(iterator));

        let data: Vec<u8> = [0; 16].to_vec();
        let mut code = Vec::new();
        let mut names = HashMap::new();
        for (name, body) in bodies {
            let addr = CODE + code.len() as u64;
            let (returns, params) = match name {
                "trace_event_buffer_reserve" => (any, vec![("file".to_string(), any)]),
                _ if name.starts_with("trace_event_raw_event_") => (VOID, vec![("__data".to_string(), any), ("order".to_string(), int)]),
                _ if name.starts_with("trace_raw_output_") => (int, vec![("iter".to_string(), to_iterator)]),
                "either" => (word, vec![("other".to_string(), any), ("order".to_string(), int)]),
                _ => (word, Vec::new()),
            };
            let prototype = types.add(Type::Function(Prototype { returns, params, variadic: false, convention: None }));
            types.functions.push(Function { addr, name: name.into(), prototype });
            names.insert(name, addr);
            code.extend(body.iter().flat_map(|word| word.to_le_bytes()));
        }
        types.finish();

        let section = |name: &str, addr, data: &[u8], executable| Section { name: name.into(), addr, data: data.to_vec(), file_offset: None, executable, writable: !executable };
        let mut image = Image::bare("Image".into(), Format::Raw, Machine::Aarch64, CODE, vec![section(".text", CODE, &code, true), section(".data", DATA, &data, false)]);
        image.symbol_names.insert(DATA, "__tracepoint_ping".into());
        add(&image, &mut types);

        let sections = [crate::Section { addr: CODE, data: &code, readonly: true, code: true }, crate::Section { addr: DATA, data: &data, readonly: false, code: false }];
        let mut session = crate::Session::new(&crate::vendored_spec_dir().unwrap(), crate::Target::Aarch64, &sections).unwrap();
        for (name, addr) in &names {
            session.name_function(*addr, name).unwrap();
        }
        let mut importer = Importer::new(&types, HashMap::new());
        importer.globals(&mut session);
        importer.functions(&mut session, names.values().copied());
        session.decompile(names[name]).unwrap().c_text
    }

    fn shows(function: &str, expected: &str) {
        let c_text = decompiled(function);
        assert!(c_text.contains(expected), "{expected} is not in:\n{c_text}");
    }

    #[test]
    fn an_events_functions_name_the_members_of_its_record_and_its_file() {
        shows("trace_event_raw_event_ping", "(trace_event_file *__data,int4 order)");
        shows("trace_event_raw_event_ping", "__data->flags");
        shows("trace_event_raw_event_ping", "->order = ");
        shows("trace_raw_output_ping", "->order;");
        // No struct has the record of `other`.
        shows("trace_raw_output_other", "iter->ent + 8");
    }

    #[test]
    fn a_tracepoint_is_one() {
        shows("__traceiter_ping", "(__tracepoint_ping.funcs)->data");
    }

    #[test]
    fn sp_el0_holds_the_task_but_in_the_hypervisor() {
        shows("canary", "->stack_canary");
        assert!(!decompiled("__kvm_nvhe_canary").contains("stack_canary"));
        // Nor is a variable a task that is something else on another path.
        assert!(!decompiled("either").contains("stack_canary"), "{}", decompiled("either"));
    }
}
