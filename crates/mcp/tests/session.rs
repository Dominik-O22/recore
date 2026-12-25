//! The server as a client sees it: spawned, and spoken to over its stdin and stdout.

mod common;

use std::process::Command;
use std::time::Duration;

use common::{Client, SERVER, edits_dir};
use serde_json::{Value, json};

#[test]
fn speaks_the_protocol() {
    let mut client = Client::start();
    let reply = client.request("initialize", json!({ "protocolVersion": "2024-11-05", "capabilities": {} }));
    assert_eq!(reply["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(reply["result"]["serverInfo"]["name"], "recore-mcp");
    // A notification gets no reply: the next line answers the ping.
    client.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    assert_eq!(client.request("ping", json!({}))["result"], json!({}));

    let tools = client.request("tools/list", json!({}));
    let names: Vec<&str> = tools["result"]["tools"].as_array().unwrap().iter().map(|tool| tool["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        ["summary", "strings", "imports", "functions", "function", "xrefs", "decompile", "unnamed", "bytes", "classes", "addr", "disassemble", "pcode", "trace", "structs", "run", "symbols", "diff", "rename", "comment", "declare", "type"]
    );

    assert_eq!(client.request("resources/list", json!({}))["error"]["code"], -32601);
    assert_eq!(client.request("tools/call", json!({ "name": "nope" }))["error"]["code"], -32602);
    client.send("not json");
    assert_eq!(client.receive()["error"]["code"], -32700);
    assert_eq!(client.request("ping", json!({}))["result"], json!({}));
    client.send_bytes(b"\xff");
    assert_eq!(client.receive()["error"]["code"], -32700);
    assert_eq!(client.request("ping", json!({}))["result"], json!({}));
}

#[test]
fn answers_queries_and_reports_bad_input_as_tool_errors() {
    let mut client = Client::start();
    let summary = client.tool("summary", json!({})).unwrap();
    assert!(summary.contains("ELF, x86-64"), "{summary}");

    let entry = client.entry();
    let function = client.tool("function", json!({ "addr": entry })).unwrap();
    assert!(function.starts_with(&format!("function {entry}")), "{function}");
    // The same address without its prefix.
    assert_eq!(client.tool("function", json!({ "addr": entry.trim_start_matches("0x") })).unwrap(), function);
    assert!(client.tool("bytes", json!({ "addr": entry, "len": 16 })).unwrap().starts_with("16 bytes at"));
    let imports = client.tool("imports", json!({ "pattern": "MALLOC" })).unwrap();
    assert!(imports.lines().any(|line| line.starts_with("malloc ") && line.contains("called by: 0x")), "{imports}");

    assert!(client.tool("bytes", json!({ "addr": "0" })).unwrap_err().contains("has no bytes"));
    assert!(client.tool("xrefs", json!({ "addr": "main" })).unwrap_err().contains("not a hex address"));
    assert!(client.tool("xrefs", json!({})).unwrap_err().contains("needs either `addr` or `offset`"));
    assert!(client.tool("xrefs", json!({ "addr": entry, "offset": "8" })).unwrap_err().contains("takes `addr` or `offset`, not both"));
    let few = client.tool("imports", json!({ "limit": 1 })).unwrap();
    assert!(few.lines().count() == 2 && few.contains(" imports (1 of "), "{few}");
    let missing = client.request("tools/call", json!({ "name": "summary", "arguments": { "path": "/nonexistent/binary" } }));
    assert_eq!(missing["result"]["isError"], true);
    assert!(missing["result"]["content"][0]["text"].as_str().unwrap().contains("cannot read /nonexistent/binary"));
    // Only a regular file is read: a FIFO or a device could hang the server.
    assert!(client.tool("summary", json!({ "path": "/dev/null" })).unwrap_err().contains("/dev/null is not a regular file"));
}

/// Whatever a binary holds, an answer no option asked to be long is one an agent can read, and says
/// what it leaves out and how to get it.
#[test]
fn an_answer_stays_readable_and_tells_how_to_get_the_rest() {
    const READABLE: usize = 25_000;
    // The server's own binary: hundreds of classes, functions of tens of thousands of bytes.
    let mut client = Client::start();
    let goes_on = |line: &str| line.split("shown; `from` ").nth(1).map(|rest| rest.split(' ').next().unwrap().parse::<usize>().unwrap());
    for tool in ["strings", "imports", "functions", "unnamed", "classes", "symbols"] {
        // The parts, each from where the one before says it goes on, are the list as a whole has it.
        let mut parts = String::new();
        let mut from = 1;
        for part in 0..3 {
            let text = client.tool(tool, json!({ "from": from })).unwrap();
            assert!(text.len() < READABLE, "{tool}: {} characters\n{text}", text.len());
            let head = if tool == "functions" { 2 } else { 1 };
            parts.extend(text.split_inclusive('\n').skip(head));
            match goes_on(text.lines().next().unwrap()) {
                Some(next) => from = next,
                None => assert!(part > 0, "{tool}: {text}"),
            }
        }
        let whole = client.tool(tool, json!({ "limit": from - 1 })).unwrap();
        assert!(whole.ends_with(&parts), "{tool} to {from}");
        let past = client.tool(tool, json!({ "from": 10_000_000 })).unwrap();
        assert!(past.contains(" (none from 10000000 on, of ") && past.lines().count() <= 2, "{past}");
    }
    assert!(client.tool("strings", json!({ "limit": 0 })).unwrap_err().contains("`limit` is at least 1"));
    // The function that lists every rule of the decompiler, with thousands of calls and lines of C.
    let long = "ActionDatabase::universalAction";
    let function = client.tool("function", json!({ "name": long, "sites": true })).unwrap();
    // How many calls fit depends on how long the names are that this binary's compiler left.
    let calls = |text: &str| goes_on(text.lines().find(|line| line.starts_with("calls (")).unwrap());
    let from = calls(&function).unwrap();
    assert!(function.len() < READABLE && from > 1 && function.contains(&format!("\ncalls ({} of ", from - 1)), "{function}");
    let next = client.tool("function", json!({ "name": long, "sites": true, "from": from })).unwrap();
    let after = calls(&next).unwrap();
    assert!(after > from && next.contains(&format!("\ncalls ({from} to {} of ", after - 1)), "{next}");
    // Without `sites` a callee is one line, and the calls add up to as many.
    let grouped = client.tool("function", json!({ "name": long, "limit": 1_000_000 })).unwrap();
    let all = client.tool("function", json!({ "name": long, "limit": 1_000_000, "sites": true })).unwrap();
    let called = |text: &str| -> Vec<(String, usize)> {
        let lines = text.lines().skip_while(|line| !line.starts_with("calls")).skip(1).take_while(|line| line.starts_with("  "));
        lines.map(|line| line.trim_start().split_once(' ').unwrap().1).map(|callee| match callee.strip_suffix(" times").and_then(|callee| callee.rsplit_once(", ")) {
            Some((callee, times)) => (callee.to_string(), times.parse().unwrap()),
            None => (callee.to_string(), 1),
        }).collect()
    };
    let mut expected: Vec<(String, usize)> = Vec::new();
    for (callee, _) in called(&all) {
        match expected.iter_mut().find(|(seen, _)| *seen == callee) {
            Some((_, count)) => *count += 1,
            None => expected.push((callee, 1)),
        }
    }
    assert!(expected.iter().any(|&(_, count)| count > 1));
    assert_eq!(called(&grouped), expected);
    assert!(grouped.contains(&format!("\ncalls, {} in all, `sites` lists each:\n", called(&all).len())), "{grouped}");
    for pcode in [false, true] {
        let listing = client.tool("disassemble", json!({ "function": long, "pcode": pcode })).unwrap();
        assert!(listing.len() < READABLE && listing.lines().last().unwrap().contains(" shown; continue with addr 0x"), "{listing}");
    }
    let pcode = client.tool("pcode", json!({ "function": long, "timeout": 120.0 })).unwrap();
    let next = client.tool("pcode", json!({ "function": long, "timeout": 120.0, "from": goes_on(pcode.lines().last().unwrap()).unwrap(), "limit": 1 })).unwrap();
    let after = client.tool("pcode", json!({ "function": long, "timeout": 120.0, "limit": 1_000_000 })).unwrap();
    let operations = |text: &str| text.lines().filter(|line| line.starts_with("  ")).map(String::from).collect::<Vec<_>>();
    assert_eq!(operations(&next), [operations(&after)[operations(&pcode).len()].clone()]);
    assert!(pcode.len() < READABLE);

    // The C in parts, the second from where the first says it goes on, is the C as a whole has it.
    let mut c_lines = |arguments: Value| -> Vec<String> {
        let text = client.tool("decompile", arguments).unwrap();
        text.lines().skip(1).map(String::from).collect()
    };
    let whole = c_lines(json!({ "functions": [long], "limit": 1_000_000, "timeout": 120.0 }));
    assert!(whole.iter().map(String::len).sum::<usize>() > 2 * READABLE);
    let (mut parts, mut from) = (Vec::new(), 1);
    for _ in 0..2 {
        let part = c_lines(json!({ "functions": [long], "from": from, "timeout": 120.0 }));
        assert!(part.iter().map(|line| line.len() + 1).sum::<usize>() < READABLE);
        let more = part.iter().position(|line| line.starts_with("  ... (")).unwrap();
        from = part[more].split("`from` ").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
        parts.extend_from_slice(&part[..more]);
    }
    assert_eq!(parts, whole[..from - 1]);
}

/// One long function among several leaves room for the others.
#[test]
fn several_functions_share_an_answer() {
    let mut client = Client::start();
    let long = "ActionDatabase::universalAction";
    let entry = client.entry();
    let text = client.tool("decompile", json!({ "functions": [long, entry], "timeout": 120.0 })).unwrap();
    assert!(text.len() < 25_000 && text.contains(" goes on)\n"), "{text}");
    let (functions, hint) = text.trim_end().rsplit_once("\n// ").unwrap();
    assert!(functions.rsplit("\n// ").next().unwrap().starts_with(&entry), "{text}");
    assert!(hint.starts_with("`around` with an address in a long function"), "{text}");
    let short = client.tool("decompile", json!({ "functions": [entry] })).unwrap();
    assert!(!short.contains("`around`"), "{short}");
    let listed = client.tool("functions", json!({ "sort": "size", "limit": 2_000 })).unwrap();
    let many: Vec<&str> = listed.lines().rev().take(60).map(|line| line.split(' ').next().unwrap()).collect();
    let text = client.tool("decompile", json!({ "functions": many, "timeout": 120.0 })).unwrap();
    // Names of nothing are counted, and cost the functions among them no room.
    let mut names: Vec<String> = (0..1_500).map(|index| format!("no_such_function_{index}")).collect();
    names.push(entry.clone());
    names.push(long.to_string());
    let mistaken = client.tool("decompile", json!({ "functions": names, "timeout": 120.0 })).unwrap();
    assert!((20_000..25_000).contains(&mistaken.len()) && mistaken.contains(&format!("\n// {entry}")) && mistaken.contains("\n// 1495 more of the 1502 asked for are no function either: no_such_function_5 "), "{mistaken}");
    assert!(text.len() < 25_000 && text.trim_end().lines().last().unwrap().contains(" of the 60 functions are left out, for the answer is full. Ask for them again: 0x"), "{text}");
}

/// Every tool that takes a `function` takes the same one for the same text: a name, a part of one,
/// the entry or any address inside.
#[test]
fn a_function_is_the_same_one_in_every_tool() {
    let data = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data");
    let (path, later) = (format!("{data}/chain.elf"), format!("{data}/lines.elf"));
    let mut client = Client::start();
    client.tool("rename", json!({ "path": path, "function": "0x401032", "name": "tripled_sum" })).unwrap();
    let label = "0x401030(tripled_sum)";
    let tools = client.request("tools/list", json!({}))["result"]["tools"].clone();
    let taking = tools.as_array().unwrap().iter().filter(|tool| !tool["inputSchema"]["properties"]["function"].is_null()).map(|tool| tool["name"].as_str().unwrap());
    for tool in taking {
        for text in ["tripled_sum", "tripled", "0x401030", "401032", "0x401036"] {
            let mut arguments = json!({ "path": path, "function": text });
            // What else the tool needs, and the start of the line that tells the function it took.
            let (more, line) = match tool {
                "function" | "disassemble" | "pcode" => (json!({}), format!("function {label}: ")),
                "decompile" => (json!({}), format!("// {label} (")),
                "structs" => (json!({}), format!("{label}: ")),
                "trace" => (json!({ "returns": true }), format!("where the value {label} returns")),
                "run" => (json!({ "args": [1] }), format!("{label} returned ")),
                "xrefs" => (json!({}), format!("0x401030: function {label}")),
                "rename" => (json!({ "var": "param_1", "name": "param_1" }), format!("param_1 in {label} is now")),
                // The other program holds no such function, which the error says of the one found.
                "diff" => (json!({ "to": later }), format!("{label} has no counterpart")),
                _ => panic!("`{tool}` takes a `function` and is not tested here"),
            };
            arguments.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            let answer = client.tool(tool, arguments).unwrap_or_else(|error| error);
            assert!(answer.lines().any(|told| told.starts_with(&line)), "{tool} {text}: {answer}");
        }
    }
    // `run` starts inside the function only where asked to.
    let run = |client: &mut Client, given: Value| client.tool("run", given).unwrap();
    assert!(run(&mut client, json!({ "path": path, "function": "0x401035" })).starts_with(&format!("0x401035 is inside {label}, which ran from its entry; `addr` starts")));
    assert!(run(&mut client, json!({ "path": path, "addr": "0x401035", "steps": 1 })).starts_with("0x401035 did not return in 1 instructions"));
    // The names this argument had before still work.
    let function = client.tool("function", json!({ "path": path, "name": "tripled_sum" })).unwrap();
    assert_eq!(client.tool("function", json!({ "path": path, "addr": "0x401030" })).unwrap(), function);
    assert!(client.tool("decompile", json!({ "path": path, "functions": ["0x401032"] })).unwrap().starts_with(&format!("// {label} (")));
}

#[test]
fn decompiling_survives_a_dead_child() {
    let mut client = Client::start();
    let entry = client.entry();
    let decompile = |client: &mut Client, timeout: f64| client.tool("decompile", json!({ "functions": [entry], "timeout": timeout }));
    let c_text = decompile(&mut client, 60.0).unwrap();
    assert!(c_text.contains('{'), "{c_text}");

    // The child dies between requests, as after a fault or the kernel reclaiming memory.
    let server = client.child.id().to_string();
    assert!(Command::new("pkill").args(["-KILL", "-P", &server]).status().unwrap().success());
    std::thread::sleep(Duration::from_millis(200));
    assert!(decompile(&mut client, 60.0).unwrap().contains('{'));
}

#[test]
fn a_timeout_of_nothing_is_refused_and_costs_no_decompiler() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/chain.elf");
    let mut client = Client::start();
    client.tool("decompile", json!({ "path": path, "functions": ["0x401000"] })).unwrap();
    let server = client.child.id().to_string();
    let decompiler = || String::from_utf8(Command::new("pgrep").args(["-P", &server]).output().unwrap().stdout).unwrap();
    let before = decompiler();
    assert!(!before.is_empty());
    for (tool, given) in [("decompile", json!({ "functions": ["0x401000"] })), ("pcode", json!({ "function": "0x401000" })), ("trace", json!({ "function": "0x401000", "returns": true })), ("structs", json!({ "function": "0x401000" })), ("run", json!({ "function": "0x401000" }))] {
        for seconds in [0.0, -1.0, -1e308] {
            let mut given = given.clone();
            given["path"] = json!(path);
            given["timeout"] = json!(seconds);
            assert_eq!(client.tool(tool, given).unwrap_err(), format!("`timeout` is a number of seconds above 0, not {seconds:?}"), "{tool}");
        }
    }
    client.tool("decompile", json!({ "path": path, "functions": ["0x401000"], "timeout": 1e308 })).unwrap();
    assert_eq!(decompiler(), before);
}

/// The next part of a long function comes from the C already there, which an edit makes stale.
#[test]
fn the_next_part_of_a_function_costs_no_decompilation() {
    let mut client = Client::start();
    let part = |client: &mut Client, more: Value| {
        let mut arguments = json!({ "path": ORACLE_ELF, "functions": ["0x1254"] });
        arguments.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        client.tool("decompile", arguments)
    };
    let server = client.child.id().to_string();
    let decompiler = || String::from_utf8(Command::new("pgrep").args(["-P", &server]).output().unwrap().stdout).unwrap();
    let wholes = [false, true].map(|addresses| part(&mut client, json!({ "addresses": addresses })).unwrap());
    let first = decompiler();
    // Without its decompiler the server would start another to decompile again.
    assert!(Command::new("kill").arg(first.trim()).status().unwrap().success());
    for (addresses, whole) in [false, true].into_iter().zip(&wholes) {
        let second = part(&mut client, json!({ "addresses": addresses, "from": 2, "limit": 1 })).unwrap();
        assert_eq!(second.lines().nth(1), whole.lines().nth(2), "{second}\n{whole}");
    }
    assert!(decompiler().lines().all(|child| child == first.trim()));
    // The same for the operations, in the worker a first part starts again.
    let operations = |client: &mut Client, from: usize| {
        let text = client.tool("pcode", json!({ "path": ORACLE_ELF, "function": "0x1254", "from": from, "limit": 3 })).unwrap();
        text.lines().filter(|line| line.starts_with("  ")).map(String::from).collect::<Vec<_>>()
    };
    let start = operations(&mut client, 1);
    let first = decompiler();
    assert!(Command::new("kill").args(first.split_whitespace()).status().unwrap().success());
    assert_eq!(operations(&mut client, 2)[..2], start[1..]);
    assert!(decompiler().lines().all(|child| first.contains(child)));
    client.tool("rename", json!({ "path": ORACLE_ELF, "addr": "0x1254", "name": "turned" })).unwrap();
    assert!(part(&mut client, json!({})).unwrap().contains(" turned("));
}

/// A request that runs out of time answers with what it has, says what is missing, and leaves
/// nothing behind that changes a later answer.
#[test]
fn a_request_out_of_time_says_what_is_missing() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/chain.elf");
    let top = "0x401030";
    let decompile = |client: &mut Client, more: Value| {
        let mut arguments = json!({ "path": path, "functions": ["0x401000", top, top] });
        arguments.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let text = client.tool("decompile", arguments).unwrap();
        // How long each function took differs from call to call.
        text.lines().map(|line| if line.starts_with("// 0x") { line.split(" (").next().unwrap() } else { line }).collect::<Vec<_>>().join("\n")
    };
    let mut client = Client::start();
    let alone = decompile(&mut client, json!({ "functions": [top], "deadline": 1e-9 }));
    assert!(alone.starts_with(&format!("// {top}\n// the request ran out of time before 3 of the functions its calls lead to")), "{alone}");
    // Its later parts are of that same text, and say so too.
    let part = decompile(&mut client, json!({ "functions": [top], "from": 6 }));
    let (note, rest) = part.split_once("\n").unwrap().1.split_once("\n").unwrap();
    assert!(note.starts_with("// the request ran out of time before 3 of"), "{part}");
    assert_eq!(rest.split("\n  ... (").next().unwrap(), alone.lines().skip(2 + 5).collect::<Vec<_>>().join("\n").trim_end(), "{part}\n{alone}");
    // The small one comes first, though the large one was asked for first.
    let cut = decompile(&mut client, json!({ "deadline": 1e-9 }));
    assert!(cut.starts_with(&format!("// {top}\n")) && cut.contains("return"), "{cut}");
    assert!(cut.ends_with(&format!("// 2 of the 3 functions are left out, for the request ran out of time. Ask for them again: 0x401000 {top}")), "{cut}");
    // With the time for all, they are in the order asked for.
    assert!(decompile(&mut client, json!({})).starts_with("// 0x401000\n"));
    assert_eq!(decompile(&mut client, json!({})), decompile(&mut Client::start(), json!({})));
}

#[test]
fn edits_reach_every_view_and_outlive_the_server() {
    let edits = edits_dir();
    let mut client = Client::start_in(&edits);
    let entry = client.entry();
    client.tool("rename", json!({ "addr": entry, "name": "program_start" })).unwrap();
    client.tool("comment", json!({ "addr": entry, "text": "where the loader hands over" })).unwrap();
    client.tool("declare", json!({ "code": "struct Pair { int4 left; int8 right; };" })).unwrap();
    assert!(client.tool("declare", json!({ "code": "struct Bad { nosuchtype x; };" })).unwrap_err().contains("does not take this declaration"));

    let listing = client.tool("disassemble", json!({ "function": "program_start", "count": 4 })).unwrap();
    assert!(listing.starts_with(&format!("function {entry}(program_start):")), "{listing}");
    assert!(listing.contains("// where the loader hands over"), "{listing}");
    let c_text = client.tool("decompile", json!({ "functions": ["program_start"], "timeout": 60.0 })).unwrap();
    assert!(c_text.contains("program_start("), "{c_text}");
    assert_eq!(client.tool("type", json!({ "name": "Pair" })).unwrap(), "struct Pair, 16 bytes, alignment 8\n  +0x0 int4 left (4 bytes)\n  +0x8 int8 right (8 bytes)\n");

    // A new server finds the edits; one that keeps its edits elsewhere does not.
    drop(client);
    let function = Client::start_in(&edits).tool("function", json!({ "name": "program_start" })).unwrap();
    assert!(function.starts_with(&format!("function {entry}(program_start):")), "{function}");
    assert!(Client::start().tool("function", json!({ "name": "program_start" })).unwrap_err().contains("no function is named"));
}

#[test]
fn a_saved_edit_the_decompiler_refuses_costs_only_itself() {
    let edits = edits_dir();
    let mut client = Client::start_in(&edits);
    let entry = client.entry();
    assert!(client.tool("comment", json!({ "addr": entry, "text": "a\u{0}b" })).unwrap_err().contains("NUL"));
    // An edits file saved before the tool refused one, or written by hand.
    client.tool("comment", json!({ "addr": entry, "text": "placeholder" })).unwrap();
    drop(client);
    let file = std::fs::read_dir(&edits).unwrap().next().unwrap().unwrap().path();
    std::fs::write(&file, std::fs::read_to_string(&file).unwrap().replace("placeholder", "a\\u0000b")).unwrap();

    let c_text = Client::start_in(&edits).tool("decompile", json!({ "functions": [entry], "timeout": 60.0 })).unwrap();
    assert!(c_text.contains('{'), "{c_text}");
}

#[test]
fn a_declared_prototype_wins_over_the_one_a_kcfi_hash_names() {
    // A kernel module whose `kernel_probe` has the hash of `int (struct platform_device *)`.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../core/tests/fixtures/module-arm64.o");
    let mut client = Client::start_in(&edits_dir());
    let decompile = |client: &mut Client| client.tool("decompile", json!({ "path": path, "functions": ["kernel_probe"], "timeout": 60.0 })).unwrap();
    let c_text = decompile(&mut client);
    assert!(c_text.contains("int4 kernel_probe(platform_device *param_1)\n"), "{c_text}");
    client.tool("declare", json!({ "path": path, "code": "extern int8 kernel_probe(void *device);" })).unwrap();
    let c_text = decompile(&mut client);
    assert!(c_text.contains("int8 kernel_probe(void *device)\n"), "{c_text}");
}

#[test]
fn a_declaration_under_a_functions_automatic_name_wins_over_its_hash() {
    // `module-arm64.o` without `kernel_probe`'s symbol, so the function goes by its address.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/module-unnamed.o");
    let mut client = Client::start_in(&edits_dir());
    let decompile = |client: &mut Client| client.tool("decompile", json!({ "path": path, "functions": ["0xffff800000000258"], "timeout": 60.0 })).unwrap();
    assert!(decompile(&mut client).contains("int4 func_0xffff800000000258(platform_device *param_1)\n"));
    client.tool("declare", json!({ "path": path, "code": "extern int8 func_0xffff800000000258(void *device);" })).unwrap();
    let c_text = decompile(&mut client);
    assert!(c_text.contains("int8 func_0xffff800000000258(void *device)\n"), "{c_text}");
}

#[test]
fn a_variable_keeps_the_name_it_is_given() {
    // `total` of the decompiler's fixture: a loop over a list that sums into one temporary.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/types.elf");
    let edits = edits_dir();
    let mut client = Client::start_in(&edits);
    let renamed = client.tool("rename", json!({ "path": path, "names": [{ "addr": "0x401000", "var": "iVar1", "name": "sum" }, { "addr": "0x401000", "var": "list", "name": "item" }] })).unwrap();
    assert!(renamed.starts_with("iVar1 in 0x401000(total) is now sum\nlist in 0x401000(total) is now item\n"), "{renamed}");
    assert!(client.tool("rename", json!({ "path": path, "addr": "0x401000", "var": "scale", "name": "sum" })).unwrap_err().contains("already has a variable `sum`"));
    assert!(client.tool("rename", json!({ "path": path, "addr": "0x401000", "var": "iVar1", "name": "x" })).unwrap_err().contains("it has sum, scale, item"));

    drop(client);
    let c_text = Client::start_in(&edits).tool("decompile", json!({ "path": path, "functions": ["0x401000"] })).unwrap();
    assert!(c_text.contains("int4 total(node *item,int4 scale)"), "{c_text}");
    assert!(c_text.contains("sum = sum + scale * item->value;"), "{c_text}");
}

#[test]
fn edits_made_while_the_decompiler_runs_read_as_in_a_new_server() {
    // `start` of the decompiler's fixture calls `draw` and `total`, which it decompiles first.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/types.elf");
    let edits = edits_dir();
    let decompile = |client: &mut Client| {
        let c_text = client.tool("decompile", json!({ "path": path, "functions": ["0x40104c", "0x401000"] })).unwrap();
        // Without the times, which the header of each function gives.
        c_text.lines().filter(|line| !line.starts_with("// 0x")).collect::<Vec<_>>().join("\n")
    };
    let mut client = Client::start_in(&edits);
    decompile(&mut client);
    client.tool("rename", json!({ "path": path, "addr": "0x401000", "name": "sum_list" })).unwrap();
    client.tool("rename", json!({ "path": path, "addr": "0x401000", "var": "iVar1", "name": "sum" })).unwrap();
    client.tool("comment", json!({ "path": path, "addr": "0x401000", "text": "walks the list once" })).unwrap();
    let live = decompile(&mut client);
    assert!(live.contains("  sum_list(head,2);"), "{live}");
    assert!(live.contains("int4 sum_list(node *list,int4 scale)"), "{live}");
    assert!(live.contains("sum = sum + scale * list->value;"), "{live}");
    assert!(live.contains("walks the list once"), "{live}");

    drop(client);
    assert_eq!(live, decompile(&mut Client::start_in(&edits)));
}

#[test]
fn a_patch_shows_as_the_functions_it_touched() {
    // Two builds of the decompiler's fixture: the later one has a check in `total`, which
    // calls a new function, and is stripped, so no name pairs the two.
    let data = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data");
    let mut client = Client::start();
    let diff = client.tool("diff", json!({ "path": format!("{data}/types.elf"), "to": format!("{data}/types-patched.elf") })).unwrap();
    assert!(diff.starts_with("3 functions before, 4 after: 2 the same, 1 changed, 0 removed, 1 added\n"), "{diff}");
    // The changed function with what it now calls and the lines its C gained, then the new one.
    assert!(diff.contains("\n0x401000(total) 39 -> 0x40100b 47  (called from the same place)\n    now calls 0x401000\n"), "{diff}");
    assert!(diff.contains("\n    + if (100 < param_2) {\n"), "{diff}");
    assert!(diff.ends_with("\nremoved: none\n\nadded\n0x401000 11\n"), "{diff}");
    // The one function, line by line: the check is new, and the loop it guards is not. The
    // earlier build has debug information and the later has none, so the loop's body reads
    // differently in each.
    let lines = client.tool("diff", json!({ "path": format!("{data}/types.elf"), "to": format!("{data}/types-patched.elf"), "function": "0x401000" })).unwrap();
    assert!(lines.starts_with("0x401000(total) -> 0x40100b\n"), "{lines}");
    assert!(lines.contains("\n+   if (100 < param_2) {\n"), "{lines}");
    assert!(lines.contains("\n    do {\n"), "{lines}");
}

#[test]
fn a_function_changed_in_numbers_only_shows_the_numbers() {
    // The same function in two builds, with its assertion on line 1001 of the source in one
    // and on line 1009 in the other.
    let data = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data");
    let diff = Client::start().tool("diff", json!({ "path": format!("{data}/lines.elf"), "to": format!("{data}/lines-moved.elf") })).unwrap();
    assert!(diff.contains("\n0x1160 -> 0x1160  (the only two with these instructions and texts)  0x3e9 -> 0x3f1\n\n"), "{diff}");
    // With another text for the assertion too, that comes under the numbers.
    let mut reworded = std::fs::read(format!("{data}/lines-moved.elf")).unwrap();
    let at = reworded.windows(9).position(|text| text == b"value > 0").unwrap();
    reworded[at + 8] = b'1';
    let path = edits_dir().with_extension("elf");
    std::fs::write(&path, reworded).unwrap();
    let diff = Client::start().tool("diff", json!({ "path": format!("{data}/lines.elf"), "to": path })).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(diff.contains("\n0x1160 -> 0x1160  (called from the same place)  0x3e9 -> 0x3f1\n    no longer uses \"value > 0\"\n    now uses \"value > 1\"\n\n"), "{diff}");
}

#[test]
fn a_function_that_switches_to_a_variable_of_the_same_name_is_a_change() {
    // Two static variables are called `count`, and the C of `next` reads the same with either.
    let data = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
    let mut client = Client::start();
    let mut diff = |to: &str, function: Option<&str>| client.tool("diff", json!({ "path": format!("{data}/alike.elf"), "to": format!("{data}/{to}"), "function": function })).unwrap();
    let switched = diff("alike-switched.elf", None);
    assert!(switched.starts_with("4 functions before, 4 after: 3 the same, 1 changed, 0 removed, 0 added\n"), "{switched}");
    let line = "now uses another count: 0x403034, where it used 0x403030 (after: 0x403030)";
    assert!(switched.contains(&format!("(same name)\n    {line}\n\n")), "{switched}");
    let next = diff("alike-switched.elf", Some("next"));
    assert!(next.contains(&format!("\n{line}\nthe C is the same line for line, and so is its code but for that\n")), "{next}");
    // Both variables change places, and each function still uses its own.
    let moved = diff("alike-moved.elf", None);
    assert!(moved.starts_with("4 functions before, 4 after: 4 the same, 0 changed, 0 removed, 0 added\n"), "{moved}");
}

#[test]
fn a_line_of_c_is_found_by_the_address_of_its_instruction() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/types.elf");
    let mut client = Client::start();
    let c_text = client.tool("decompile", json!({ "path": path, "functions": ["0x401000"], "addresses": true })).unwrap();
    assert!(c_text.contains("\n401017|     list = list->next;\n"), "{c_text}");
    assert!(c_text.contains("\n      | {\n"), "{c_text}");
    // An address alone names its function, and the lines without one are left as they were.
    let near = client.tool("decompile", json!({ "path": path, "around": "0x401017" })).unwrap();
    assert!(near.contains("\n401017|     list = list->next;\n"), "{near}");
    let plain = client.tool("decompile", json!({ "path": path, "functions": ["0x401000"] })).unwrap();
    assert!(plain.contains("\n    list = list->next;\n"), "{plain}");
}

#[test]
fn a_literal_pool_word_leads_to_the_code_that_loads_it() {
    // The stack pointer and the reset handler, 8: LDR R0, =0x20000000; LDR R1, =0x18;
    // STR R1, [R0]; BX LR; then the pool at 0x10 and 0x14, and the text at 0x18.
    let code = b"\x00\x10\x00\x20\x09\x00\x00\x00\x01\x48\x02\x49\x01\x60\x70\x47\x00\x00\x00\x20\x18\x00\x00\x00Host\0\0\0\0";
    let dir = edits_dir();
    let path = cortex_m(&dir, code);
    let mut client = Client::start_in(&dir.join("edits"));
    let near = client.tool("decompile", json!({ "path": path, "around": "0x14" })).unwrap();
    assert!(near.starts_with("// 0x14: a literal pool word, not code, holding 0x18 (string \"Host\"), loaded at 0xa in 0x8\n// 0x8 ("), "{near}");
    assert!(near.contains("0x18;\n"), "{near}");
    let users = client.tool("xrefs", json!({ "path": path, "addr": "0x14" })).unwrap();
    assert!(users.ends_with("1 references\n0xa in 0x8 loads it\n"), "{users}");
    drop(client);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A layout file in `dir` for `code`, a Cortex-M image loaded at 0.
fn cortex_m(dir: &std::path::Path, code: &[u8]) -> std::path::PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("code.bin"), code).unwrap();
    let path = dir.join("image.toml");
    std::fs::write(&path, format!("machine = \"cortex-m\"\n[[region]]\nfile = \"code.bin\"\noffset = 0\nlength = {}\naddress = 0\nexecutable = true\n", code.len())).unwrap();
    path
}

/// The stack pointer and the reset handler, 8: CMP R0, #5; BHI 0x22; TBB [PC, R0]; its table at
/// 0x10, for the cases 0 to 5; then at 0x16, 0x1a and 0x1e MOVS R0, #1, #2 and #3, each with
/// BX LR, and at 0x22, the default and the cases 1 and 4, MOVS R0, #0; BX LR.
#[rustfmt::skip]
const SWITCH: [u8; 0x26] = [
    0x00, 0x10, 0x00, 0x20, 0x09, 0x00, 0x00, 0x00, 0x05, 0x28, 0x0a, 0xd8, 0xdf, 0xe8, 0x00, 0xf0,
    0x03, 0x09, 0x05, 0x05, 0x09, 0x07,
    0x01, 0x20, 0x70, 0x47, 0x02, 0x20, 0x70, 0x47, 0x03, 0x20, 0x70, 0x47, 0x00, 0x20, 0x70, 0x47,
];

#[test]
fn an_entry_of_a_switch_table_leads_to_its_switch() {
    let dir = edits_dir();
    let path = cortex_m(&dir, &SWITCH);
    let mut client = Client::start_in(&dir.join("edits"));
    let near = client.tool("decompile", json!({ "path": path, "around": "0x11" })).unwrap();
    assert!(near.starts_with("// 0x11: entry 1, from 0, of the jump table at 0x10, not code, which leads to 0x22, read by the jump at 0xc in 0x8\n// 0x8 ("), "{near}");
    assert!(near.contains("switch("), "{near}");
    drop(client);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_switch_lists_its_targets_by_index() {
    let dir = edits_dir();
    let path = cortex_m(&dir, &SWITCH);
    let mut client = Client::start_in(&dir.join("edits"));
    let listing = client.tool("disassemble", json!({ "path": path, "function": "0x8" })).unwrap();
    assert!(listing.contains("; switch by index 0: 0x16, 2-3: 0x1a, 5: 0x1e, others up to 5: 0x22, table at 0x10\n"), "{listing}");
    drop(client);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_literal_pool_word_of_position_independent_code_is_no_address() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/pool-arm.so");
    let mut client = Client::start();
    let offset = client.tool("addr", json!({ "path": path, "addr": "0x101c4" })).unwrap();
    assert!(offset.contains("holding 0x20080 (an offset or a number, not an address in this file), loaded at 0x10198 in 0x10198(greet)"), "{offset}");
    // Of the four loads of the next word, the description names three.
    let number = client.tool("xrefs", json!({ "path": path, "addr": "0x101c8" })).unwrap();
    assert!(number.contains("0x101a8 in 0x10198(greet), and 1 more\n4 references\n"), "{number}");
}

#[test]
fn a_format_says_what_a_call_passes() {
    // `report` of the fixture loads a value and looks at it before passing it on with a format,
    // which the decompiler by itself takes for a value the call does not pass.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/format.elf");
    let c_text = Client::start().tool("decompile", json!({ "path": path, "functions": ["0x1220"] })).unwrap();
    assert!(c_text.contains("func_0x00001180(param_1,\"built from commit: %s\\n\",(char *)*param_2);"), "{c_text}");
    assert!(c_text.contains("func_0x00001180(param_1,\"no commit\\n\");"), "{c_text}");
}

#[test]
fn a_pointer_in_a_table_is_paired_with_the_name_of_its_own_record() {
    // A list of functions with a number between a function and its documentation, and a list
    // of pairs that close with their name.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/tables.elf");
    let mut client = Client::start();
    let doc = client.tool("xrefs", json!({ "path": path, "addr": "0x2070" })).unwrap();
    assert!(doc.contains("\n0x3d98 in .data.rel.ro holds a pointer to it, paired with the name \"negate\"\n"), "{doc}");
    let function = client.tool("function", json!({ "path": path, "addr": "0x11d0" })).unwrap();
    assert!(function.contains("listed as \"negate\" in the table at 0x3d88"), "{function}");
    let first = client.tool("xrefs", json!({ "path": path, "addr": "0x2068" })).unwrap();
    assert!(first.contains("\n0x3d20 in .data.rel.ro holds a pointer to it, paired with the name \"ValueError\"\n"), "{first}");
}

#[test]
fn a_named_struct_reaches_a_caller_and_outlives_the_server() {
    // The decompiler's struct fixture: `touch` (0x401000) reads a struct and one it points to,
    // `relay` (0x40107b) hands its parameter to `touch`, and `late` (0x401089) reads 4 bytes
    // inside the 8 that `touch` writes at 0x18.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/structs.elf");
    let edits = edits_dir();
    let decompile = |client: &mut Client| {
        let c_text = client.tool("decompile", json!({ "path": path, "functions": ["0x401000", "0x40107b"] })).unwrap();
        c_text.lines().filter(|line| !line.starts_with("// 0x")).collect::<Vec<_>>().join("\n")
    };
    let mut client = Client::start_in(&edits);
    assert!(decompile(&mut client).contains("(S_401000_RDI *param_1,int4 param_2)"));
    let renamed = client.tool("rename", json!({ "path": path, "addr": "S_401000_RDI", "name": "Connection" })).unwrap();
    assert_eq!(renamed, "S_401000_RDI is now Connection, the struct 0x401000 is passed in RDI; kept with it under the names they have: S_401000_RDI_8\nsaved; later answers use the new names\n");
    client.tool("rename", json!({ "path": path, "addr": "Connection.field_0x8", "name": "session" })).unwrap();
    let live = decompile(&mut client);
    assert!(live.contains("func_0x00401000(Connection *param_1,int4 param_2)"), "{live}");
    assert!(live.contains("param_1->session->field_0x4 = param_2;"), "{live}");
    assert!(live.contains("func_0x0040107b(Connection *param_1)"), "{live}");
    let layout = client.tool("type", json!({ "path": path, "name": "Connection" })).unwrap();
    assert!(layout.contains("+0x8 S_401000_RDI_8 * session (8 bytes)") && layout.ends_with("0x401000 is passed it in RDI\n"), "{layout}");

    let refused = client.tool("rename", json!({ "path": path, "addr": "S_401089_RDI", "name": "Connection" })).unwrap_err();
    assert_eq!(refused, "cannot join Connection: S_401089_RDI has 4 bytes at +0x1c, across Connection.field_0x18 (+0x18, 8 bytes)");
    let structs = client.tool("structs", json!({ "path": path, "function": "0x401089", "refused": true })).unwrap();
    assert_eq!(structs, "0x401089: 1 pointer with a struct, 0 read through without one\nRDI: S_401089_RDI, 2 accesses, +0x4 to +0x20\n");

    // Holders go by address and slot, so naming the function and its parameter leaves them be.
    client.tool("rename", json!({ "path": path, "names": [{ "addr": "0x401000", "name": "touch" }, { "addr": "0x401000", "var": "param_1", "name": "conn" }] })).unwrap();
    let live = decompile(&mut client);
    assert!(live.contains("touch(Connection *conn,int4 param_2)"), "{live}");
    assert!(live.contains("conn->session->field_0x4 = param_2;"), "{live}");

    drop(client);
    assert_eq!(live, decompile(&mut Client::start_in(&edits)));
}

#[test]
fn data_is_told_by_what_its_pointers_reach() {
    // The fixture's first method record: its name, its function, a number and its documentation. It
    // opens a table of four records of four slots, the last of them empty.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/tables.elf");
    let record = Client::start().tool("addr", json!({ "path": path, "addr": "0x3d60" })).unwrap();
    assert_eq!(record, "address 0x3d60, file offset 0x2d60, in .data.rel.ro: .data.rel.ro holding {\"twice\", function 0x11b0, 0x8, \"Return the value doubled.\", ...}\na table of 16 slots to the end of .data.rel.ro, at 0x3de0: 3 with a function, 6 with another pointer; `xrefs` lists them\n");
}

#[test]
fn a_table_of_pointers_is_told_to_its_end() {
    // The fixture's first table: empty slots in the middle, slots the kernel fills, a field the
    // code reads on its own, and another table right behind its last slot.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ops.o");
    let table = json!({ "path": path, "addr": "0xffffffffc0000048" });
    let mut client = Client::start();
    let told = client.tool("addr", table.clone()).unwrap();
    assert!(told.ends_with(", ...}\na table of 47 slots to the next name, reference or string, at 0xffffffffc00001c0: 2 with a function, 3 with an import; `xrefs` lists them\n"), "{told}");
    let listed = client.tool("xrefs", table.clone()).unwrap();
    let slots = "it holds 47 slots to the next name, reference or string, at 0xffffffffc00001c0: 2 with a function, 3 with an import
  0xffffffffc0000048 +0x0 -> import owner
  0xffffffffc0000050 +0x8 -> 0xffffffffc000002c function 0xffffffffc000002c
  0xffffffffc0000058 +0x10 -> import seq_read
  0xffffffffc0000060 +0x18 -> import seq_release
  0xffffffffc0000068 +0x20 to +0x58: 8 slots empty
  0xffffffffc00000a8 +0x60 -> 0xffffffffc0000030 function 0xffffffffc0000030
  0xffffffffc00000b0 +0x68 0x6, not a pointer
  0xffffffffc00000b8 +0x70 to +0x170: 33 slots empty
";
    assert!(listed.ends_with(slots), "{listed}");
    let mut part = table.clone();
    part["limit"] = json!(4);
    let part = client.tool("xrefs", part).unwrap();
    assert!(part.ends_with("+0x18 -> import seq_release\n  ... the table goes on; `xrefs` of 0xffffffffc0000068 reads on\n"), "{part}");
    // An address inside a table is told by its slot, not as a table of the slots after it.
    let inside = client.tool("addr", json!({ "path": path, "addr": "0xffffffffc00000a8" })).unwrap();
    assert!(inside.ends_with("\nslot 12 (+0x60) of the table at 0xffffffffc0000048, which has 47 slots to the next name, reference or string, at 0xffffffffc00001c0: 2 with a function, 3 with an import; `xrefs` of 0xffffffffc0000048 lists them\n"), "{inside}");
    // So is an empty slot, though what follows it holds pointers too.
    let empty = client.tool("addr", json!({ "path": path, "addr": "0xffffffffc0000070" })).unwrap();
    assert!(empty.contains("\nslot 5 (+0x28) of the table at 0xffffffffc0000048, which has 47 slots"), "{empty}");
    // Longer than the 256 bytes shown of anything else.
    assert!(client.tool("bytes", table).unwrap().starts_with("376 bytes at"));
    // A slot of the loader's table, which `say` calls `puts` through, is not a table.
    let puts = json!({ "path": concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/tail.so"), "addr": "0x4000" });
    assert!(!client.tool("xrefs", puts.clone()).unwrap().contains("it holds"));
    assert!(!client.tool("addr", puts).unwrap().contains("a table of"));
}

#[test]
fn a_table_of_stubs_names_the_functions_behind_them() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/unnamed.elf");
    let table = Client::start().tool("xrefs", json!({ "path": path, "addr": "0x220368" })).unwrap();
    assert!(table.contains("+0x0 -> 0x21026c function 0x21027c(sums) through a stub\n"), "{table}");
    assert!(table.contains("+0x10 -> 0x21027c function 0x21027c(sums)\n"), "{table}");
}

#[test]
fn a_call_that_passes_a_constant_says_which_parameter_it_is() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/calls.o");
    let mut client = Client::start();
    let mut c_text = |function: &str| client.tool("decompile", json!({ "path": path, "functions": [function] })).unwrap();
    let text = c_text("allocates");
    assert!(text.contains("kmalloc_trace(param_1,/*gfpflags*/0xdc0,/*size*/0x168)"), "{text}");
    // `memset` needs no telling, `usb_submit_urb` takes a single number, and the module's own
    // function has no names to tell.
    assert_eq!(text.matches("/*").count(), 4, "{text}");
    // A variable has its name too, in a call that passes a constant beside it.
    let text = c_text("adds");
    assert!(text.contains("/*start*/param_3,/*end*/param_4,/*gfp*/0xcc0)"), "{text}");
    // Not where the variable already has the parameter's name.
    let rename = json!({ "path": path, "addr": "adds", "var": "param_3", "name": "start" });
    client.tool("rename", rename).unwrap();
    let mut c_text = |function: &str| client.tool("decompile", json!({ "path": path, "functions": [function] })).unwrap();
    let text = c_text("adds");
    assert!(text.contains(",start,/*end*/param_4,/*gfp*/0xcc0)"), "{text}");
    // Kernels disagree on the parameters of `bio_alloc_bioset`: in 5.15 the flags came first.
    assert!(!c_text("reserves").contains("/*"));
    // Every number it passes is a variable.
    assert!(!c_text("passes").contains("/*"));
}

#[test]
fn a_name_only_one_build_has_for_an_argument_is_no_change() {
    // The same module, that says which kernel it is built for, and so which `bio_alloc_bioset` it calls.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/calls.o");
    let mut known = std::fs::read(path).unwrap();
    let license = known.windows(12).position(|bytes| bytes == b"license=GPL\0").unwrap();
    known[license..license + 12].copy_from_slice(b"vermagic=6.1");
    let dir = edits_dir();
    std::fs::create_dir_all(&dir).unwrap();
    let known_path = dir.join("known.o");
    std::fs::write(&known_path, known).unwrap();
    let mut client = Client::start();
    let text = client.tool("decompile", json!({ "path": known_path, "functions": ["reserves"] })).unwrap();
    assert!(text.contains("/*gfp_mask*/"), "{text}");
    // The names move the ends of the call's lines.
    assert!(text.lines().count() > client.tool("decompile", json!({ "path": path, "functions": ["reserves"] })).unwrap().lines().count(), "{text}");
    let diff = client.tool("diff", json!({ "path": path, "to": known_path, "function": "reserves" })).unwrap();
    assert!(diff.contains("the C is the same line for line"), "{diff}");
}

#[test]
fn a_struct_printed_under_a_declared_name_answers_to_that_name() {
    // `poll` at 0x401000 and `reset` at 0x40100c take a `struct device *` that the program
    // declares and never defines, and read fields through it.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/opaque.elf");
    let mut client = Client::start_in(&edits_dir());
    let mut tool = |name: &str, mut arguments: Value| {
        arguments["path"] = path.into();
        client.tool(name, arguments)
    };
    assert!(tool("decompile", json!({ "functions": ["0x401000"] })).unwrap().contains("if (dev->field_0x10 < limit)"));
    assert!(tool("structs", json!({ "function": "0x401000" })).unwrap().contains("RDI: S_401000_RDI, printed as device, 3 accesses"));
    let layout = tool("type", json!({ "name": "device" })).unwrap();
    assert!(layout.starts_with("struct device has no layout of its own.") && layout.ends_with(":\n  S_401000_RDI, of the function at 0x401000 in RDI\n"), "{layout}");
    let renamed = tool("rename", json!({ "addr": "device.field_0x10", "name": "capacity" })).unwrap();
    assert!(renamed.starts_with("S_401000_RDI.field_0x10 is now capacity\n"), "{renamed}");
    assert!(tool("decompile", json!({ "functions": ["0x401000"] })).unwrap().contains("if (dev->capacity < limit)"));

    // With `reset` decompiled too, two structs print as `device`.
    tool("decompile", json!({ "functions": ["0x40100c"] })).unwrap();
    let refused = tool("rename", json!({ "addr": "device.field_0x0", "name": "head" })).unwrap_err();
    assert!(refused.contains("  S_401000_RDI, of the function at 0x401000 in RDI\n  S_40100c_RDI, of the function at 0x40100c in RDI\n"), "{refused}");
}

#[test]
fn a_struct_kept_by_a_rename_still_answers_to_the_name_it_prints_as() {
    // The first rename keeps `poll`'s struct in the edits. The next session reads it from them.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/opaque.elf");
    let edits = edits_dir();
    let refused = Client::start_in(&edits).tool("rename", json!({ "path": path, "addr": "device.field_0x10", "name": "capacity" })).unwrap_err();
    assert!(refused.ends_with("none is recovered yet. `structs` of a function that takes one names its struct.\nDecompile a function that takes one, then name `device.field_0x10` again"), "{refused}");
    let session = || {
        let mut client = Client::start_in(&edits);
        client.tool("decompile", json!({ "path": path, "functions": ["0x401000"] })).unwrap();
        client
    };
    session().tool("rename", json!({ "path": path, "addr": "device.field_0x10", "name": "capacity" })).unwrap();
    let renamed = session().tool("rename", json!({ "path": path, "addr": "device.field_0x8", "name": "level" })).unwrap();
    assert!(renamed.starts_with("S_401000_RDI.field_0x8 is now level\n"), "{renamed}");
    let c_text = session().tool("decompile", json!({ "path": path, "functions": ["0x401000"] })).unwrap();
    assert!(c_text.contains("if (dev->capacity < limit) {\n    dev->level = limit;"), "{c_text}");
}

#[test]
fn a_structure_passed_on_the_stack_reaches_the_call() {
    // `use` passes a 40-byte structure by value with two registers still free, so it goes on the
    // stack: its five fields are arguments of the call, and the callee reads them as parameters.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/aggregate.elf");
    let c_text = Client::start().tool("decompile", json!({ "path": path, "functions": ["0x112e", "0x1119"] })).unwrap();
    assert!(c_text.contains("func_0x00001119(param_1,7,param_1,2,3,4,param_1 * 2);"), "{c_text}");
    assert!(c_text.contains("return (param_2 * param_3 + param_1 + param_5) - param_7;"), "{c_text}");
}

#[test]
fn short_strings_a_table_points_to_read_as_text() {
    // One-character strings back to back read as UTF-16 too; pointers into them say otherwise.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/short.elf");
    let mut client = Client::start();
    assert_eq!(client.tool("strings", json!({ "path": path })).unwrap(), "0 strings\n");
    let text = client.tool("addr", json!({ "path": path, "addr": "0x2008" })).unwrap();
    assert_eq!(text, "address 0x2008, file offset 0x2008, in .rodata: text \"<\"\n");
}

#[test]
fn the_command_line_takes_counts_in_hex_and_says_how_it_read_an_address() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/short.elf");
    let run = |args: &[&str]| {
        let out = Command::new(SERVER).env(recore::edits::DIR_VAR, edits_dir()).args(args).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
    };
    let dump = run(&["bytes", path, "0x2008", "--len", "0x10"]);
    assert!(dump.starts_with("16 bytes at 0x2008 in .rodata"), "{dump}");
    let error = run(&["bytes", path, "29760"]);
    assert!(error.contains("0x29760 (`29760` is read as hex, 0x29760; decimal 29760 is 0x7440) has no bytes in the file"), "{error}");
}

#[test]
fn imported_data_reads_by_name_and_zero_filled_data_has_an_address() {
    // `report` passes `stderr`, which a shared library reads through its slot in the GOT, and
    // counts in a variable the loader zero-fills.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/imported.so");
    let mut client = Client::start();
    let c_text = client.tool("decompile", json!({ "path": path, "functions": ["report"] })).unwrap();
    assert!(c_text.contains("((void *)*__imp_stderr,\"%s %ld\\n\",param_1,"), "{c_text}");
    let counter = client.tool("addr", json!({ "path": path, "addr": "0x4018" })).unwrap();
    assert_eq!(counter, "address 0x4018, not stored in the file: uninitialized data\n");
}

#[test]
fn a_jump_to_an_import_reads_as_a_call_to_it() {
    // `say` ends by calling `puts`, which the compiler makes a jump to its PLT stub.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/tail.so");
    let c_text = Client::start().tool("decompile", json!({ "path": path, "functions": ["say"] })).unwrap();
    assert!(c_text.contains("iVar1 = puts(param_1);"), "{c_text}");
}

#[test]
fn a_tool_sees_what_a_function_returns_by_jumping_before_it_is_decompiled() {
    // Nothing in `say` shows that it returns what `puts` does but the jump it ends with.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/tail.so");
    let mut client = Client::start();
    let first = client.tool("trace", json!({ "path": path, "function": "say", "returns": true }));
    client.tool("decompile", json!({ "path": path, "functions": ["say"] })).unwrap();
    assert!(first.is_ok(), "{first:?}");
    assert_eq!(first, client.tool("trace", json!({ "path": path, "function": "say", "returns": true })));
}

#[test]
fn a_chain_of_jumps_decompiled_for_a_caller_keeps_what_it_returns() {
    // The caller 0x401030 has 0x401020 decompiled ahead of it, and that the 0x401010 it jumps to,
    // which jumps to 0x401000.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/chain.elf");
    let mut client = Client::start();
    client.tool("decompile", json!({ "path": path, "functions": ["0x401030"] })).unwrap();
    client.tool("trace", json!({ "path": path, "function": "0x401020", "returns": true })).unwrap();
}

#[test]
fn memory_the_file_has_no_bytes_for_takes_a_name() {
    // An 8051 program: SETB 0xAF; MOV DPTR, #0x8100; MOVX @DPTR, A; RET.
    let dir = edits_dir();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("code.bin"), [0xD2, 0xAF, 0x90, 0x81, 0x00, 0xF0, 0x22]).unwrap();
    std::fs::write(dir.join("image.toml"), "machine = \"8051\"\nentry = [0]\n[[region]]\nfile = \"code.bin\"\noffset = 0\nlength = 7\naddress = 0\nexecutable = true\n").unwrap();
    let path = dir.join("image.toml");
    let mut client = Client::start_in(&dir.join("edits"));
    // A bit, and a byte of external memory.
    client.tool("rename", json!({ "path": path, "addr": "0x4000000af", "name": "IRQ_ON" })).unwrap();
    client.tool("rename", json!({ "path": path, "addr": "0x100008100", "name": "LCD" })).unwrap();
    assert!(client.tool("rename", json!({ "path": path, "addr": "0x900000000", "name": "NOWHERE" })).unwrap_err().contains("is not in any section"));
    let c_text = client.tool("decompile", json!({ "path": path, "functions": ["0x0"] })).unwrap();
    drop(client);
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(c_text.contains("IRQ_ON = 1;") && c_text.contains("LCD"), "{c_text}");
}

/// The fixtures that `run` runs functions of, and the address each function has in them.
const ORACLE_ELF: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/oracle.elf");
const ORACLE_THUMB: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/oracle-thumb.toml");

#[test]
fn a_function_runs_on_the_arguments_it_is_given() {
    let mut client = Client::start();
    let run = |client: &mut Client, function: &str, args: Value| client.tool("run", json!({ "path": ORACLE_ELF, "function": function, "args": args }));
    // weigh(1, ..., 8) sums i * i, and its last two arguments are on the stack.
    assert_eq!(run(&mut client, "0x1180", json!([1, 2, 3, 4, 5, 6, 7, 8])).unwrap(), "0x1180(weigh) returned RAX = 0xcc (204) after 17 instructions\n");
    // checksum reads a buffer and calls nothing. ends calls memcpy, whose stand-in runs.
    assert_eq!(run(&mut client, "0x11c1", json!(["hex:0102030405", 5])).unwrap(), "0x11c1(checksum) returned RAX = 0xf0c03 (986115) after 49 instructions\nargument 1, a buffer at 0x7ee01000, unchanged: 01 02 03 04 05\n");
    assert_eq!(
        run(&mut client, "0x129a", json!(["hex:4142434445", 5])).unwrap(),
        "0x129a(ends) returned RAX = 0x86 (134) after 13 instructions\nargument 1, a buffer at 0x7ee01000, unchanged: 41 42 43 44 45\nran stand-ins for: memcpy x1\n"
    );
    // reverse changes its buffer in place.
    assert!(run(&mut client, "0x1254", json!(["str:hello"])).unwrap().contains("argument 1, a buffer at 0x7ee01000, now: 6f 6c 6c 65 68 00\n"));
    // A jump table, and a global the function writes.
    assert!(run(&mut client, "0x12c1", json!([3])).unwrap().starts_with("0x12c1(classify) returned RAX = 0x30 (48)"));
    assert!(run(&mut client, "0x1302", json!([5])).unwrap().ends_with("wrote 4 bytes at 0x4034: 05 00 00 00\n"));
    // x86 stops at a division by zero, and the answer says where.
    assert_eq!(run(&mut client, "0x11f9", json!([7, 0])).unwrap(), "0x11f9(divide) stopped after 3 instructions: division by zero at 0x11fc\n");
    assert_eq!(run(&mut client, "0x11f9", json!(["7,0"])).unwrap_err(), "`7,0` is 2 arguments in one: give each by itself, --args 7 --args 0 from a shell");
    // A function that never ends in the steps it gets.
    let limited = client.tool("run", json!({ "path": ORACLE_ELF, "function": "0x11ff", "args": [27], "steps": 50 })).unwrap();
    assert_eq!(limited, "0x11ff(collatz) did not return in 50 instructions; RAX holds 0x1f\n");
    // fill writes 40 bytes through a buffer of 8: the 8 show in the buffer, and the 32 past its end
    // are reported as the memory they landed in.
    let overrun = run(&mut client, "0x1400", json!(["buf:8", 40])).unwrap();
    assert!(overrun.contains("argument 1, a buffer at 0x7ee01000, now: 07 07 07 07 07 07 07 07\nwrote 32 bytes at 0x7ee01008: 07"), "{overrun}");
    // A lock prefix and a float in an SSE register: 2.5 cuts to 2, and not a number to the lowest integer.
    assert_eq!(run(&mut client, "0x1416", json!(["hex:0a000000"])).unwrap(), "0x1416(locked) returned RAX = 0xa (10) after 3 instructions\nargument 1, a buffer at 0x7ee01000, now: 0d 00 00 00\n");
    // `addr` starts in the middle of a function, here past the load of RAX.
    let added = client.tool("run", json!({ "path": ORACLE_ELF, "addr": "0x141b", "args": ["hex:0a000000"], "set": ["RAX=5"] })).unwrap();
    assert_eq!(added, "0x141b returned RAX = 0xa (10) after 2 instructions\nargument 1, a buffer at 0x7ee01000, now: 0f 00 00 00\n");
    // An address to skip, or to run before, is that place and not the function around it.
    let around = |function: &str, option: &str, place: &str| json!({ "path": ORACLE_ELF, "function": function, "args": ["buf:8", 4], option: [place] });
    let skipped = client.tool("run", around("0x1416", "skip", "0x141f:9")).unwrap();
    assert!(skipped.contains("now: 03 00 00 00"), "{skipped}");
    assert_eq!(client.tool("run", around("0x1400", "skip", "fill:0")).unwrap().lines().last().unwrap(), "skipped: 0x1400(fill) x1");
    assert!(client.tool("run", json!({ "path": ORACLE_ELF, "coverage": true, "addr": "0x1400" })).unwrap_err().contains("not `addr`"));
    let truncate = |client: &mut Client, bits: &str| client.tool("run", json!({ "path": ORACLE_ELF, "function": "0x1420", "set": [format!("XMM0={bits}")], "bits": 32 })).unwrap();
    assert_eq!(truncate(&mut client, "0x4004000000000000"), "0x1420(truncate) returned RAX = 0x2 (2) after 2 instructions\n");
    assert_eq!(truncate(&mut client, "0x7ff8000000000000"), "0x1420(truncate) returned RAX = 0x80000000 (2147483648, -2147483648 signed) after 2 instructions\n");
    assert_eq!(truncate(&mut client, "f64:-2.75"), "0x1420(truncate) returned RAX = 0xfffffffe (4294967294, -2 signed) after 2 instructions\n");
    // A float argument goes in XMM0, and a register reads as a float of its low bytes.
    let floats = |client: &mut Client, read: &str| client.tool("run", json!({ "path": ORACLE_ELF, "function": "0x1420", "args": ["f64:2.5"], "read": [read], "bits": 32 }));
    assert_eq!(floats(&mut client, "XMM0:f64").unwrap(), "0x1420(truncate) returned RAX = 0x2 (2) after 2 instructions\nXMM0:f64 = 0x4004000000000000 (2.5)\n");
    assert!(floats(&mut client, "XMM0:f16").unwrap_err().contains("as a float with `:f32` or `:f64`"));
    // Sizes the oracle cannot give, and a memory the processor does not have, are refused.
    assert!(run(&mut client, "0x11c1", json!(["buf:0xffffffffff", 1])).unwrap_err().contains("more than the 16777216 that fit a block"));
    assert!(client.tool("run", json!({ "path": ORACLE_ELF, "function": "0x1302", "set": ["xdata:0x100=hex:00"] })).unwrap_err().contains("this processor has no memory called xdata"));
    // malloc is a stand-in whose block can be read after the run.
    let table = client.tool("run", json!({ "path": ORACLE_ELF, "function": "0x1311", "args": [4], "dump": ["0x7ee01000:16"] })).unwrap();
    assert!(table.contains("16 bytes at 0x7ee01000: 00 00 00 00 01 00 00 00 04 00 00 00 09 00 00 00\n"), "{table}");
}

#[test]
fn a_firmware_function_reports_the_memory_nothing_gave_it() {
    let mut client = Client::start();
    let run = |client: &mut Client, function: &str, args: Value, set: Value| client.tool("run", json!({ "path": ORACLE_THUMB, "function": function, "args": args, "set": set }));
    assert_eq!(run(&mut client, "0x2c", json!([1, 2, 3, 4, 5, 6]), json!([])).unwrap(), "0x2c returned r0 = 0x5b (91) after 11 instructions\n");
    // A Cortex-M divides by zero to zero.
    assert_eq!(run(&mut client, "0x24", json!([7, 0]), json!([])).unwrap(), "0x24 returned r0 = 0x0 (0) after 2 instructions\n");
    // A UART's status register is nothing the function wrote, and the answer says so.
    assert_eq!(
        run(&mut client, "0x60", json!([]), json!([])).unwrap(),
        "0x60 returned r0 = 0x0 (0) after 4 instructions\nread memory that nothing had written and the file does not hold 1x, as zeros: the first at 0x40004000 (peripherals)\n"
    );
    // The counter in RAM is a global the caller seeds.
    let bumped = run(&mut client, "0x50", json!([5]), json!(["0x20000000=hex:0a000000"])).unwrap();
    assert_eq!(bumped, "0x50 returned r0 = 0xf (15) after 6 instructions\nwrote 4 bytes at 0x20000000: 0f 00 00 00\n");
    // A stack the caller puts in the chip's RAM, below the run's own, is the caller's to use.
    let weighed = run(&mut client, "0x2c", json!([1, 2, 3, 4]), json!(["sp=0x20001000", "0x20001000=hex:0500000006000000"])).unwrap();
    assert_eq!(weighed, "0x2c returned r0 = 0x5b (91) after 11 instructions\nwrote 8 bytes at 0x20000ff8: 00 00 00 00 01 00 e0 7e\n");
}

#[test]
fn an_8051_function_runs_on_the_registers_and_memory_it_is_given() {
    // start: MOV SP,#0x2c; SJMP start.
    // add5 (5): MOV A,DPL; ADD A,#5; MOV DPL,A; RET.
    // bump (0xc): MOV DPTR,#0x100; MOVX A,@DPTR; INC A; MOVX @DPTR,A; MOV DPL,A; RET.
    // port (0x15): MOV A,P1; MOV DPL,A; RET.
    // poke (0x1a): MOV 0x60,#0x55; RET.
    // banks (0x1e): MOV R3,#0x11; SETB RS0; MOV R3,#0x55; CLR RS0; MOV DPL,R3; MOV R0,#3; MOV A,@R0;
    //   MOV DPTR,#0; MOVX @DPTR,A; MOV A,0x0B; INC DPTR; MOVX @DPTR,A; RET.
    let code = [
        0x75, 0x81, 0x2C, 0x80, 0xFE, 0xE5, 0x82, 0x24, 0x05, 0xF5, 0x82, 0x22, 0x90, 0x01, 0x00, 0xE0, 0x04, 0xF0, 0xF5, 0x82, 0x22, 0xE5, 0x90, 0xF5, 0x82, 0x22, 0x75, 0x60, 0x55, 0x22,
        0x7B, 0x11, 0xD2, 0xD3, 0x7B, 0x55, 0xC2, 0xD3, 0x8B, 0x82, 0x78, 0x03, 0xE6, 0x90, 0x00, 0x00, 0xF0, 0xE5, 0x0B, 0xA3, 0xF0, 0x22,
    ];
    let dir = edits_dir();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("code.bin"), code).unwrap();
    std::fs::write(dir.join("image.toml"), format!("machine = \"8051\"\ncompiler = \"sdcc\"\nentry = [0]\n[[region]]\nfile = \"code.bin\"\noffset = 0\nlength = {}\naddress = 0\nexecutable = true\n", code.len())).unwrap();
    let path = dir.join("image.toml");
    let mut client = Client::start_in(&dir.join("edits"));
    let mut run = |function: &str, set: Value| client.tool("run", json!({ "path": path, "function": function, "set": set }));
    // A result is DPL, then DPH, B and A for a wider one. The stack begins where the startup code puts it.
    let rest = "DPH = 0x0 (0)\nB = 0x0 (0)\nACC = 0xc (12)\nthe internal stack began at SP = 0x2c, as the startup code sets it\n";
    assert_eq!(run("0x5", json!(["DPL=7"])).unwrap(), format!("0x5 returned DPL = 0xc (12) after 4 instructions\n{rest}"));
    let bumped = run("0xc", json!(["EXTMEM:0x100=hex:09"])).unwrap();
    assert!(bumped.starts_with("0xc returned DPL = 0xa (10) after 6 instructions\n") && bumped.contains("wrote 1 byte at EXTMEM:0x100: 0a\n"), "{bumped}");
    // An unwritten special function register is a read of the chip.
    let port = run("0x15", json!([])).unwrap();
    assert!(port.contains("read memory that nothing had written and the file does not hold 1x, as zeros: the first at SFR:0x90\n"), "{port}");
    // Data above the stack pointer is the program's, and the stack the call pushed is not.
    let poke = run("0x1a", json!([])).unwrap();
    assert!(poke.contains("wrote 1 byte at INTMEM:0x60: 55\n") && !poke.contains("INTMEM:0x2d"), "{poke}");
    // R0 to R7 are the bytes of the register bank PSW selects. Bank 1's R3 is at 0x0B, the bank 0 R3 is
    // what @R0 reaches at 3, and the answer is what µCsim, a simulator of the chip, leaves in memory.
    let banks = run("0x1e", json!([])).unwrap();
    assert!(banks.contains("wrote 1 byte at INTMEM:0xb: 55\nwrote 2 bytes at EXTMEM:0x0: 11 55\n") && !banks.contains("nothing had written"), "{banks}");
    // The caller can place the stack, and a memory the processor lacks is refused.
    assert!(run("0x5", json!(["SP=0x50"])).unwrap().contains("the internal stack began where the caller set SP\n"));
    assert!(run("0x5", json!(["XDATA:0x1=hex:00"])).unwrap_err().contains("this processor has no memory called XDATA"));
    drop(client);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn edits_from_two_writers_both_stay() {
    // `total` and `start` of the decompiler's fixture.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/types.elf");
    let respelled = path.replace("/tests/", "/tests/./");
    let edits = edits_dir();
    let mut server = Client::start_in(&edits);
    server.tool("rename", json!({ "path": path, "addr": "0x401000", "name": "sum_list" })).unwrap();

    // A shell saves an edit while the server holds the binary, and the server sees it.
    let cli = Command::new(SERVER).env(recore::edits::DIR_VAR, &edits).args(["rename", path, "0x40104c", "from_cli"]).output().unwrap();
    assert!(cli.status.success(), "{}", String::from_utf8_lossy(&cli.stderr));
    let function = server.tool("function", json!({ "path": path, "name": "from_cli" })).unwrap();
    assert!(function.starts_with("function 0x40104c(from_cli):"), "{function}");

    // The same file spelled another way is the same binary, and no save drops another's edit.
    server.tool("comment", json!({ "path": respelled, "addr": "0x401000", "text": "walks the list" })).unwrap();
    server.tool("rename", json!({ "path": path, "addr": "0x401000", "name": "from_server" })).unwrap();
    let summary = server.tool("summary", json!({ "path": respelled })).unwrap();
    assert!(summary.contains("edits: 2 names, 0 named variables, 1 comments"), "{summary}");

    drop(server);
    let mut fresh = Client::start_in(&edits);
    assert!(fresh.tool("summary", json!({ "path": path })).unwrap().contains("edits: 2 names, 0 named variables, 1 comments"));
    for (addr, name) in [("0x401000", "from_server"), ("0x40104c", "from_cli")] {
        let function = fresh.tool("function", json!({ "path": path, "name": name })).unwrap();
        assert!(function.starts_with(&format!("function {addr}({name}):")), "{function}");
    }
}

/// `fixtures/named.c` has two functions called `helper`, and one hands on the text of `__func__`.
#[test]
fn a_program_with_its_symbols_is_read_by_their_names() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../core/tests/fixtures/named-x86_64");
    let mut client = Client::start_in(&edits_dir());
    let symbols = client.tool("symbols", json!({ "path": path })).unwrap();
    assert!(symbols.contains("0x403038 data: counter\n") && symbols.contains("0x401058 function: second\n") && symbols.contains(" label: spot\n"), "{symbols}");

    // Text keeps its characters though a symbol names it, and a variable goes by its name.
    let c_text = client.tool("decompile", json!({ "path": path, "functions": ["0x401000"], "timeout": 60.0 })).unwrap();
    assert!(c_text.contains("said = \"helper\";") && c_text.contains("counter"), "{c_text}");

    // In a build where another variable is called `counter` too, the C has its address after it,
    // which changes no function.
    let mut other = std::fs::read(path).unwrap();
    // A symbol starts with the offset of its name, and has its address and size 8 bytes on. A
    // program header has the same two, further to the front.
    let symbol = |addr: u64| other.windows(16).rposition(|bytes| bytes == [addr, 4].map(u64::to_le_bytes).concat()).unwrap() - 8;
    let (counter, calls) = (symbol(0x403038), symbol(0x40304c));
    other.copy_within(counter..counter + 4, calls);
    let shared = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("named-shared");
    std::fs::write(&shared, other).unwrap();
    let c_text = client.tool("decompile", json!({ "path": shared, "functions": ["0x401000"], "timeout": 60.0 })).unwrap();
    assert!(c_text.contains("counter_00403038"), "{c_text}");
    let diff = client.tool("diff", json!({ "path": path, "to": shared, "function": "0x401000" })).unwrap();
    assert!(diff.contains("the C is the same"), "{diff}");

    // The engine finds a function to declare by name, so one of two must not be picked for it.
    let refused = client.tool("declare", json!({ "path": path, "code": "extern int helper(int);" })).unwrap_err();
    assert!(refused.contains("`helper` names 2 functions"), "{refused}");
    client.tool("declare", json!({ "path": path, "code": "extern int second(int count);" })).unwrap();

    // Nor must an import be, where a function of the program goes by the import's name.
    client.tool("rename", json!({ "path": ORACLE_ELF, "addr": "0x1180", "name": "memcpy" })).unwrap();
    let refused = client.tool("declare", json!({ "path": ORACLE_ELF, "code": "extern int memcpy(int a);" })).unwrap_err();
    assert!(refused.contains("`memcpy` names an import and the function at 0x1180"), "{refused}");
}
