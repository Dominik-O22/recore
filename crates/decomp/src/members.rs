//! What the decompiled C names at each load and store: a member of a struct, or nothing.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// A struct or union an access goes through, and where in it the bytes are.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Within {
    /// Its name as the C prints it, behind any typedef.
    pub name: String,
    pub offset: i64,
    /// Not 0 where an index known only at run time puts the bytes somewhere in this many from
    /// `offset` on.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub width: i64,
}

fn is_zero(width: &i64) -> bool {
    *width == 0
}

/// One load or store the decompiler is left with, and what the C calls the place it reaches.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Access {
    /// The instruction it comes from.
    pub at: u64,
    pub store: bool,
    /// Bytes read or written. The decompiler can read a whole member where the instruction
    /// tests a byte of it.
    pub size: u32,
    /// Which of its instruction's loads it is, from 0, where that shows. The decompiler can be
    /// left with one of a pair.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part: Option<usize>,
    /// The innermost member the C names, such as `f_op`. Empty where it names none, and the
    /// place is arithmetic on a pointer or a pointer to no struct.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub member: String,
    /// The structs the C goes through, the outermost first: `file->f_path.dentry` goes through
    /// `file` and `path`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structs: Vec<Within>,
    /// Whether an index steps to the outermost struct from the pointer the C has, as in
    /// `p[-1].next`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stepped: bool,
}

/// Reads the shim's text form: see `dump_members` in `shim.cc`.
pub(crate) fn parse(text: &str) -> Result<Vec<Access>> {
    let line = |line: &str| -> Result<Access> {
        let fields: Vec<&str> = line.split('\t').collect();
        let [at, kind, size, part, stepped, member, structs @ ..] = fields.as_slice() else { bail!("short line") };
        let structs = structs.chunks(3).map(|within| match within {
            [name, offset, width] => Ok(Within { name: name.to_string(), offset: offset.parse()?, width: width.parse()? }),
            _ => bail!("a struct without its offset"),
        });
        Ok(Access {
            at: u64::from_str_radix(at, 16)?,
            store: *kind == "S",
            size: size.parse()?,
            part: part.parse().ok(),
            member: member.to_string(),
            structs: structs.collect::<Result<_>>()?,
            stepped: *stepped == "1",
        })
    };
    text.lines().map(|text| line(text).with_context(|| format!("unreadable access `{text}`"))).collect()
}
