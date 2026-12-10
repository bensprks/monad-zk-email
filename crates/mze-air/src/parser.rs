//! The strict header parser as a finite automaton over byte classes. One table drives both the AIR's
//! transition constraints and the witness, so the two cannot drift apart.
//!
//! The input is the relaxed-canonical header string `H` (signed fields, then the `DKIM-Signature`
//! field with an empty `b=` and no final CRLF). Every field is `name:value` and fields are separated
//! by CRLF. The automaton reads one byte per step in the state reached before it; a byte class with
//! no transition from the current state rejects (the AIR's one-hot state then has no successor).

/// One-hot byte classes, plus [`UP`] (A-Z, for lowercasing), committed per byte and checked by the
/// LogUp lookup into [`class_bits`].
pub const CR: usize = 0;
pub const LF: usize = 1;
pub const COLON: usize = 2;
pub const SEMI: usize = 3;
pub const SP: usize = 4;
pub const EQ: usize = 5;
pub const AT: usize = 6;
pub const LT: usize = 7;
pub const GT: usize = 8;
pub const LD: usize = 9;
pub const LS: usize = 10;
pub const LC: usize = 11;
pub const LL: usize = 12;
/// Not allowed in an address or a display name, and not otherwise classified: controls (other than
/// CR, LF), `0x7f` and above, and `\`.
pub const BAD: usize = 13;
pub const OK: usize = 14;
/// `"`: opens and closes a quoted display name.
pub const DQ: usize = 15;
/// `,`: separates mailboxes, so it is rejected in an unquoted display name and in an address.
pub const COMMA: usize = 16;
/// `( ) [ ]`: allowed in a display name, rejected in an address.
pub const SPEC: usize = 17;
pub const NUM_CLASSES: usize = 18;
pub const UP: usize = 18;
pub const NUM_CLASS_BITS: usize = 19;
/// The lookup key of a byte is its class bits plus `BYTE_SHIFT * byte`.
pub const BYTE_SHIFT: u32 = 1 << NUM_CLASS_BITS;

pub fn class_of(b: u8) -> usize {
    match b {
        b'\r' => CR,
        b'\n' => LF,
        b':' => COLON,
        b';' => SEMI,
        b' ' => SP,
        b'=' => EQ,
        b'@' => AT,
        b'<' => LT,
        b'>' => GT,
        b'd' => LD,
        b's' => LS,
        b'c' => LC,
        b'l' => LL,
        b'"' => DQ,
        b',' => COMMA,
        b'(' | b')' | b'[' | b']' => SPEC,
        0..0x20 | 0x7f.. | b'\\' => BAD,
        _ => OK,
    }
}

/// The class bits of byte `b`: its one-hot class and the uppercase bit.
pub fn class_bits(b: u8) -> u32 {
    (1 << class_of(b)) | (u32::from(b.is_ascii_uppercase()) << UP)
}

/// Classes allowed inside an address (besides `@`, which splits it).
pub const ADDRESS: [usize; 6] = [EQ, LD, LS, LC, LL, OK];

/// Parser states (one-hot columns).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum State {
    /// In a field name (the next byte is a name byte or the colon).
    Name,
    /// Value of a field the statement does not read.
    OtherValue,
    /// After a CR: the next byte must be LF.
    LfWait,
    /// Subject value.
    Subject,
    /// From value in angle form: display name before `<`, outside quotes.
    AngleDisplay,
    /// Inside a quoted display name.
    AngleQuoted,
    /// Angle form, address local part, nothing read yet.
    AngleLocal0,
    AngleLocal,
    /// Angle form, address domain (after `@`).
    AngleDomain,
    /// After `>`: the next byte must be CR.
    AngleEnd,
    /// From value that is a bare address.
    BareLocal0,
    BareLocal,
    BareDomain,
    /// DKIM-Signature value at a tag-spec start (after `:` or `;`).
    TagStart,
    /// At a tag-spec start after its one optional space.
    TagStartSp,
    /// After a tag-spec's first byte `d`, `s`, `c` or `l`.
    PendD,
    PendS,
    PendC,
    PendL,
    /// In some other tag (name or value).
    Tag,
    /// In the value of `d=`, `s=` or `c=`.
    ValD,
    ValS,
    ValC,
}

pub const NUM_STATES: usize = 23;

pub const ALL_STATES: [State; NUM_STATES] = [
    State::Name,
    State::OtherValue,
    State::LfWait,
    State::Subject,
    State::AngleDisplay,
    State::AngleQuoted,
    State::AngleLocal0,
    State::AngleLocal,
    State::AngleDomain,
    State::AngleEnd,
    State::BareLocal0,
    State::BareLocal,
    State::BareDomain,
    State::TagStart,
    State::TagStartSp,
    State::PendD,
    State::PendS,
    State::PendC,
    State::PendL,
    State::Tag,
    State::ValD,
    State::ValS,
    State::ValC,
];

/// States of the `DKIM-Signature` field: the last field of `H` must end in one of them.
pub const DKIM_STATES: [State; 10] = [
    State::TagStart,
    State::TagStartSp,
    State::PendD,
    State::PendS,
    State::PendC,
    State::PendL,
    State::Tag,
    State::ValD,
    State::ValS,
    State::ValC,
];

/// What a colon in [`State::Name`] may lead to: the prover picks the field type, the AIR checks the
/// name against it.
pub const COLON_TARGETS: [State; 5] = [
    State::OtherValue,
    State::Subject,
    State::AngleDisplay,
    State::BareLocal0,
    State::TagStart,
];

/// Token accumulator update for a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Token {
    Hold,
    /// `T' = T * gamma + lower(b)`.
    Lower,
    /// `T' = T * gamma + b`.
    Raw,
    /// `T' = 1`.
    Reset,
}

/// Check performed on the token before the step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    None,
    Subject,
    Domain,
    Selector,
    Canon,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub next: State,
    pub token: Token,
    /// The byte (lowercased) is appended to the From address.
    pub address: bool,
    pub check: Check,
    /// The byte opens the value of `d=`, `s=` or `c=` (index 0, 1, 2): each must occur once.
    pub tag: Option<usize>,
}

const fn go(next: State) -> Step {
    Step {
        next,
        token: Token::Hold,
        address: false,
        check: Check::None,
        tag: None,
    }
}

/// The deterministic transitions. `(Name, COLON)` is not here: see [`COLON_TARGETS`].
pub fn step(s: State, c: usize) -> Option<Step> {
    use State::*;
    let addr = ADDRESS.contains(&c);
    let tag_start = |c: usize| -> Option<Step> {
        Some(match c {
            CR | LF => return None,
            LD => go(PendD),
            LS => go(PendS),
            LC => go(PendC),
            LL => go(PendL),
            SEMI => go(TagStart),
            _ => go(Tag),
        })
    };
    // RFC 6376 section 3.2 allows FWS around `=`, which relaxed canonicalization leaves as single
    // spaces: a space after a tag name keeps it pending, and spaces in a read value are skipped.
    let pending = |c: usize, here: State, val: State, idx: usize| -> Option<Step> {
        Some(match c {
            CR | LF => return None,
            SP => go(here),
            EQ => Step {
                token: Token::Reset,
                tag: Some(idx),
                ..go(val)
            },
            SEMI => go(TagStart),
            _ => go(Tag),
        })
    };
    let value = |c: usize, here: State, check: Check| -> Option<Step> {
        Some(match c {
            CR | LF => return None,
            SP => go(here),
            SEMI => Step {
                check,
                ..go(TagStart)
            },
            _ => Step {
                token: Token::Lower,
                ..go(here)
            },
        })
    };
    let local = |c: usize, here: State, domain: State| -> Option<Step> {
        match c {
            AT => Some(Step {
                token: Token::Reset,
                address: true,
                ..go(domain)
            }),
            _ if addr => Some(Step {
                address: true,
                ..go(here)
            }),
            _ => None,
        }
    };
    match s {
        Name => match c {
            CR | LF | COLON => None,
            _ => Some(Step {
                token: Token::Lower,
                ..go(Name)
            }),
        },
        OtherValue => match c {
            CR => Some(go(LfWait)),
            LF => None,
            _ => Some(go(OtherValue)),
        },
        LfWait => (c == LF).then_some(Step {
            token: Token::Reset,
            ..go(Name)
        }),
        Subject => match c {
            CR => Some(Step {
                check: Check::Subject,
                ..go(LfWait)
            }),
            LF => None,
            _ => Some(Step {
                token: Token::Raw,
                ..go(Subject)
            }),
        },
        AngleDisplay => match c {
            LT => Some(go(AngleLocal0)),
            DQ => Some(go(AngleQuoted)),
            CR | LF | BAD | COMMA | SEMI | AT | COLON | GT => None,
            _ => Some(go(AngleDisplay)),
        },
        AngleQuoted => match c {
            DQ => Some(go(AngleDisplay)),
            CR | LF | BAD => None,
            _ => Some(go(AngleQuoted)),
        },
        AngleLocal0 => addr.then_some(Step {
            address: true,
            ..go(AngleLocal)
        }),
        AngleLocal => local(c, AngleLocal, AngleDomain),
        AngleDomain => match c {
            GT => Some(Step {
                check: Check::Domain,
                ..go(AngleEnd)
            }),
            _ if addr => Some(Step {
                token: Token::Lower,
                address: true,
                ..go(AngleDomain)
            }),
            _ => None,
        },
        AngleEnd => (c == CR).then_some(go(LfWait)),
        BareLocal0 => addr.then_some(Step {
            address: true,
            ..go(BareLocal)
        }),
        BareLocal => local(c, BareLocal, BareDomain),
        BareDomain => match c {
            CR => Some(Step {
                check: Check::Domain,
                ..go(LfWait)
            }),
            _ if addr => Some(Step {
                token: Token::Lower,
                address: true,
                ..go(BareDomain)
            }),
            _ => None,
        },
        TagStart => match c {
            SP => Some(go(TagStartSp)),
            _ => tag_start(c),
        },
        TagStartSp => match c {
            SP => Some(go(Tag)),
            _ => tag_start(c),
        },
        PendD => pending(c, PendD, ValD, 0),
        PendS => pending(c, PendS, ValS, 1),
        PendC => pending(c, PendC, ValC, 2),
        PendL => match c {
            EQ | CR | LF => None,
            SP => Some(go(PendL)),
            SEMI => Some(go(TagStart)),
            _ => Some(go(Tag)),
        },
        Tag => match c {
            CR | LF => None,
            SEMI => Some(go(TagStart)),
            _ => Some(go(Tag)),
        },
        ValD => value(c, ValD, Check::Domain),
        ValS => value(c, ValS, Check::Selector),
        ValC => value(c, ValC, Check::Canon),
    }
}

/// The check the end of `H` performs in state `s` (the `DKIM-Signature` value may end the input).
pub fn end_check(s: State) -> Check {
    match s {
        State::ValD => Check::Domain,
        State::ValS => Check::Selector,
        State::ValC => Check::Canon,
        _ => Check::None,
    }
}

/// Field type a colon leads to, from the lowercased field name.
pub fn colon_target(name: &[u8], value: &[u8], last_field: bool) -> State {
    match name {
        b"from" if value.contains(&b'<') => State::AngleDisplay,
        b"from" => State::BareLocal0,
        b"subject" => State::Subject,
        b"dkim-signature" if last_field => State::TagStart,
        _ => State::OtherValue,
    }
}

/// Accepted `c=` values (lowercased).
pub const CANON_VALUES: [&[u8]; 3] = [b"relaxed", b"relaxed/simple", b"relaxed/relaxed"];

/// Per-byte parser witness: the state before each byte and the step taken.
#[derive(Clone, Debug)]
pub struct Run {
    pub states: Vec<State>,
    pub steps: Vec<Step>,
    /// The state after the last byte.
    pub end: State,
    pub address: Vec<u8>,
    pub subject: Vec<u8>,
}

/// Runs the automaton over `h`, or explains the first rejection.
pub fn run(h: &[u8]) -> Result<Run, String> {
    let mut state = State::Name;
    let mut states = Vec::with_capacity(h.len());
    let mut steps = Vec::with_capacity(h.len());
    let mut name = Vec::new();
    let mut address = Vec::new();
    let mut subject = Vec::new();
    let (mut froms, mut subjects) = (0, 0);
    let mut tags = [0usize; 3];
    let mut field_start = 0;
    for (i, &b) in h.iter().enumerate() {
        let c = class_of(b);
        states.push(state);
        let st = if state == State::Name && c == COLON {
            let rest = &h[i + 1..];
            let end = rest
                .windows(2)
                .position(|w| w == b"\r\n")
                .unwrap_or(rest.len());
            let last = end == rest.len();
            let next = colon_target(&name, &rest[..end], last);
            match next {
                State::AngleDisplay | State::BareLocal0 => froms += 1,
                State::Subject => subjects += 1,
                _ => {}
            }
            Step {
                token: Token::Reset,
                ..go(next)
            }
        } else {
            step(state, c).ok_or_else(|| {
                format!("byte {i} ({b:#04x}) rejected in {state:?} (field at {field_start})")
            })?
        };
        if state == State::Name && c != COLON {
            name.push(b.to_ascii_lowercase());
        }
        if st.next == State::Name && state != State::Name {
            name.clear();
            field_start = i + 1;
        }
        if st.address {
            address.push(b.to_ascii_lowercase());
        }
        if state == State::Subject && c != CR {
            subject.push(b);
        }
        if let Some(t) = st.tag {
            tags[t] += 1;
        }
        steps.push(st);
        state = st.next;
    }
    if !DKIM_STATES.contains(&state) {
        return Err(format!(
            "H does not end in the DKIM-Signature field ({state:?})"
        ));
    }
    if froms != 1 || subjects != 1 {
        return Err(format!("{froms} From and {subjects} Subject fields"));
    }
    if tags != [1, 1, 1] {
        return Err(format!("d=, s=, c= occur {tags:?} times"));
    }
    Ok(Run {
        states,
        steps,
        end: state,
        address,
        subject,
    })
}
