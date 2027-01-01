//! A one-shot diagnostic condition for the console's normal run loop.

use rsemu_core::clock::GlobalTime;
use rsemu_core::machine::Machine;

use super::{Flow, Monitor, Response, span_of};

const USAGE: &str = "usage: wait <path> <field> <op> <value> <timeout> [interval]\n       wait <path> <field> changed <timeout> [interval]\n";

#[derive(Debug)]
enum Condition {
    Equal(String),
    Different(String),
    Less(u128),
    AtMost(u128),
    Greater(u128),
    AtLeast(u128),
}

fn number(value: &str) -> Result<u128, String> {
    match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(hex) => u128::from_str_radix(hex, 16),
        None => value.parse(),
    }
    .map_err(|_| format!("expected unsigned decimal or hex, got {value:?}\n"))
}

impl Condition {
    fn matches(&self, value: &str) -> Result<bool, String> {
        Ok(match self {
            Self::Equal(s) => s == value,
            Self::Different(s) => s != value,
            Self::Less(n) => number(value)? < *n,
            Self::AtMost(n) => number(value)? <= *n,
            Self::Greater(n) => number(value)? > *n,
            Self::AtLeast(n) => number(value)? >= *n,
        })
    }
}

fn read(machine: &Machine, path: &str, field: &str) -> Result<String, String> {
    crate::gdb::target::diagnostic_field(machine, path, field).map(|f| f.value)
}

#[derive(Debug)]
pub(super) struct Wait {
    path: String,
    field: String,
    condition: Condition,
    period: GlobalTime,
    pub(super) next: GlobalTime,
}

impl Monitor {
    pub(super) fn wait_for(
        &mut self,
        machine: &Machine,
        args: &[&str],
    ) -> Result<Response, String> {
        let &[path, field, op, ref tail @ ..] = args else {
            return Err(USAGE.into());
        };
        let initial = read(machine, path, field)?;
        let (condition, times) = match (op, tail) {
            ("changed", times) => (Condition::Different(initial.clone()), times),
            ("==", [value, times @ ..]) => (Condition::Equal((*value).into()), times),
            ("!=", [value, times @ ..]) => (Condition::Different((*value).into()), times),
            ("<", [value, times @ ..]) => (Condition::Less(number(value)?), times),
            ("<=", [value, times @ ..]) => (Condition::AtMost(number(value)?), times),
            (">", [value, times @ ..]) => (Condition::Greater(number(value)?), times),
            (">=", [value, times @ ..]) => (Condition::AtLeast(number(value)?), times),
            _ => return Err(USAGE.into()),
        };
        let (timeout, period) = match times {
            [t] => (span_of(Some(t))?, GlobalTime::from_nanos(1_000_000)),
            [t, p] => (span_of(Some(t))?, span_of(Some(p))?),
            _ => return Err(USAGE.into()),
        };
        if period.raw() == 0 {
            return Err("wait interval must be positive\n".into());
        }
        let wait = Wait {
            path: path.into(),
            field: field.into(),
            condition,
            period,
            next: machine.now().saturating_add(period),
        };
        if let Some(text) = wait.result(
            &initial,
            machine.now().saturating_add(timeout) == machine.now(),
        )? {
            return Ok(Response::stay(text));
        }
        self.wait = Some(wait);
        Ok(Response {
            text: String::new(),
            flow: Flow::Advance(Some(timeout)),
        })
    }
}

impl Wait {
    fn result(&self, value: &str, expired: bool) -> Result<Option<String>, String> {
        let status = if self.condition.matches(value)? {
            "matched"
        } else if expired {
            "timed out"
        } else {
            return Ok(None);
        };
        Ok(Some(format!(
            "{status} {}.{}={}\n",
            self.path.escape_debug(),
            self.field.escape_debug(),
            value.escape_debug()
        )))
    }

    pub(super) fn sample(&mut self, machine: &Machine, expired: bool) -> Option<String> {
        let now = machine.now();
        if !expired && now < self.next {
            return None;
        }
        self.next = now.saturating_add(self.period);
        read(machine, &self.path, &self.field)
            .and_then(|value| self.result(&value, expired))
            .unwrap_or_else(Some)
    }
}
