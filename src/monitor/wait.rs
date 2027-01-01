//! A one-shot diagnostic condition for the console's normal run loop.

use crate::diagnostics::{Condition, field as diagnostic_field};
use rsemu_core::clock::GlobalTime;
use rsemu_core::machine::Machine;

use super::{Flow, Monitor, Response, span_of};

const USAGE: &str = "usage: wait <path> <field> <op> <value> <timeout> [interval]\n       wait <path> <field> changed <timeout> [interval]\n";

fn read(machine: &Machine, path: &str, field: &str) -> Result<String, String> {
    diagnostic_field(machine, path, field)
        .map(|f| f.value)
        .map_err(|e| format!("{e}\n"))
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
            (_, [value, times @ ..]) => (
                Condition::parse(op, value).map_err(|e| format!("{e}\n"))?,
                times,
            ),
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
        let status = if self
            .condition
            .matches(value)
            .map_err(|e| format!("{e}\n"))?
        {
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
