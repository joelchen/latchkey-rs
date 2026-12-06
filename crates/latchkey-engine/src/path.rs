//! Field path evaluation over `DynamicMessage` (`path.go`).

use latchkey_proto::{DynamicMessage, FieldDescriptor, FieldValue};

/// A compiled and validated path through a request message, such as `graph.nodes[].connection_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldPath {
    pub raw: String,
    pub steps: Vec<PathStep>,
}

/// One step on a `FieldPath`. `each` means the field is repeated and the path continues into every element (`[]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathStep {
    pub field: FieldDescriptor,
    pub each: bool,
}

impl FieldPath {
    /// Reports whether the field at `self` is set in `msg`.
    pub fn present(&self, msg: &DynamicMessage) -> bool {
        if self.steps.is_empty() {
            return false;
        }
        let last_idx = self.steps.len() - 1;
        let mut cur = msg;
        let empty = DynamicMessage::default();
        for step in &self.steps[..last_idx] {
            match cur.get(&step.field) {
                Some(FieldValue::Message(sub)) => cur = sub,
                _ => cur = &empty,
            }
        }
        cur.has(&self.steps[last_idx].field)
    }

    /// Reads every string at `self` in `msg`, one per element where the path crosses a list with `[]`.
    pub fn values(&self, msg: &DynamicMessage) -> Vec<String> {
        let mut out = Vec::new();
        if !self.steps.is_empty() {
            self.collect(msg, 0, &mut out);
        }
        out
    }

    fn collect(&self, msg: &DynamicMessage, idx: usize, out: &mut Vec<String>) {
        let step = &self.steps[idx];
        let last = idx == self.steps.len() - 1;
        let empty = DynamicMessage::default();
        if !step.each {
            if last {
                let s = match msg.get(&step.field) {
                    Some(FieldValue::String(v)) => v.clone(),
                    _ => String::new(),
                };
                out.push(s);
            } else {
                let sub = match msg.get(&step.field) {
                    Some(FieldValue::Message(m)) => m,
                    _ => &empty,
                };
                self.collect(sub, idx + 1, out);
            }
            return;
        }
        let Some(FieldValue::List(list)) = msg.get(&step.field) else {
            return;
        };
        for item in list {
            if last {
                let s = match item {
                    FieldValue::String(v) => v.clone(),
                    _ => String::new(),
                };
                out.push(s);
            } else {
                let sub = match item {
                    FieldValue::Message(m) => m,
                    _ => &empty,
                };
                self.collect(sub, idx + 1, out);
            }
        }
    }
}
