//! Descriptor and dynamic message reflection model for Latchkey custom options (`options.proto`).

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::{Domain, Kind, Requirement};

/// First reserved Latchkey custom option field number (`options.proto`).
pub const FIRST_OPTION: u32 = 50001;
/// Last reserved Latchkey custom option field number (`options.proto`).
pub const LAST_OPTION: u32 = 50099;

/// `(latchkey.v1.kind)` service option field number.
pub const EXT_KIND: u32 = 50001;
/// `(latchkey.v1.requires)` method option field number.
pub const EXT_REQUIRES: u32 = 50002;
/// `(latchkey.v1.public)` method option field number.
pub const EXT_PUBLIC: u32 = 50003;
/// `(latchkey.v1.authenticated)` method option field number.
pub const EXT_AUTHENTICATED: u32 = 50004;
/// `(latchkey.v1.domain)` file option field number.
pub const EXT_DOMAIN: u32 = 50005;

/// Protobuf field kind for path validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    String,
    Int32,
    Int64,
    Uint32,
    Uint64,
    Bool,
    Bytes,
    Enum,
    Message,
}

impl std::fmt::Display for FieldKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::String => "string",
            Self::Int32 => "int32",
            Self::Int64 => "int64",
            Self::Uint32 => "uint32",
            Self::Uint64 => "uint64",
            Self::Bool => "bool",
            Self::Bytes => "bytes",
            Self::Enum => "enum",
            Self::Message => "message",
        };
        f.write_str(s)
    }
}

/// Protobuf field cardinality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldCardinality {
    Optional,
    Repeated,
}

/// Field descriptor within a `MessageDescriptor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDescriptor {
    pub name: String,
    pub kind: FieldKind,
    pub cardinality: FieldCardinality,
    pub is_map: bool,
    pub has_explicit_presence: bool,
    pub message: Option<Arc<MessageDescriptor>>,
}

impl FieldDescriptor {
    pub fn string_field(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: FieldKind::String,
            cardinality: FieldCardinality::Optional,
            is_map: false,
            has_explicit_presence: false,
            message: None,
        }
    }

    pub fn optional_string_field(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: FieldKind::String,
            cardinality: FieldCardinality::Optional,
            is_map: false,
            has_explicit_presence: true,
            message: None,
        }
    }

    pub fn repeated_string_field(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: FieldKind::String,
            cardinality: FieldCardinality::Repeated,
            is_map: false,
            has_explicit_presence: false,
            message: None,
        }
    }

    pub fn scalar_field(name: impl Into<String>, kind: FieldKind) -> Self {
        Self {
            name: name.into(),
            kind,
            cardinality: FieldCardinality::Optional,
            is_map: false,
            has_explicit_presence: false,
            message: None,
        }
    }

    pub fn message_field(name: impl Into<String>, msg: Arc<MessageDescriptor>) -> Self {
        Self {
            name: name.into(),
            kind: FieldKind::Message,
            cardinality: FieldCardinality::Optional,
            is_map: false,
            has_explicit_presence: true,
            message: Some(msg),
        }
    }

    pub fn repeated_message_field(name: impl Into<String>, msg: Arc<MessageDescriptor>) -> Self {
        Self {
            name: name.into(),
            kind: FieldKind::Message,
            cardinality: FieldCardinality::Repeated,
            is_map: false,
            has_explicit_presence: false,
            message: Some(msg),
        }
    }

    pub fn map_field(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: FieldKind::Message,
            cardinality: FieldCardinality::Repeated,
            is_map: true,
            has_explicit_presence: false,
            message: None,
        }
    }
}

/// Message descriptor holding named fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageDescriptor {
    pub full_name: String,
    pub fields: Vec<FieldDescriptor>,
}

impl MessageDescriptor {
    pub fn new(full_name: impl Into<String>, fields: Vec<FieldDescriptor>) -> Arc<Self> {
        Arc::new(Self {
            full_name: full_name.into(),
            fields,
        })
    }

    pub fn empty(full_name: impl Into<String>) -> Arc<Self> {
        Self::new(full_name, Vec::new())
    }

    pub fn field_by_name(&self, name: &str) -> Option<&FieldDescriptor> {
        self.fields.iter().find(|f| f.name == name)
    }
}

/// File options carrying `(latchkey.v1.domain)` and unknown option tags.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileOptions {
    pub domain: Option<Domain>,
    pub unknown_options: Vec<u32>,
    pub unreadable_wire: bool,
}

/// File descriptor containing services.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDescriptor {
    pub path: String,
    pub options: FileOptions,
}

impl FileDescriptor {
    pub fn new(path: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            path: path.into(),
            options: FileOptions::default(),
        })
    }

    pub fn with_domain(path: impl Into<String>, domain: Domain) -> Arc<Self> {
        Arc::new(Self {
            path: path.into(),
            options: FileOptions {
                domain: Some(domain),
                unknown_options: Vec::new(),
                unreadable_wire: false,
            },
        })
    }
}

/// Service options carrying `(latchkey.v1.kind)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceOptions {
    pub kinds: Vec<Kind>,
    pub unknown_options: Vec<u32>,
    pub unreadable_wire: bool,
}

/// Method options carrying `(latchkey.v1.requires)`, `(latchkey.v1.public)`, `(latchkey.v1.authenticated)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MethodOptions {
    pub requires: Vec<Requirement>,
    pub public: bool,
    pub authenticated: bool,
    pub unknown_options: Vec<u32>,
    pub unreadable_wire: bool,
}

/// Method descriptor for a single RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodDescriptor {
    pub name: String,
    pub input: Arc<MessageDescriptor>,
    pub is_streaming_client: bool,
    pub is_streaming_server: bool,
    pub options: MethodOptions,
}

impl MethodDescriptor {
    pub fn unary(
        name: impl Into<String>,
        input: Arc<MessageDescriptor>,
        options: MethodOptions,
    ) -> Self {
        Self {
            name: name.into(),
            input,
            is_streaming_client: false,
            is_streaming_server: false,
            options,
        }
    }
}

/// Service descriptor with identity equality semantics matching Go's `protoreflect.ServiceDescriptor`.
#[derive(Debug, Clone)]
pub struct ServiceDescriptor {
    pub id: u64,
    pub full_name: String,
    pub parent_file: Option<Arc<FileDescriptor>>,
    pub options: ServiceOptions,
    pub methods: Vec<MethodDescriptor>,
}

static NEXT_SERVICE_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl ServiceDescriptor {
    pub fn new(
        full_name: impl Into<String>,
        parent_file: Option<Arc<FileDescriptor>>,
        options: ServiceOptions,
        methods: Vec<MethodDescriptor>,
    ) -> Self {
        Self {
            id: NEXT_SERVICE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            full_name: full_name.into(),
            parent_file,
            options,
            methods,
        }
    }
}

impl PartialEq for ServiceDescriptor {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for ServiceDescriptor {}

/// Runtime field value inside a `DynamicMessage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    String(String),
    Int64(i64),
    Bool(bool),
    Bytes(Vec<u8>),
    Message(DynamicMessage),
    List(Vec<FieldValue>),
    Map(BTreeMap<String, FieldValue>),
}

/// Runtime protobuf message supporting `FieldPath::present` and `FieldPath::values`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DynamicMessage {
    fields: BTreeMap<String, FieldValue>,
}

impl DynamicMessage {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, name: impl Into<String>, value: FieldValue) -> &mut Self {
        self.fields.insert(name.into(), value);
        self
    }

    pub fn set_str(&mut self, name: impl Into<String>, value: impl Into<String>) -> &mut Self {
        self.set(name, FieldValue::String(value.into()))
    }

    pub fn set_msg(&mut self, name: impl Into<String>, msg: DynamicMessage) -> &mut Self {
        self.set(name, FieldValue::Message(msg))
    }

    pub fn set_list(&mut self, name: impl Into<String>, items: Vec<FieldValue>) -> &mut Self {
        self.set(name, FieldValue::List(items))
    }

    pub fn get(&self, field: &FieldDescriptor) -> Option<&FieldValue> {
        self.fields.get(&field.name)
    }

    /// Reports whether `field` is present on this message according to proto3 rules:
    /// - Fields with explicit presence (`message`, `optional`, `oneof`) are present whenever set in `fields`, even at zero value.
    /// - Implicit-presence fields are present only when set to a non-empty / non-zero value.
    pub fn has(&self, field: &FieldDescriptor) -> bool {
        let Some(val) = self.fields.get(&field.name) else {
            return false;
        };
        if field.has_explicit_presence || field.kind == FieldKind::Message {
            return true;
        }
        match val {
            FieldValue::String(s) => !s.is_empty(),
            FieldValue::Int64(n) => *n != 0,
            FieldValue::Bool(b) => *b,
            FieldValue::Bytes(b) => !b.is_empty(),
            FieldValue::Message(_) => true,
            FieldValue::List(items) => !items.is_empty(),
            FieldValue::Map(entries) => !entries.is_empty(),
        }
    }

    /// Builds a `DynamicMessage` from a JSON object (`serde_json::Value`).
    pub fn from_json(value: &serde_json::Value) -> Self {
        let mut msg = Self::new();
        if let Some(obj) = value.as_object() {
            for (k, v) in obj {
                if v.is_null() {
                    continue;
                }
                msg.set(k.clone(), Self::value_from_json(v));
            }
        }
        msg
    }

    fn value_from_json(v: &serde_json::Value) -> FieldValue {
        match v {
            serde_json::Value::String(s) => FieldValue::String(s.clone()),
            serde_json::Value::Bool(b) => FieldValue::Bool(*b),
            serde_json::Value::Number(n) => FieldValue::Int64(n.as_i64().unwrap_or(0)),
            serde_json::Value::Array(arr) => {
                FieldValue::List(arr.iter().map(Self::value_from_json).collect())
            }
            serde_json::Value::Object(_) => FieldValue::Message(Self::from_json(v)),
            serde_json::Value::Null => FieldValue::String(String::new()),
        }
    }
}
