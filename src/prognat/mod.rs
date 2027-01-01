//! Programmatisk åtkomst till routrar och switchar: NETCONF ([`netconf`]),
//! RESTCONF ([`restconf`]) och gNMI ([`gnmi`]) över samma datamodell
//! ([`schema`], [`data`]).
//!
//! Allt körs i Nätlabbs vanliga process, i SSH-serverns tråd. En skrivning blir
//! samma [`crate::control::Edit`] som kommandoraden gör och går samma väg:
//! nivå 15, `aaa authorization commands`, kommandologgen och samma prövning
//! innan nätet byggs om ([`service`]).

pub mod data;
pub mod gnmi;
pub mod gnmi_msg;
pub mod netconf;
pub mod proto;
pub mod restconf;
pub mod schema;
pub mod serve;
pub mod service;
pub mod terraform;
#[cfg(test)]
mod tests;
pub mod tls;
pub mod tree;
pub mod xml;

/// Feltagen i NETCONF och RESTCONF (RFC 6241 bilaga A, RFC 8040 7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tag {
    InUse,
    InvalidValue,
    TooBig,
    MissingAttribute,
    MissingElement,
    UnknownElement,
    AccessDenied,
    LockDenied,
    DataExists,
    DataMissing,
    NotSupported,
    OperationFailed,
    MalformedMessage,
}

impl Tag {
    pub fn name(self) -> &'static str {
        match self {
            Tag::InUse => "in-use",
            Tag::InvalidValue => "invalid-value",
            Tag::TooBig => "too-big",
            Tag::MissingAttribute => "missing-attribute",
            Tag::MissingElement => "missing-element",
            Tag::UnknownElement => "unknown-element",
            Tag::AccessDenied => "access-denied",
            Tag::LockDenied => "lock-denied",
            Tag::DataExists => "data-exists",
            Tag::DataMissing => "data-missing",
            Tag::NotSupported => "operation-not-supported",
            Tag::OperationFailed => "operation-failed",
            Tag::MalformedMessage => "malformed-message",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Error {
    pub tag: Tag,
    /// På svenska; översätts där den skickas.
    pub message: String,
}

impl Error {
    pub fn new(tag: Tag, message: impl Into<String>) -> Error {
        Error {
            tag,
            message: message.into(),
        }
    }

    /// Texten till klienten.
    pub fn text(&self) -> String {
        crate::i18n::trl(&self.message).into_owned()
    }
}
