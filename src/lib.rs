//! Keep an MCP server open to every agent, safely.
//!
//! An open server answers agents it has never heard of. This crate helps it do so
//! without shutting anyone out:
//!
//! - [`identity`] says who signed a request, for agents that do (Web Bot Auth).
//!   An unsigned request, or a bad signature, is an anonymous caller and not an error.
//! - [`guard`] refuses text with hidden characters or keys before a tool stores it,
//!   and takes both out of what the server answers.
//!
//! Each part is a feature that works without the other.

#[cfg(feature = "guard")]
pub mod guard;
#[cfg(feature = "identity")]
pub mod identity;

#[cfg(all(doctest, feature = "http", feature = "guard"))]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
