//! A research model of the Russian TSPU deep packet inspection middlebox.
//!
//! The engine takes raw IP packets in the order a middlebox would see them and
//! returns, for each one, the verdict the modelled device would apply, plus a
//! trace that explains what the device saw and why it acted.
//!
//! Behaviour comes from published measurements (see `docs/research/`); each
//! rule in a profile names the source it reproduces.

pub mod conntrack;
pub mod enforce;
pub mod engine;
pub mod inspect;
pub mod network;
pub mod packet;
pub mod policy;
pub mod trace;

pub use engine::{Decision, Engine, Verdict};
pub use policy::{Policy, PolicyError};
pub use trace::{Event, EventKind};
