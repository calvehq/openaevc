//! Revision-2 end-to-end acceptance scenarios A–T (plan §16.5). Each scenario is a FULL-profile
//! conformance case (`crates/openaevc-conformance/src/cases/scenarios*.rs`, ID `scenario.<x>`),
//! so the same code runs against the reference daemon in
//! `bins/openaevcd/tests/scenario_k.rs` (`CONFORMANCE_FILTER=scenario.`). Here each runs
//! in-process over the memory store and over a SQLite data root, then the shared cleanup rule is
//! checked: no extension process outlives the scenario. Checks that are not protocol-observable
//! live in the scenario's module.

mod common;

mod a;
mod b;
mod c;
mod d;
mod e;
mod f;
mod g;
mod h;
mod i;
mod j;
mod k;
mod l;
mod n;
mod o;
mod p;
mod q;
mod r;
mod s;
mod t;
