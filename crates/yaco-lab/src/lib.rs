//! A YACO cluster in local Docker containers, to try out failures.
//!
//! - `state`: which nodes exist and which links are broken, and the files of every node.
//! - `docker`: a thin wrapper of the `docker` command.
//! - `lab`: the operations on the lab.
//! - `status`: what every node sees and reaches.
//! - `ui`: the web UI.
//!
//! The command line is in `main.rs` and only calls the others and prints.

pub mod docker;
pub mod lab;
pub mod state;
pub mod status;
pub mod ui;
