//! Installer of a standalone Ployrix Gateway: read-only checks, a plan
//! built from answers, and transactional install, upgrade, repair and
//! uninstall. The terminal interface (`tui`) and the unattended mode share
//! all of it.

pub mod apply;
pub mod brand;
pub mod checks;
pub mod manage;
pub mod own;
mod panel_db;
pub mod plan;
pub mod ports;
pub mod reach;
pub mod requests;
pub mod sys;
mod terminal_input;
pub mod tui;
