pub mod config;
pub mod journal;
pub mod link;
pub mod rules;
pub mod runner;
pub mod server_probe;
pub mod diagnostics;
pub mod xray;
pub mod restart_guard;
pub mod store;
pub mod subs;
pub mod net;
pub mod sys;
pub mod sysconns;
pub mod geo;
pub mod zapret;
#[cfg(windows)]
pub mod zapret_probe;
pub mod update;
#[cfg(target_os = "linux")]
pub mod nfq;
#[cfg(windows)]
pub mod winjob;
#[cfg(windows)]
pub mod app_firewall;

pub use config::{build as build_config, Settings};
pub use link::{parse, parse_many, Profile};
pub use rules::Rules;

pub const BUILD_VERSION: &str = env!("FOXRAY_BUILD_VERSION");
