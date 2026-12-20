//! Label providers (feature `docker`, off unless `--docker`, `--consul` or
//! `--nomad` is given): routes for containers, Swarm services, or Consul
//! and Nomad services that opt in with `ployrix.gateway.*` labels or tags,
//! read without any write call.
//! Never used when Ployrix drives the gateway (Ployrix pushes its own
//! configuration through the admin API, which this mode refuses).

pub mod catalog;
pub mod client;
pub mod inventory;
pub mod labels;
pub mod merge;
pub mod provider;
