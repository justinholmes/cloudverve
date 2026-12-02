//! Controller-side tenant networking.

pub mod bootstrap;
pub mod ipam;
pub mod mint;
pub mod network_routes;
mod topology;

pub use ipam::{
    NetworkChange, NetworkRepo, NetworkSettings, NewNetwork, NicRequest, UnderlayEndpoint,
    VerifiedWithdrawal, VmNetworkIntent, VmNetworkPlan,
};
pub use network_routes::network_routes;

#[cfg(test)]
#[path = "tests/ipam.rs"]
mod tests;
