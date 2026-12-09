//! Controller-side tenant networking.

pub mod bootstrap;
pub mod convergence;
pub mod firewall_routes;
pub mod ipam;
pub mod mint;
pub mod nat;
pub mod network_routes;
pub mod recovery;
mod topology;

pub use convergence::{DesiredFirewall, FirewallChange, NetworkController};
pub use firewall_routes::firewall_routes;
pub use ipam::{
    NetworkChange, NetworkRepo, NetworkSettings, NewNetwork, NicRequest, UnderlayEndpoint,
    VerifiedWithdrawal, VmNetworkIntent, VmNetworkPlan,
};
pub use network_routes::network_routes;

#[cfg(test)]
#[path = "tests/ipam.rs"]
mod tests;
