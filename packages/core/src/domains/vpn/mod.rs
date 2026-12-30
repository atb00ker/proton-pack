//! VPN domain: the Proton server catalog, registered clients and the peers handed to them.

pub mod entities;
pub mod ports;
pub mod service;

pub use crate::domains::vpn::entities::{
    Catalog, Client, Country, Endpoint, Peer, PeerGrant, Server, SessionState, Status,
    TUNNEL_ADDRESS, TUNNEL_DNS, TUNNEL_KEEPALIVE_SECONDS, TUNNEL_MTU, hash_token,
};
pub use crate::domains::vpn::ports::{ClientStore, VpnProvider};
pub use crate::domains::vpn::service::{CERTIFICATE_RENEWAL_SECONDS, VpnService, certificate_due};
