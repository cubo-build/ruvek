// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Loopback-only bound port reservations and safe listener handoff.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener};

use super::types::{
    Generation, LeaseId, MAX_PORTS_PER_LEASE, OwnerId, PortLeaseState, ResourceError,
};

/// Loopback TCP port reservation held open (`FD_CLOEXEC` in parent) by a resource lease.
#[derive(Debug)]
pub(crate) struct ReservedPort {
    port: u16,
    listener: Option<TcpListener>,
}

impl ReservedPort {
    pub(crate) fn bind_loopback() -> Result<Self, ResourceError> {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let listener = TcpListener::bind(addr).map_err(|error| ResourceError::PortBindFailed {
            reason: error.to_string(),
        })?;
        let local_addr = listener
            .local_addr()
            .map_err(|error| ResourceError::PortBindFailed {
                reason: error.to_string(),
            })?;
        if !local_addr.ip().is_loopback() {
            return Err(ResourceError::PortBindFailed {
                reason: format!("bound non-loopback address {}", local_addr.ip()),
            });
        }
        Ok(Self {
            port: local_addr.port(),
            listener: Some(listener),
        })
    }

    pub(crate) const fn port(&self) -> u16 {
        self.port
    }

    pub(crate) const fn is_held(&self) -> bool {
        self.listener.is_some()
    }

    pub(crate) const fn state(&self) -> PortLeaseState {
        if self.listener.is_some() {
            PortLeaseState::Held(self.port)
        } else {
            PortLeaseState::HandedOff(self.port)
        }
    }

    pub(crate) fn take_listener(&mut self) -> Option<TcpListener> {
        self.listener.take()
    }

    /// Returns the raw socket descriptor on Unix while keeping `FD_CLOEXEC` set in the
    /// parent process so concurrent child spawns cannot inherit this port. Only the target
    /// child's `pre_exec` hook clears `FD_CLOEXEC` after `fork()`.
    #[cfg(unix)]
    pub(crate) fn raw_fd(&self) -> Option<i32> {
        use std::os::fd::AsRawFd;
        self.listener.as_ref().map(AsRawFd::as_raw_fd)
    }
}

/// Owned loopback listener handed off from an active lease to a consumer.
#[derive(Debug)]
pub struct PortHandoff {
    lease_id: LeaseId,
    owner: OwnerId,
    generation: Generation,
    port: u16,
    listener: TcpListener,
}

impl PortHandoff {
    pub(crate) fn new(
        lease_id: LeaseId,
        owner: OwnerId,
        generation: Generation,
        port: u16,
        listener: TcpListener,
    ) -> Self {
        Self {
            lease_id,
            owner,
            generation,
            port,
            listener,
        }
    }

    /// Lease from which this port was handed off.
    #[must_use]
    pub const fn lease_id(&self) -> LeaseId {
        self.lease_id
    }

    /// Owner that held the lease at handoff time.
    #[must_use]
    pub fn owner(&self) -> &OwnerId {
        &self.owner
    }

    /// Generation that held the lease at handoff time.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Bound loopback port number (`127.0.0.1:<port>`).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Loopback socket address (`127.0.0.1:<port>`).
    #[must_use]
    pub const fn socket_addr(&self) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.port))
    }

    /// Consumes the handoff wrapper and returns the bound `TcpListener`.
    #[must_use]
    pub fn into_listener(self) -> TcpListener {
        self.listener
    }
}

pub(crate) fn bind_loopback_ports(count: usize) -> Result<Vec<ReservedPort>, ResourceError> {
    if count > MAX_PORTS_PER_LEASE {
        return Err(ResourceError::PortLimitExceeded {
            requested: count,
            max: MAX_PORTS_PER_LEASE,
        });
    }
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        ports.push(ReservedPort::bind_loopback()?);
    }
    Ok(ports)
}
