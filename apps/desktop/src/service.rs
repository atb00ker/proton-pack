//! Permissioned local control for the Linux client.

use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use defguard_wireguard_rs::key::Key;
use proton_pack_contracts::SignedPeerPayload;
use proton_pack_core::BoxError;
use proton_pack_state::write_private;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::broker::{Broker, CachedPeer, now};
use crate::network::Network;

pub const SOCKET: &str = "/run/proton-pack/control.sock";
pub const STATE: &str = "/var/lib/proton-pack-desktop/state.json";
const MAX_REQUEST: u64 = 4096;
const MAX_RESPONSE: u64 = 65536;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Desired {
    enabled: bool,
    country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer: Option<CachedPeer>,
}

impl Desired {
    fn load(stored: &Path) -> Result<Self, BoxError> {
        match std::fs::read(stored) {
            Ok(bytes) => {
                let damaged = "The desktop state file is damaged. Use off to reset it.";
                let saved: Self = serde_json::from_slice(&bytes).map_err(|_| damaged)?;
                if crate::country(saved.country.as_deref()).map_err(|_| damaged)? != saved.country {
                    return Err(damaged.into());
                }
                Ok(saved)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(format!("Cannot read the desktop state ({error}).").into()),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum Request {
    On,
    Off,
    Country { country: Option<String> },
    Countries,
    Status,
}

struct Enrollment {
    broker: Broker,
    key: Key,
}

#[derive(PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    version: u8,
    enabled: bool,
    routed: bool,
    country: Option<String>,
    server: Option<String>,
    server_country: Option<String>,
    certificate_expires_at: Option<i64>,
    failure: Option<String>,
}

impl Status {
    fn report(self, previous: &mut Option<Self>, uid: Option<u32>) {
        if previous.as_ref() == Some(&self) {
            return;
        }
        tracing::info!(
            uid,
            enabled = self.enabled,
            routed = self.routed,
            country = self.country.as_deref(),
            expires_at = self.certificate_expires_at,
            failure = self.failure.as_deref(),
            "desktop.state.changed"
        );
        *previous = Some(self);
    }
}

struct Desktop {
    desired: Desired,
    stored: PathBuf,
    enrollment: Option<Enrollment>,
    network: Network,
    grant: Option<SignedPeerPayload>,
    failure: Option<String>,
    last_attempt: i64,
}

impl Desktop {
    fn new(settings: &Path, stored: PathBuf) -> Self {
        let saved = Desired::load(&stored);
        let mut failure = saved.as_ref().err().map(ToString::to_string);
        let desired = saved.unwrap_or_else(|_| Desired {
            enabled: true,
            ..Desired::default()
        });

        // The boot guard must report failures to systemd. The foreground service must
        // still accept off if a routing conflict leaves only the nftables guard installed.
        if desired.enabled
            && let Err(error) = Network::hold_before_config()
        {
            failure = Some(error.to_string());
        }
        let configured = || -> Result<_, BoxError> {
            let (broker, key, address) = crate::config(settings)?;
            let address = address.ok_or("The Linux service needs the broker's IPv4 address.")?;
            Ok((Enrollment { broker, key }, address))
        };
        let (enrollment, address) = if failure.is_some() {
            (None, None)
        } else {
            match configured() {
                Ok((enrollment, address)) => (Some(enrollment), Some(address)),
                Err(error) => {
                    failure = Some(error.to_string());
                    (None, None)
                }
            }
        };
        let mut desktop = Self {
            desired,
            stored,
            enrollment,
            network: Network::new(address),
            grant: None,
            failure,
            last_attempt: 0,
        };
        if let Err(error) = desktop.restore() {
            desktop.failure = Some(error.to_string());
        }
        desktop
    }

    fn restore(&mut self) -> Result<(), BoxError> {
        if !self.desired.enabled {
            return self.network.off();
        }
        if let Some(enrollment) = &self.enrollment
            && let Some(peer) = &self.desired.peer
            && let Ok(grant) =
                enrollment
                    .broker
                    .restore(peer, self.desired.country.as_deref(), now())
        {
            self.network.connect(&enrollment.key, &grant)?;
            self.grant = Some(grant);
            return Ok(());
        }
        self.network.hold()
    }

    fn enrollment(&self) -> Result<&Enrollment, BoxError> {
        self.enrollment.as_ref().ok_or_else(|| {
            self.failure
                .as_deref()
                .unwrap_or("Restart the service after correcting the settings.")
                .into()
        })
    }

    fn set_desired(&mut self, desired: Desired) -> Result<(), BoxError> {
        write_private(&self.stored, &serde_json::to_vec(&desired)?)?;
        self.desired = desired;
        Ok(())
    }

    fn install(&mut self, grant: SignedPeerPayload, peer: CachedPeer) -> Result<(), BoxError> {
        if self.grant.as_ref().is_some_and(|old| {
            old.data == grant.data
                && old.requested_country == grant.requested_country
                && old.certificate_expires_at == grant.certificate_expires_at
                && self.network.up(old)
        }) {
            return Ok(());
        }
        self.set_desired(Desired {
            enabled: true,
            country: grant.requested_country.clone(),
            peer: Some(peer),
        })?;
        self.grant = None;
        let enrollment = self
            .enrollment
            .as_ref()
            .ok_or("Desktop settings are unavailable.")?;
        self.network.connect(&enrollment.key, &grant)?;
        self.grant = Some(grant);
        Ok(())
    }

    async fn attempt(&mut self, current: i64) {
        let Some(enrollment) = &self.enrollment else {
            return;
        };
        self.last_attempt = current;
        let active = self.grant.as_ref().filter(|grant| {
            grant.certificate_expires_at > current
                && grant.requested_country == self.desired.country
        });
        if active.is_none()
            && let Err(error) = self.network.hold()
        {
            self.failure = Some(error.to_string());
            return;
        }
        let stale = active.filter(|grant| !self.network.up(grant));
        let avoid = stale.map(|grant| grant.data.server_name.as_str());
        let result = match enrollment
            .broker
            .peer(self.desired.country.as_deref(), avoid)
            .await
        {
            Ok((grant, peer)) => self.install(grant, peer),
            Err(error) => {
                // A failed refresh must not strand a live, signed peer behind a closed guard.
                let recovery = if let Some(grant) = stale
                    && now() < grant.certificate_expires_at
                    && !self.network.up(grant)
                {
                    self.network.connect(&enrollment.key, grant)
                } else if self.grant.is_none() && self.desired.peer.is_some() {
                    // The resolver or network may not have been ready at startup.
                    self.restore()
                } else {
                    Ok(())
                };
                recovery.and(Err(error.into()))
            }
        };
        self.failure = result.err().map(|error| error.to_string());
    }

    async fn check(&mut self) {
        if !self.desired.enabled {
            return;
        }
        let current_grant = self
            .grant
            .as_ref()
            .filter(|grant| self.desired.country == grant.requested_country);
        if let Err(error) = self.network.recover(current_grant) {
            self.failure = Some(error.to_string());
            return;
        }
        let current = now();
        if current.saturating_sub(self.last_attempt) < 30 {
            return;
        }
        if let Some(grant) = &self.grant
            && grant.certificate_expires_at.saturating_sub(current) > 3600
            && self.desired.country == grant.requested_country
            && self.network.up(grant)
        {
            self.last_attempt = current;
            self.failure = self
                .network
                .refresh(grant)
                .err()
                .map(|error| error.to_string());
        } else {
            self.attempt(current).await;
        }
    }

    fn status(&self) -> Status {
        let grant = self.grant.as_ref();
        Status {
            version: 1,
            enabled: self.desired.enabled,
            routed: self.desired.enabled && grant.is_some_and(|grant| self.network.up(grant)),
            country: self.desired.country.clone(),
            server: grant.map(|grant| grant.data.server_name.clone()),
            server_country: grant.map(|grant| grant.data.country.clone()),
            certificate_expires_at: grant.map(|grant| grant.certificate_expires_at),
            failure: self.failure.clone(),
        }
    }

    async fn select_country(&mut self, country: Option<String>) -> Result<(), BoxError> {
        let country = crate::country(country.as_deref())?;
        let (grant, peer) = self
            .enrollment()?
            .broker
            .peer(country.as_deref(), None)
            .await?;
        if self.desired.enabled {
            self.last_attempt = now();
            let result = self.install(grant, peer);
            self.failure = result.as_ref().err().map(ToString::to_string);
            result
        } else {
            self.set_desired(Desired {
                enabled: false,
                country,
                peer: None,
            })
        }
    }

    async fn handle(&mut self, request: Request) -> Result<Option<Value>, BoxError> {
        match request {
            Request::Countries => {
                let countries = self.enrollment()?.broker.countries().await?;
                return Ok(Some(json!({ "version": 1, "countries": countries })));
            }
            Request::Status => {}
            Request::On => {
                self.enrollment()?;
                if !self.desired.enabled {
                    self.network.enable()?;
                    if let Err(error) = self.set_desired(Desired {
                        enabled: true,
                        country: self.desired.country.clone(),
                        peer: None,
                    }) {
                        self.network.off()?;
                        return Err(error);
                    }
                }
                if self
                    .grant
                    .as_ref()
                    .is_none_or(|grant| !self.network.up(grant))
                {
                    self.attempt(now()).await;
                    if let Some(error) = &self.failure {
                        return Err(error.clone().into());
                    }
                }
            }
            Request::Off => {
                self.set_desired(Desired {
                    enabled: false,
                    country: self.desired.country.clone(),
                    peer: None,
                })?;
                self.network.off()?;
                self.grant = None;
                if self.enrollment.is_some() {
                    self.failure = None;
                }
            }
            Request::Country { country } => self.select_country(country).await?,
        }
        Ok(None)
    }
}

async fn read_line(
    stream: &mut UnixStream,
    limit: u64,
    timeout: Duration,
) -> Result<Vec<u8>, BoxError> {
    let mut line = Vec::new();
    tokio::time::timeout(
        timeout,
        BufReader::new(stream.take(limit + 1)).read_until(b'\n', &mut line),
    )
    .await??;
    if line.len() as u64 > limit || !line.ends_with(b"\n") {
        return Err("The local control message is incomplete or too large.".into());
    }
    Ok(line)
}

async fn write_line(stream: &mut UnixStream, data: &impl Serialize) -> Result<(), BoxError> {
    let mut bytes = serde_json::to_vec(data)?;
    bytes.push(b'\n');
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&bytes)).await??;
    Ok(())
}

pub async fn request(socket: &Path, request: &Request) -> Result<Value, BoxError> {
    let mut stream = UnixStream::connect(socket).await?;
    write_line(&mut stream, request).await?;
    let line = read_line(&mut stream, MAX_RESPONSE, RESPONSE_TIMEOUT).await?;
    let response: Value = serde_json::from_slice(&line)?;
    if response["ok"] != true {
        return Err(response["error"]
            .as_str()
            .unwrap_or("The desktop service refused the request.")
            .to_owned()
            .into());
    }
    Ok(response["result"].clone())
}

fn bind_socket(path: &Path) -> Result<UnixListener, BoxError> {
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if !metadata.file_type().is_socket()
            || std::os::unix::net::UnixStream::connect(path).is_ok()
        {
            return Err("The local control socket already exists.".into());
        }
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

pub fn guard_at_start(stored: &Path) -> Result<(), BoxError> {
    if Desired::load(stored).map_or(true, |desired| desired.enabled) {
        Network::hold_before_config()?;
    }
    Ok(())
}

pub async fn serve(settings: &Path, socket: PathBuf, stored: PathBuf) -> Result<(), BoxError> {
    // Bind exclusively before touching persistent routing and state.
    let listener = bind_socket(&socket)?;
    let _socket_guard = SocketGuard(socket);
    let mut desktop = Desktop::new(settings, stored);
    let mut previous = None;
    desktop.status().report(&mut previous, None);
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = interval.tick() => {
                desktop.check().await;
                desktop.status().report(&mut previous, None);
            }
            accepted = listener.accept() => {
                let (mut stream, _) = accepted?;
                let outcome = match read_line(&mut stream, MAX_REQUEST, IO_TIMEOUT).await {
                    Ok(line) => match serde_json::from_slice(&line) {
                        Ok(request) => desktop.handle(request).await,
                        Err(_) => Err("Invalid local control request.".into()),
                    },
                    Err(error) => Err(error),
                };
                let uid = stream.peer_cred().ok().map(|peer| peer.uid());
                let status = desktop.status();
                let response = match outcome {
                    Ok(Some(result)) => json!({ "ok": true, "result": result }),
                    Ok(None) => json!({ "ok": true, "result": status }),
                    Err(error) => {
                        let reason = error.to_string();
                        if status.failure.as_ref() != Some(&reason) {
                            tracing::warn!(uid, reason, "desktop.control.refused");
                        }
                        json!({ "ok": false, "error": reason })
                    }
                };
                status.report(&mut previous, uid);
                let _ = write_line(&mut stream, &response).await;
            }
        }
    }
}

struct SocketGuard(PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
