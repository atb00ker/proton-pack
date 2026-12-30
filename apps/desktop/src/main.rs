mod broker;
mod network;
mod service;

use std::io::{self, Write};
use std::net::{IpAddr, SocketAddrV4};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use defguard_wireguard_rs::key::Key;
use proton_pack_core::BoxError;
use serde::Deserialize;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use url::Url;

use crate::broker::{Broker, BrokerConfig};
use crate::service::Request;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Settings {
    broker_url: String,
    broker_address: Option<IpAddr>,
    broker_key: String,
    client: String,
    token_file: PathBuf,
    private_key_file: PathBuf,
}

fn private_file(path: &Path) -> Result<String, BoxError> {
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 || metadata.len() > 4096 {
        return Err("The key and token must be private files owned by the operator.".into());
    }
    use std::io::Read;
    let mut secret = String::new();
    file.take(4097).read_to_string(&mut secret)?;
    if secret.len() > 4096 || secret.trim().is_empty() {
        return Err("A key or token file is empty or too large.".into());
    }
    Ok(secret.trim().to_owned())
}

fn config(path: &Path) -> Result<(Broker, Key, Option<SocketAddrV4>), BoxError> {
    let settings: Settings = serde_json::from_slice(
        &std::fs::read(path).map_err(|error| format!("Cannot read desktop settings ({error})."))?,
    )
    .map_err(|_| "The desktop settings are invalid. Check the JSON fields and their types.")?;
    let token = private_file(&settings.token_file)
        .map_err(|error| format!("Cannot read the desktop token ({error})."))?;
    let private = private_file(&settings.private_key_file)
        .map_err(|error| format!("Cannot read the WireGuard private key ({error})."))?;
    let key =
        Key::try_from(private.as_str()).map_err(|_| "The WireGuard private key is invalid.")?;
    let url = Url::parse(&settings.broker_url)?;
    let address = match url.host() {
        Some(url::Host::Ipv4(address)) => Some(address),
        Some(url::Host::Domain(_)) => match settings.broker_address {
            Some(IpAddr::V4(address)) => Some(address),
            _ => None,
        },
        _ => None,
    };
    let address = address
        .map(|address| SocketAddrV4::new(address, url.port_or_known_default().unwrap_or(443)));
    let broker = Broker::new(BrokerConfig {
        url,
        address: settings.broker_address,
        pin: settings.broker_key,
        name: settings.client,
        token,
        device_key: key.public_key().to_string(),
    })?;
    Ok((broker, key, address))
}

fn country(value: Option<&str>) -> Result<Option<String>, BoxError> {
    let value = value.map(str::to_ascii_uppercase);
    match value.as_deref() {
        None | Some("ANY") => Ok(None),
        Some(code) if code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_uppercase()) => {
            Ok(value)
        }
        _ => Err("Use a two-letter country or any.".into()),
    }
}

async fn local(request: &Request) -> Result<(), BoxError> {
    let output = service::request(Path::new(service::SOCKET), request).await?;
    writeln!(io::stdout().lock(), "{output}")?;
    Ok(())
}

async fn run() -> Result<(), BoxError> {
    let output = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_ansi(false)
        .with_writer(io::stderr);
    let targets = Targets::new().with_target("proton_pack_", tracing::Level::INFO);
    tracing_subscriber::registry()
        .with(output)
        .with(targets)
        .try_init()?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [operation, path] if operation == "key" => {
            let private = private_file(Path::new(path))?;
            let key = Key::try_from(private.as_str()).map_err(|_| "The WireGuard private key is invalid.")?;
            writeln!(io::stdout().lock(), "{}", key.public_key())?;
        }
        [operation] if operation == "guard-at-start" => service::guard_at_start(Path::new(service::STATE))?,
        [operation, path] if operation == "serve" => {
            service::serve(Path::new(path), service::SOCKET.into(), service::STATE.into()).await?;
        }
        [operation] if operation == "on" => local(&Request::On).await?,
        [operation] if operation == "off" => local(&Request::Off).await?,
        [operation] if operation == "status" => local(&Request::Status).await?,
        [operation] if operation == "countries" => local(&Request::Countries).await?,
        [operation, path] if operation == "countries" => {
            let countries = config(Path::new(path))?.0.countries().await?;
            writeln!(io::stdout().lock(), "{}", serde_json::to_string(&countries)?)?;
        }
        [operation, selection] if operation == "country" => {
            let selection = selection.to_str().ok_or("The country must be UTF-8.")?;
            local(&Request::Country { country: country(Some(selection))? }).await?;
        }
        [operation, path, rest @ ..] if operation == "check" && rest.len() <= 1 => {
            let selected = match rest.first() {
                Some(country) => Some(country.to_str().ok_or("The country must be UTF-8.")?),
                None => None,
            };
            let country = country(selected)?;
            let (grant, _) = config(Path::new(path))?.0.peer(country.as_deref(), None).await?;
            writeln!(
                io::stdout().lock(),
                "Verified peer {} in {}. Certificate expires at {} (Unix seconds).",
                grant.data.server_name, grant.data.country, grant.certificate_expires_at
            )?;
        }
        _ => return Err(
            "Usage: proton-pack-desktop key <private-key-file> | serve <config> | check <config> [country|any] | on | off | status | countries [config] | country <code|any>".into()
        ),
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.is::<broker::Error>() => {
            tracing::error!(reason = %error, "desktop.broker.failed");
            ExitCode::FAILURE
        }
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{error}");
            ExitCode::FAILURE
        }
    }
}
