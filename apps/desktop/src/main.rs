mod broker;

use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use defguard_wireguard_rs::key::Key;
use proton_pack_core::BoxError;
use serde::Deserialize;
use url::Url;

use crate::broker::Broker;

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
        return Err("The key and token must be private regular files.".into());
    }
    let mut secret = String::new();
    file.take(4097).read_to_string(&mut secret)?;
    if secret.len() > 4096 || secret.trim().is_empty() {
        return Err("A key or token file is empty or too large.".into());
    }
    Ok(secret.trim().to_owned())
}

fn config(path: &Path) -> Result<Broker, BoxError> {
    let settings: Settings = serde_json::from_slice(&std::fs::read(path)?)?;
    let token = private_file(&settings.token_file)?;
    let private = private_file(&settings.private_key_file)?;
    let key =
        Key::try_from(private.as_str()).map_err(|_| "The WireGuard private key is invalid.")?;
    Ok(Broker::new(
        Url::parse(&settings.broker_url)?,
        settings.broker_address,
        &settings.broker_key,
        settings.client,
        token,
        key.public_key().to_string(),
    )?)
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

async fn run() -> Result<(), BoxError> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [operation, path] if operation == "key" => {
            let private = private_file(Path::new(path))?;
            let key = Key::try_from(private.as_str()).map_err(|_| "The WireGuard private key is invalid.")?;
            writeln!(io::stdout().lock(), "{}", key.public_key())?;
        }
        [operation, path] if operation == "countries" => {
            let countries = config(Path::new(path))?.countries().await?;
            writeln!(io::stdout().lock(), "{}", serde_json::to_string(&countries)?)?;
        }
        [operation, path, rest @ ..] if operation == "check" && rest.len() <= 1 => {
            let selected = match rest.first() {
                Some(country) => Some(country.to_str().ok_or("The country must be UTF-8.")?),
                None => None,
            };
            let country = country(selected)?;
            let grant = config(Path::new(path))?.peer(country.as_deref(), None).await?;
            writeln!(
                io::stdout().lock(),
                "Verified peer {} in {}. Certificate expires at {} (Unix seconds).",
                grant.data.server_name, grant.data.country, grant.certificate_expires_at
            )?;
        }
        _ => return Err(
            "Usage: proton-pack-desktop key <private-key-file> | countries <config> | check <config> [country|any]".into()
        ),
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{error}");
            ExitCode::FAILURE
        }
    }
}
