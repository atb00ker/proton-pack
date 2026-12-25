//! `server login`: signs in to Proton interactively and stores the session in the state volume.
//! The password is read without echo; the TOTP code is asked for when the account uses one.

use std::io::{BufRead, Write};
use std::process::ExitCode;

use proton_pack_core::BoxError;
use proton_pack_proton::{Session, revoke, sign_in, submit_code};

use crate::config::{AppConfig, Env};
use crate::helpers::bootstrap::proton_api;

pub async fn run() -> ExitCode {
    match login().await {
        Ok(true) => {
            say("Signed in. The session is stored and the server picks it up.");
            ExitCode::SUCCESS
        }
        Ok(false) => {
            say(
                "Signed in with the new session. Proton did not confirm the previous session ended.",
            );
            ExitCode::FAILURE
        }
        Err(error) => {
            say(&format!("Sign-in failed: {error}"));
            ExitCode::FAILURE
        }
    }
}

async fn login() -> Result<bool, BoxError> {
    let config = AppConfig::parse(&Env::load())?;
    let api = proton_api(&config)?;
    let username = match &config.relogin {
        Some(relogin) => relogin.username.clone(),
        None => ask("Proton username: ")?,
    };
    let password = rpassword::prompt_password("Proton password: ")?;
    let pending = sign_in(&api, &username, &password)
        .await
        .map_err(|error| error.explain())?;
    if pending.needs_code {
        let code = ask("TOTP code: ")?;
        submit_code(&api, &pending.session, &code)
            .await
            .map_err(|error| error.explain())?;
    }
    let previous = pending
        .session
        .replace(&config.session_file())
        .map_err(|error| error.explain())?;
    let Some(previous) = previous.filter(|previous| previous.uid != pending.session.uid) else {
        return Ok(true);
    };
    Ok(revoke(&api, &previous).await.is_ok())
}

pub async fn logout() -> ExitCode {
    match end_session().await {
        Ok(true) => {
            say("Signed out. The session file is gone.");
            ExitCode::SUCCESS
        }
        Ok(false) => {
            say("Signed out of the previous session. A newer sign-in is still stored.");
            ExitCode::SUCCESS
        }
        Err(error) => {
            say(&format!("Sign-out failed: {error}"));
            ExitCode::FAILURE
        }
    }
}

async fn end_session() -> Result<bool, BoxError> {
    let config = AppConfig::parse(&Env::load())?;
    let path = config.session_file();
    let Some(session) = Session::load(&path).map_err(|error| error.explain())? else {
        return Ok(true);
    };
    let api = proton_api(&config)?;
    revoke(&api, &session)
        .await
        .map_err(|error| error.explain())?;
    session
        .remove(&path)
        .map_err(|error| error.explain().into())
}

fn ask(prompt: &str) -> Result<String, BoxError> {
    let mut stderr = std::io::stderr();
    stderr.write_all(prompt.as_bytes())?;
    stderr.flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

fn say(message: &str) {
    let _ = writeln!(std::io::stderr(), "{message}");
}
