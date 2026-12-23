//! Explicit terminal-only confirmation. No argument, environment or JSON approval.
use patchhandler::publication::winget::handoff::{Batch, BatchReport, DeferredReview};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    io::{self, BufRead, IsTerminal, Write},
    path::Path,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn confirm(
    input: impl BufRead,
    mut output: impl Write,
    summary: &str,
    code: u32,
    verb: &str,
) -> Result<()> {
    let phrase = format!("{verb} {code:08X}");
    writeln!(
        output,
        "{summary}\n\nType {phrase} to proceed with the ready apps, or press Enter to cancel."
    )?;
    output.flush()?;
    let mut line = String::new();
    input.take(64).read_line(&mut line)?;
    if line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        != Some(&phrase)
    {
        return Err("Cancelled before installation.".into());
    }
    Ok(())
}

fn fresh_code() -> Result<u32> {
    let mut nonce = [0; 4];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "Cannot create confirmation code.")?;
    Ok(u32::from_be_bytes(nonce))
}

fn interactive(folder: &Path, cache: &Path, ids: &[String], update: bool) -> Result<BatchReport> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        if update {
            return Err(
                "Interactive terminal required. Use review-winget-update for a read-only preview."
                    .into(),
            );
        }
        return Err(
            "Interactive terminal required. Use review-winget for a read-only preview.".into(),
        );
    }
    let batch = if update {
        Batch::prepare_updates(folder, cache, ids)?
    } else {
        Batch::prepare(folder, cache, ids)?
    };
    let summary = batch.summary().to_owned();
    confirm(
        io::stdin().lock(),
        io::stderr().lock(),
        &summary,
        fresh_code()?,
        if update { "UPDATE" } else { "INSTALL" },
    )?;
    batch.install(folder, cache, &summary, |i, n, id| {
        eprintln!("Processing {i} of {n} · {id}")
    })
}

/// Pilot: one older listed version of an app opted into in-app updates, after a fresh
/// ROLLBACK code typed in this terminal. Live downgrades are unverified.
#[cfg(feature = "rollback-pilot")]
pub fn rollback(folder: &Path, cache: &Path, id: &str, version: &str) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err(
            "Interactive terminal required. Use rollback-plan for a read-only review.".into(),
        );
    }
    let batch = Batch::prepare_rollback(folder, cache, id, version)?;
    let summary = batch.summary().to_owned();
    confirm(
        io::stdin().lock(),
        io::stderr().lock(),
        &summary,
        fresh_code()?,
        "ROLLBACK",
    )?;
    let report = batch.install(folder, cache, &summary, |i, n, id| {
        eprintln!("Processing {i} of {n} · {id}")
    })?;
    println!("{}", report.message);
    if !report.complete() {
        return Err("The rollback was skipped or could not be confirmed.".into());
    }
    Ok(())
}

pub fn run(folder: &Path, cache: &Path, ids: &[String], json: bool, update: bool) -> Result<()> {
    let action = if update {
        "update-winget"
    } else {
        "install-winget"
    };
    let report = match interactive(folder, cache, ids, update) {
        Ok(report) => report,
        Err(e) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"schema":1,"action":action,"error":e.to_string(),"retry":DeferredReview::retry_ids(e.as_ref())})
                );
            }
            return Err(e);
        }
    };
    if json {
        println!(
            "{}",
            serde_json::json!({"schema":1,"action":action,"complete":report.complete(),"result":report})
        );
    } else {
        println!("{}", report.message);
    }
    if !report.complete() {
        return Err("Some installations were skipped or could not be confirmed.".into());
    }
    Ok(())
}

#[test]
fn requires_exact_fresh_terminal_phrase() {
    for line in [
        "",
        "\n",
        "yes\n",
        "INSTALL 000000AB",
        "INSTALL 000000AC\n",
        " INSTALL 000000AB\n",
        "INSTALL 000000AB extra\n",
    ] {
        assert!(confirm(line.as_bytes(), io::sink(), "review", 0xab, "INSTALL").is_err());
    }
    assert!(
        confirm(
            &b"INSTALL 000000AB\n"[..],
            io::sink(),
            "review",
            0xab,
            "UPDATE"
        )
        .is_err()
    );
    assert!(
        confirm(
            &b"UPDATE 000000AB\n"[..],
            io::sink(),
            "review",
            0xab,
            "ROLLBACK"
        )
        .is_err()
    );
    confirm(
        &b"ROLLBACK 000000AB\n"[..],
        io::sink(),
        "review",
        0xab,
        "ROLLBACK",
    )
    .unwrap();
    confirm(
        &b"UPDATE 000000AB\n"[..],
        io::sink(),
        "review",
        0xab,
        "UPDATE",
    )
    .unwrap();
    let mut visible = Vec::new();
    confirm(
        &b"INSTALL 000000AB\r\n"[..],
        &mut visible,
        "review",
        0xab,
        "INSTALL",
    )
    .unwrap();
    assert!(
        String::from_utf8(visible)
            .unwrap()
            .starts_with("review\n\nType INSTALL 000000AB")
    );
}
