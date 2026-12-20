//! Explicit terminal-only confirmation. No argument, environment or JSON approval.
use patchhandler::publication::winget::handoff::{Batch, BatchReport};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    io::{self, BufRead, IsTerminal, Write},
    path::Path,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn confirm(input: impl BufRead, mut output: impl Write, summary: &str, code: u32) -> Result<()> {
    let phrase = format!("INSTALL {code:08X}");
    writeln!(
        output,
        "{summary}\n\nType {phrase} to install the ready apps, or press Enter to cancel."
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

fn interactive(folder: &Path, cache: &Path, ids: &[String]) -> Result<BatchReport> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err(
            "Interactive terminal required. Use review-winget for a read-only preview.".into(),
        );
    }
    let batch = Batch::prepare(folder, cache, ids)?;
    let summary = batch.summary().to_owned();
    let mut nonce = [0; 4];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "Cannot create confirmation code.")?;
    confirm(
        io::stdin().lock(),
        io::stderr().lock(),
        &summary,
        u32::from_be_bytes(nonce),
    )?;
    batch.install(folder, cache, &summary, |i, n, id| {
        eprintln!("Processing {i} of {n} · {id}")
    })
}

pub fn run(folder: &Path, cache: &Path, ids: &[String], json: bool) -> Result<()> {
    let report = match interactive(folder, cache, ids) {
        Ok(report) => report,
        Err(e) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"schema":1,"action":"install-winget","error":e.to_string()})
                );
            }
            return Err(e);
        }
    };
    if json {
        println!(
            "{}",
            serde_json::json!({"schema":1,"action":"install-winget","complete":report.complete(),"result":report})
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
        assert!(confirm(line.as_bytes(), io::sink(), "review", 0xab).is_err());
    }
    let mut visible = Vec::new();
    confirm(&b"INSTALL 000000AB\r\n"[..], &mut visible, "review", 0xab).unwrap();
    assert!(
        String::from_utf8(visible)
            .unwrap()
            .starts_with("review\n\nType INSTALL 000000AB")
    );
}
