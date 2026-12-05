//! The committed generated sources are exactly what `mipsgen emit` makes from
//! the committed model: nobody edited `src/generated/` by hand, and nobody
//! changed the emitter without regenerating.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_docs_in_private_items
)]

use std::{fs, path::Path};

use mipsgen::{emit, model::Isa};

#[test]
fn generated_sources_match_the_model() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let isa: Isa =
        serde_json::from_str(&fs::read_to_string(root.join("gen/isa.json")).unwrap()).unwrap();
    let files = emit::emit(&isa).unwrap();
    assert!(files.len() >= 8, "{} files emitted", files.len());
    let mut stale = Vec::new();
    for (path, contents) in &files {
        let committed = fs::read_to_string(root.join(path)).unwrap_or_default();
        if committed != *contents {
            stale.push(path.clone());
        }
    }
    assert!(
        stale.is_empty(),
        "stale generated files (run `cargo run -p mipsgen -- emit --isa gen/isa.json`): {stale:?}"
    );

    // Every file under src/generated/ is one the emitter writes.
    let mut on_disk: Vec<String> = fs::read_dir(root.join("src/generated"))
        .unwrap()
        .map(|e| format!("src/generated/{}", e.unwrap().file_name().to_string_lossy()))
        .collect();
    on_disk.sort();
    let mut emitted: Vec<String> = files
        .iter()
        .map(|(p, _)| p.clone())
        .filter(|p| p.starts_with("src/generated/"))
        .collect();
    emitted.sort();
    assert_eq!(on_disk, emitted);
}

#[test]
fn emitting_twice_gives_the_same_bytes() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let isa: Isa =
        serde_json::from_str(&fs::read_to_string(root.join("gen/isa.json")).unwrap()).unwrap();
    assert_eq!(emit::emit(&isa).unwrap(), emit::emit(&isa).unwrap());
}
