use std::env;

fn main() {
    // Ensure Tauri ACL is regenerated when permissions or capabilities change.
    // Without this, cargo incremental builds may skip tauri-build and embed
    // stale ACL tables that miss newly added permission entries.
    println!("cargo:rerun-if-changed=permissions");
    println!("cargo:rerun-if-changed=capabilities");

    maybe_override_tauri_config_for_local_builds();
    tauri_build::build();
}

fn maybe_override_tauri_config_for_local_builds() {
    let profile = env::var("PROFILE").unwrap_or_default();
    let skip_resources = env::var("TAURI_SKIP_RESOURCES").is_ok() || profile != "release";

    if !skip_resources {
        return;
    }

    // The Tauri CLI injects its own `--config` patch through TAURI_CONFIG, and
    // tauri-build merges that env into the parsed config. Replacing the env
    // outright would drop the CLI patch (the portable build passes
    // `app.appDirectoriesOverride` this way), so merge into whatever the CLI
    // left behind instead.
    let mut merged = match env::var("TAURI_CONFIG") {
        Ok(existing) => serde_json::from_str::<serde_json::Value>(&existing).unwrap_or_else(|_| {
            println!("cargo:warning=Ignoring unparsable TAURI_CONFIG override");
            serde_json::json!({})
        }),
        Err(_) => serde_json::json!({}),
    };
    if !merged.is_object() {
        merged = serde_json::json!({});
    }
    let bundle = merged
        .as_object_mut()
        .expect("checked as an object above")
        .entry("bundle")
        .or_insert_with(|| serde_json::json!({}));
    if !bundle.is_object() {
        *bundle = serde_json::json!({});
    }
    // Keep sidecars enabled for local/debug builds so the desktop host can
    // exercise the same core process launch path as packaged builds.
    bundle["resources"] = serde_json::json!([]);

    match serde_json::to_string(&merged) {
        Ok(json) => {
            env::set_var("TAURI_CONFIG", json);
            println!("cargo:warning=TAURI resources disabled for local build");
        }
        Err(err) => {
            println!("cargo:warning=Failed to serialize TAURI_CONFIG override: {err}");
        }
    }
}
