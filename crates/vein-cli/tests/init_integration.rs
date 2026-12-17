#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::process::Command;
use tempfile::TempDir;
use vein_cli::init::{DetectedStack, InitError, InitOptions, detect_stack, run_init_in_dir};
use vein_core::config::VeinConfig;

fn assert_init_generates_valid_config(dir: &TempDir, expected_primary: DetectedStack) -> String {
    let outcome = run_init_in_dir(&InitOptions {
        dir: dir.path().to_path_buf(),
        force: false,
        yes: true,
    })
    .expect("vein init should succeed");
    assert_eq!(outcome.report.primary, expected_primary);

    let yaml = fs::read_to_string(&outcome.config_path).expect("read generated vein.yml");
    VeinConfig::from_yaml_str(&yaml).expect("generated vein.yml must parse cleanly");
    outcome.summary
}

#[test]
fn detects_each_supported_stack_and_generates_valid_config() {
    // Prisma
    let prisma_dir = TempDir::new().unwrap();
    fs::write(
        prisma_dir.path().join("package.json"),
        r#"{"dependencies":{"@prisma/client":"^5.0.0"},"scripts":{"dev":"next dev"}}"#,
    )
    .unwrap();
    let prisma_out = assert_init_generates_valid_config(&prisma_dir, DetectedStack::Prisma);
    assert!(prisma_out.contains("$extends"));
    assert!(prisma_out.contains("vein dev -- npm run dev"));

    // Drizzle
    let drizzle_dir = TempDir::new().unwrap();
    fs::write(
        drizzle_dir.path().join("package.json"),
        r#"{"dependencies":{"drizzle-orm":"^0.30.0","pg":"^8.11.0"}}"#,
    )
    .unwrap();
    let report = detect_stack(drizzle_dir.path());
    assert_eq!(report.primary, DetectedStack::Drizzle);
    assert!(report.detected.contains(&DetectedStack::NodePostgres));
    let drizzle_out = assert_init_generates_valid_config(&drizzle_dir, DetectedStack::Drizzle);
    assert!(drizzle_out.contains("drizzle-orm"));

    // TypeORM
    let typeorm_dir = TempDir::new().unwrap();
    fs::write(
        typeorm_dir.path().join("package.json"),
        r#"{"dependencies":{"typeorm":"^0.3.20"}}"#,
    )
    .unwrap();
    let typeorm_out = assert_init_generates_valid_config(&typeorm_dir, DetectedStack::TypeOrm);
    assert!(typeorm_out.contains("createQueryBuilder"));

    // node-postgres (pg)
    let pg_dir = TempDir::new().unwrap();
    fs::write(
        pg_dir.path().join("package.json"),
        r#"{"dependencies":{"pg":"^8.12.0"}}"#,
    )
    .unwrap();
    let pg_out = assert_init_generates_valid_config(&pg_dir, DetectedStack::NodePostgres);
    assert!(pg_out.contains("pool.query"));

    // SQLAlchemy
    let py_dir = TempDir::new().unwrap();
    fs::write(
        py_dir.path().join("pyproject.toml"),
        "[project]\ndependencies = [\"fastapi>=0.111\", \"SQLAlchemy>=2.0\"]\n",
    )
    .unwrap();
    let py_out = assert_init_generates_valid_config(&py_dir, DetectedStack::SqlAlchemy);
    assert!(py_out.contains("before_cursor_execute"));
    assert!(py_out.contains("vein dev -- uvicorn main:app --reload"));

    // Go pgx
    let go_dir = TempDir::new().unwrap();
    fs::write(
        go_dir.path().join("go.mod"),
        "module example.com/app\n\nrequire github.com/jackc/pgx/v5 v5.6.0\n",
    )
    .unwrap();
    let go_out = assert_init_generates_valid_config(&go_dir, DetectedStack::Pgx);
    assert!(go_out.contains("withVeinComment"));
    assert!(go_out.contains("vein dev -- go run ."));

    // Generic fallback
    let empty_dir = TempDir::new().unwrap();
    let gen_out = assert_init_generates_valid_config(&empty_dir, DetectedStack::Generic);
    assert!(gen_out.contains("traceparent"));
}

#[test]
fn non_destructive_without_force_and_overwrites_with_force() {
    let dir = TempDir::new().unwrap();
    let config_path = dir.path().join("vein.yml");
    let custom_bytes = b"ports:\n  http: 4999\n";
    fs::write(&config_path, custom_bytes).unwrap();

    let err = run_init_in_dir(&InitOptions {
        dir: dir.path().to_path_buf(),
        force: false,
        yes: true,
    })
    .expect_err("must refuse overwriting existing vein.yml without --force");
    assert!(matches!(err, InitError::AlreadyExists(_)));
    assert_eq!(fs::read(&config_path).unwrap(), custom_bytes);

    let outcome = run_init_in_dir(&InitOptions {
        dir: dir.path().to_path_buf(),
        force: true,
        yes: true,
    })
    .expect("must overwrite with --force");
    assert!(outcome.overwritten);
    let updated = fs::read_to_string(&config_path).unwrap();
    VeinConfig::from_yaml_str(&updated).unwrap();
}

#[test]
fn invalid_json_package_falls_back_to_generic_without_panic() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("package.json"), "{ this is not valid json").unwrap();

    let outcome = run_init_in_dir(&InitOptions {
        dir: dir.path().to_path_buf(),
        force: false,
        yes: true,
    })
    .expect("malformed package.json should gracefully fallback");

    assert_eq!(outcome.report.primary, DetectedStack::Generic);
    assert!(
        outcome
            .report
            .warnings
            .iter()
            .any(|w| w.contains("invalid JSON"))
    );
    VeinConfig::from_yaml_str(&fs::read_to_string(&outcome.config_path).unwrap()).unwrap();
}

#[test]
fn cli_binary_init_returns_nonzero_when_existing_without_force() {
    let dir = TempDir::new().unwrap();
    let config_path = dir.path().join("vein.yml");
    fs::write(&config_path, "ports:\n  http: 4888\n").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_vein"))
        .arg("init")
        .current_dir(dir.path())
        .output()
        .expect("spawn vein init");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--force"));
    assert_eq!(
        fs::read_to_string(&config_path).unwrap(),
        "ports:\n  http: 4888\n"
    );
}
