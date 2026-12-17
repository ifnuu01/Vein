#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::ExitCode;
use tempfile::tempdir;
use vein_cli::dev_wrapper::{
    DatabaseUrlSource, DevOptions, discover_database_url, format_startup_banner,
    rewrite_postgres_url_to_proxy, run_dev_command,
};

#[test]
fn rewrites_postgres_urls_preserving_encoded_credentials_db_and_query_params() {
    let src = "postgresql://app_user:p%40ss%2Fword@db.internal.local:5432/prod_db?sslmode=require&schema=public";
    let rewritten = rewrite_postgres_url_to_proxy(src, 15433).expect("rewrite valid url");
    assert_eq!(
        rewritten,
        "postgresql://app_user:p%40ss%2Fword@127.0.0.1:15433/prod_db?sslmode=require&schema=public"
    );

    let short = rewrite_postgres_url_to_proxy("postgres://localhost/mydb", 5433)
        .expect("rewrite short url");
    assert_eq!(short, "postgres://127.0.0.1:5433/mydb");

    assert!(rewrite_postgres_url_to_proxy("mysql://localhost:3306/app", 5433).is_err());
}

#[test]
fn startup_banner_masks_database_passwords() {
    let secret_pw = "UltraSecretPass_9988!";
    let db = format!("postgresql://admin:{secret_pw}@db.example.com:5432/orders?sslmode=require");
    let banner = format_startup_banner(
        "http://127.0.0.1:4711/?token=tok",
        4710,
        5433,
        Some(&db),
        Some("http://127.0.0.1:3000"),
    );
    assert!(
        !banner.contains(secret_pw),
        "raw password leaked in startup banner: {banner}"
    );
    assert!(banner.contains("db.example.com:5432/orders"));
}

#[test]
fn dotenv_discovery_is_strictly_read_only() {
    let dir = tempdir().expect("tempdir");
    let env_path = dir.path().join(".env");
    let original = "# local dev\nexport DATABASE_URL=\"postgres://u:secret@127.0.0.1:5432/app\"\n";
    std::fs::write(&env_path, original).expect("write .env");

    let found = discover_database_url(
        dir.path(),
        Some("postgres://cli:pass@localhost:5432/cli_db"),
    )
    .expect("cli override wins");
    assert_eq!(found.source, DatabaseUrlSource::CliFlag);

    let from_file = discover_database_url(dir.path(), None);
    if let Some(found_file) = from_file
        && let DatabaseUrlSource::EnvFile(name) = found_file.source
    {
        assert_eq!(name, ".env");
        assert_eq!(found_file.raw_url, "postgres://u:secret@127.0.0.1:5432/app");
    }

    let after = std::fs::read_to_string(&env_path).expect("re-read .env");
    assert_eq!(after, original, ".env must never be modified on disk");
}

#[tokio::test]
async fn dev_wrapper_injects_rewritten_env_propagates_exit_codes_and_cleans_up() {
    let ws = tempdir().expect("ws");
    let global = tempdir().expect("global");
    let env_dump = ws.path().join("child_env.txt");
    let orig_db = "postgresql://dev:s3cr3t@127.0.0.1:5432/vein_app?sslmode=disable";

    std::fs::write(ws.path().join(".env"), format!("DATABASE_URL={orig_db}\n"))
        .expect("write .env");

    #[cfg(target_os = "windows")]
    let ok_cmd = vec![
        "powershell".to_owned(),
        "-NoProfile".to_owned(),
        "-Command".to_owned(),
        format!(
            "\"DB=$env:DATABASE_URL`nUI=$env:VEIN_UI_URL`nHTTP=$env:VEIN_HTTP_PROXY_URL\" | Set-Content -LiteralPath '{}'",
            env_dump.display()
        ),
    ];
    #[cfg(not(target_os = "windows"))]
    let ok_cmd = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        format!(
            "printf 'DB=%s\nUI=%s\nHTTP=%s\n' \"$DATABASE_URL\" \"$VEIN_UI_URL\" \"$VEIN_HTTP_PROXY_URL\" > \"{}\"",
            env_dump.display()
        ),
    ];

    let code = run_dev_command(DevOptions {
        start_dir: ws.path().to_path_buf(),
        command: ok_cmd,
        http_port: Some(0),
        pg_port: Some(0),
        ui_port: Some(0),
        target_http: Some("http://127.0.0.1:3000".to_owned()),
        database_url: Some(orig_db.to_owned()),
        no_open: true,
        insecure_upstream: false,
        global_vein_dir: Some(global.path().to_path_buf()),
        home_dir_override: Some(global.path().to_path_buf()),
    })
    .await
    .expect("run_dev_command exit 0");
    assert_eq!(code, ExitCode::SUCCESS);

    let dumped = std::fs::read_to_string(&env_dump).expect("read child env dump");
    assert!(
        dumped.contains("DB=postgresql://dev:s3cr3t@127.0.0.1:")
            && !dumped.contains(":5432/vein_app"),
        "expected rewritten DATABASE_URL pointing to proxy port, got: {dumped}"
    );
    assert!(
        dumped.contains("?sslmode=disable"),
        "lost query string: {dumped}"
    );
    assert!(
        dumped.contains("UI=http://127.0.0.1:"),
        "missing VEIN_UI_URL: {dumped}"
    );
    assert!(
        dumped.contains("HTTP=http://127.0.0.1:"),
        "missing VEIN_HTTP_PROXY_URL: {dumped}"
    );
    assert!(
        !ws.path().join(".vein").join("daemon.json").exists(),
        "daemon.json must be cleaned up on exit"
    );

    // Non-zero exit code propagation
    #[cfg(target_os = "windows")]
    let fail_cmd = vec!["cmd".to_owned(), "/C".to_owned(), "exit 42".to_owned()];
    #[cfg(not(target_os = "windows"))]
    let fail_cmd = vec!["sh".to_owned(), "-c".to_owned(), "exit 42".to_owned()];

    let fail_code = run_dev_command(DevOptions {
        start_dir: ws.path().to_path_buf(),
        command: fail_cmd,
        http_port: Some(0),
        pg_port: Some(0),
        ui_port: Some(0),
        target_http: None,
        database_url: None,
        no_open: true,
        insecure_upstream: false,
        global_vein_dir: Some(global.path().to_path_buf()),
        home_dir_override: Some(global.path().to_path_buf()),
    })
    .await
    .expect("run_dev_command should return child exit code");
    assert_eq!(fail_code, ExitCode::from(42));

    // Missing child executable returns Err and cleans up daemon cleanly
    let enoent = run_dev_command(DevOptions {
        start_dir: ws.path().to_path_buf(),
        command: vec!["__definitely_nonexistent_vein_child_bin__".to_owned()],
        http_port: Some(0),
        pg_port: Some(0),
        ui_port: Some(0),
        target_http: None,
        database_url: None,
        no_open: true,
        insecure_upstream: false,
        global_vein_dir: Some(global.path().to_path_buf()),
        home_dir_override: Some(global.path().to_path_buf()),
    })
    .await;
    assert!(enoent.is_err());
    assert!(!ws.path().join(".vein").join("daemon.json").exists());
}
