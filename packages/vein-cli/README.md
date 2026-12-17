# vein-cli

Official npm CLI wrapper for **[Vein](https://ifnuu01.github.io/Vein/)** - local HTTP & PostgreSQL wire proxy, live flow canvas, 47 runtime checks, and 8-tool MCP audit bridge.

This lightweight wrapper automatically downloads and verifies (SHA256) the prebuilt native Rust binary for your platform from [GitHub Releases](https://github.com/ifnuu01/Vein/releases) so you can run `vein` without installing a Rust toolchain.

## Usage

```bash
# Run directly with npx
npx vein-cli start --upstream http://127.0.0.1:3000 --pg-upstream 127.0.0.1:5432

# Or install globally
npm install -g vein-cli
vein status
vein mcp --print-config
```

## Supported Platforms

- Windows (`x86_64`)
- macOS (`arm64` / Apple Silicon & `x86_64` / Intel)
- Linux (`x86_64` & `arm64`)

For other architectures, build directly from source:

```bash
cargo install --git https://github.com/ifnuu01/Vein vein-cli
```

## Links

- Website: https://ifnuu01.github.io/Vein/
- Repository: https://github.com/ifnuu01/Vein
- Releases: https://github.com/ifnuu01/Vein/releases
