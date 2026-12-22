"""Top-level CLI & MCP entrypoint for System2Tool."""
from system2tool.adapters import build_cli

if __name__ == "__main__":
    cli = build_cli()
    cli()
