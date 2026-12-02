# MCP server guide

`mdstn-cipher mcp` exposes the cipher file and key operations to AI assistants
through the [Model Context Protocol](https://modelcontextprotocol.io/). It is a
local stdio server: the client starts the process, writes one JSON-RPC 2.0
message per line to stdin, and reads one response per line from stdout. The
supported protocol versions are `2025-06-18` and `2024-11-05`. Only protocol
messages go to stdout; logs and diagnostics go to stderr.

## Start the server

Run the `mcp` subcommand. The process stays in the foreground until the client
closes stdin or sends SIGINT/SIGTERM:

```sh
mdstn-cipher mcp
```

The global `--db` flag selects the key database, which defaults to
`~/.mdstn/cipher.db`. Pass it before the subcommand when a client should use a
specific store:

```sh
mdstn-cipher --db /path/to/cipher.db mcp
```

The server never writes a caller-chosen path for key export: `export_key`
returns public metadata in the tool result. `encrypt_file` and `decrypt_file`
use their normal `.mdstn` paths and never replace an existing file.

## Client configuration

Most MCP clients accept an `mcpServers` JSON object. Point `command` at the
installed binary and pass `mcp` as the only argument:

```json
{
  "mcpServers": {
    "cipher": {
      "command": "mdstn-cipher",
      "args": ["mcp"]
    }
  }
}
```

If the client should use a dedicated key store, include the global flag before
the subcommand:

```json
{
  "mcpServers": {
    "cipher": {
      "command": "mdstn-cipher",
      "args": ["--db", "/home/you/.mdstn/cipher.db", "mcp"]
    }
  }
}
```

Use an absolute path to the binary when the client does not inherit your shell
`PATH`. The server does not need network access for local file operations;
`lookup_key` is the exception because it queries the key directory.

## Tools

The table lists every tool the server registers. "Required inputs" is exactly
the `required` array of the tool's input schema; all other inputs are optional.

<!-- mcp-tools -->
| Tool | Required inputs | What it does |
|---|---|---|
| `encrypt_file` | `file_path` | Encrypt a file to `<file_path>.mdstn` using an X25519 recipient (`for_email`) or a file password (`passphrase`). Never replaces an existing file. |
| `decrypt_file` | `file_path` | Decrypt a `.mdstn` file to its path without `.mdstn`, or `<file_path>.decrypted`; the sender's file name is returned, never used as a path. Accepts `passphrase` for password files and `recovery_passphrase` for headless key unwrapping. Never replaces an existing file. |
| `list_keys` | none | List all encryption keys with their public metadata. |
| `export_key` | `key_id` | Return the public part of a key (ID, type, fingerprint, public key) in the tool result. Writes no file. |
| `get_status` | none | Return Cipher status and configuration for the server's key store. |
| `lookup_key` | `email` | Look up a public key by email through the CKD discovery chain. |
| `import_key` | `public_key` | Import a base64 X25519 public key, with optional `alias` and `type` (default `x25519`). |

## Security notes

MCP deliberately has **no key-create or key-delete tool**. Key creation shows a
24-word recovery phrase, which must not enter an AI transcript, and a prompt
injection must not be able to destroy keys. Create and delete keys with the CLI
(`mdstn-cipher keys create`, `mdstn-cipher keys delete`) in a trusted session.

`encrypt_file` and `decrypt_file` never replace an existing file. They also
refuse output paths in the key-database folder. Treat any tool call as
untrusted input: the server validates required arguments and returns an error
result rather than panicking, but the host should still ask before running
operations on sensitive paths.

For directory lookups, the server uses the same discovery and signature checks
as the CLI. It does not bypass key-directory integrity failures, and it never
returns wrapped private key material.

## Related documentation

- [CLI guide](cli.md) for non-interactive secrets, exit codes, and key
  management.
- [SDK guide](sdk-guide.md) for the Go facade.
- [Key-directory protocol](ckd-protocol.md) for discovery and response
  verification.