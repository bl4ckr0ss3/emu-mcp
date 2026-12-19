# emu-mcp

Unicorn Engine emulation and tracing MCP server with IDA Pro 9.x integration.

`emu-mcp` gives an MCP client (Cursor, Claude Desktop, or any stdio/HTTP host) a live CPU: load shellcode or a PE/ELF/Mach-O image, single-step or run until a stop address, snapshot and diff state, stub imports, recover decrypted strings, and export a Tenet `.trace` for IDA. An IDA plugin talks to the same engine over a local HTTP bridge so analysis can move between the disassembler and the emulator without copy-paste.

Author: **BLACKROSE** (`bl4ckr0ss3`)  
License: MIT

## Why this exists

Static disassembly stops at encrypted buffers, packed stubs, and flattened dispatchers. `emu-mcp` runs those paths under Unicorn with Capstone visibility, LIEF loaders, and a tool surface an agent can call directly:

- multi-session x86 / x64 / ARM / ARM64 / MIPS emulation
- snapshots and `diff_state` for unpacking and string decryption
- import/API stubs with a call log
- instruction traces and Tenet export
- IDA 9.x push/emulate/write-back

## Install

Python 3.10+:

```bash
git clone https://github.com/bl4ckr0ss3/emu-mcp.git
cd emu-mcp
python3 -m pip install -e ".[dev]"
emu-mcp --help
```

Runtime dependencies: `unicorn`, `capstone`, `lief`, and the official `mcp` SDK.

## Quickstart

```bash
# MCP over stdio (default) plus the IDA bridge on 127.0.0.1:8741
emu-mcp

# Streamable HTTP MCP on http://127.0.0.1:8000/mcp
emu-mcp --transport streamable-http --host 127.0.0.1 --port 8000

# Legacy SSE transport
emu-mcp --transport sse --port 8000
```

`--transport http` is an alias for `streamable-http`. Logs go to stderr so stdio MCP stays clean.

## MCP client config

### Cursor (stdio)

`.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "emu-mcp": {
      "command": "emu-mcp",
      "args": ["--transport", "stdio"]
    }
  }
}
```

### Claude Desktop (stdio)

`claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "emu-mcp": {
      "command": "emu-mcp",
      "args": ["--transport", "stdio"]
    }
  }
}
```

### Streamable HTTP

Start the server with `--transport streamable-http`, then point the client at `/mcp`:

```json
{
  "mcpServers": {
    "emu-mcp": {
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

### SSE

```json
{
  "mcpServers": {
    "emu-mcp": {
      "url": "http://127.0.0.1:8000/sse"
    }
  }
}
```

Use an absolute path to `emu-mcp` if the host's `PATH` does not include your virtualenv.

## MCP tools

`session_id` is optional and defaults to the most recently used session. Addresses accept integers or hex strings.

| Tool | Purpose |
| --- | --- |
| `create_session` | Load shellcode hex or a PE/ELF/Mach-O path/bytes; auto-detect arch; map segments; init stack/TEB/entry |
| `list_sessions` | List live sessions |
| `close_session` | Tear down a session |
| `get_session_info` | Arch, ABI, entry, PC, import/symbol counts |
| `list_symbols` / `list_imports` | Image symbols and import-to-stub bindings |
| `emulate_until` | Run from `start` until `end`/`stop`, breakpoint, `max_instructions`, or `timeout_ms` |
| `step` | Step N instructions; returns Capstone disassembly and changed registers |
| `set_breakpoint` / `remove_breakpoint` / `list_breakpoints` | Execution breakpoints |
| `read_registers` / `write_registers` | GPR access |
| `read_memory` / `write_memory` / `map_memory` | Memory access; writes auto-map pages |
| `list_memory_regions` | Labeled regions (image, stack, heap, TEB, stubs) |
| `search_memory` | Hex pattern (`??` wildcards) or ASCII/UTF-16 string |
| `extract_strings` | ASCII and UTF-16LE strings from mapped memory |
| `snapshot_create` / `snapshot_restore` / `snapshot_list` | Full register + memory checkpoints |
| `diff_state` | Register and memory deltas versus a snapshot |
| `stub_api` | Hook an import or address with a built-in or constant-return stub |
| `list_stubs` | Installed stubs |
| `get_api_log` | Recorded stub calls, arguments, return values |
| `trace_start` / `trace_stop` / `trace_summary` | Instruction counts, BB/address hits, hot loops/dispatchers |
| `export_tenet` | Tenet `.trace` text (`reg=val,mr=addr:hex,mw=addr:hex`) |
| `disassemble` | Capstone listing at an address or PC |
| `ida_sync` / `ida_writeback` | Same operations the IDA plugin uses |

Built-in stubs: `VirtualAlloc`, `VirtualFree`, `HeapAlloc`, `malloc`, `calloc`, `free`, `memcpy`, `memset`, `strlen`, `GetProcAddress`, `LoadLibraryA`, `LoadLibraryW`.

## IDA Pro 9.x plugin

1. Start the server so the bridge is up: `emu-mcp` (bridge default `http://127.0.0.1:8741`).
2. Copy `ida_plugin/emu_mcp_ida.py` **and** `ida_plugin/emu_mcp_protocol.py` into IDA's `plugins/` directory.
3. In IDA: **Edit → Plugins → emu-mcp**, or the registered actions:
   - `emu-mcp: Sync IDB to emulator` — push segments, bytes, image base, and cursor
   - `emu-mcp: Emulate current function` — snapshot, run the function, write back strings
   - `emu-mcp: Emulate from cursor`
   - `emu-mcp: Write back strings/comments`

Write-back applies repeatable comments and `str_*` names at recovered string addresses. Protocol helpers live in `emu_mcp_protocol.py` and are unit-tested without IDA.

Bridge endpoints (JSON):

- `GET /health`
- `POST /v1/ida/sync`
- `POST /v1/ida/emulate`
- `POST /v1/ida/writeback`
- `POST /v1/rpc` `{ "method": "...", "params": { ... } }`

## Workflow: decrypt strings, then open the trace in Tenet

XOR decoder at `0x10000000`, ciphertext at `0x10001000`:

```text
create_session  shellcode_hex=<decryptor> arch=x64 base=0x10000000
write_memory    0x10001000 <ciphertext hex>
snapshot_create
emulate_until   start=0x10000000 end=<addr after last insn>
diff_state      <snapshot_id>          # mutated bytes are the plaintext
extract_strings min_length=4           # HELLO_EMU_MCP
search_memory   ascii=HELLO_EMU_MCP
```

The same sequence recovers stack strings (`TENET_OK` built with `mov dword [rsp+…]`).

Tenet:

```text
trace_start
emulate_until   start=… end=…
trace_stop
export_tenet    path=sample.trace
trace_summary                         # hot loops / dispatcher candidates
```

Load `sample.trace` in IDA with the Tenet plugin. Each line is one instruction delta; `rip`/`eip`/`pc` is present on every line.

## Workflow: packed sample / API stubs

```text
create_session  path=sample.exe
stub_api        VirtualAlloc
stub_api        memcpy
emulate_until   start=<entry or unpack stub> end=<OEP candidate> max_instructions=5000000
get_api_log                           # allocations and copies
diff_state      <pre-run snapshot>    # newly written pages are the unpacked image
extract_strings
export_tenet
```

For a PE/ELF, imports are stubbed automatically when the loader can resolve IAT/GOT slots. `GetProcAddress` returns a stub address so subsequent calls stay inside the emulator.

## Tests

```bash
python3 -m pytest
```

The suite executes real x86-64 and ARM64 machine code: XOR decryption, stack strings + Tenet export, `malloc`/`VirtualAlloc` + `memcpy` stubs, snapshot rollback, MCP tool calls (in-memory and stdio), and IDA bridge/plugin sync.

## Layout

```text
src/emu_mcp/     engine, loader, session manager, stubs, tracer, MCP, HTTP bridge
ida_plugin/      IDA Pro 9.x plugin and protocol helpers
tests/           pytest suite with assembled samples and PE/ELF/Mach-O fixtures
```

## License

MIT © 2026 BLACKROSE (`bl4ckr0ss3`)
