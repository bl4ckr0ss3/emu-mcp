# emu-mcp

Unicorn Engine emulation and tracing MCP server with IDA Pro 9.x integration.

`emu-mcp` gives an MCP client a live CPU: load shellcode or a PE/ELF/Mach-O image, single-step or run until a stop address, snapshot and diff state, stub imports, recover decrypted strings, dump unpacked payloads, and export a Tenet `.trace` for IDA. An IDA plugin talks to the same engine over a local HTTP bridge.

Author: **BLACKROSE** (`bl4ckr0ss3`)  
License: MIT  
Version: **0.2.0**

## Features

| Area | What it does |
| --- | --- |
| CPU | x86 / x64 / ARM / ARM64 / MIPS sessions via Unicorn + Capstone |
| Loaders | Shellcode hex, PE, ELF, Mach-O via LIEF |
| Windows env | Synthetic TEB/PEB, `PEB_LDR_DATA` module lists, fake DLL PE export tables |
| API stubs | Win32 + CRT pack covering memory, loader, strings, network, process, anti-debug |
| Analysis | `diff_state` ASCII/UTF-16/entropy/magic, MZ/ELF/Mach-O scan, memory dump, crypto constants |
| Trace | Instruction/memory trace, hot-loop summary, Tenet export |
| IDA 9.x | `sync_from_idb`, `emulate_cursor`, repeatable comments, Tenet path |

## Architecture

```text
 MCP client (Cursor / Claude / Windsurf)
              |  stdio / streamable-http / SSE
              v
        +-----------+        +------------------+
        | mcp_server| -----> | Engine.dispatch  |
        +-----------+        +------------------+
                                      |
          +---------------------------+---------------------------+
          |                           |                           |
          v                           v                           v
   SessionManager              ApiStubber / winenv           analysis / tracer
   Unicorn sessions            TEB PEB fake DLLs             dump / crypto / Tenet
          ^
          |  HTTP JSON :8741
   IDA Pro 9.x plugin  (sync_from_idb <-> emulate_cursor)
```

```mermaid
flowchart LR
  Client[MCP client] --> MCP[mcp_server]
  IDA[IDA Pro 9.x plugin] --> Bridge[HTTP bridge :8741]
  MCP --> Engine
  Bridge --> Engine
  Engine --> Session[Unicorn session]
  Session --> WinEnv[TEB/PEB/fake DLLs]
  Session --> Stubs[ApiStubber]
  Session --> Analysis[diff / unpack / crypto]
```

## Install

Use Python 3.10 or newer. The package installs Unicorn, Capstone, LIEF and the MCP SDK.

Clone the repository and enter the project directory.

```sh
git clone https://github.com/bl4ckr0ss3/emu-mcp.git
cd emu-mcp
```

### Windows PowerShell

This example uses Python 3.13. Calling the virtual environment's executables
directly also works when script activation is disabled.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\emu-mcp.exe --doctor
```

For development, replace `install .` with `install -e ".[dev]"`.

### Linux and macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
emu-mcp --doctor
```

### Start the server

With the virtual environment on your `PATH`, run either command below.

```bash
emu-mcp                                          # stdio MCP + IDA bridge on 127.0.0.1:8741
emu-mcp --transport streamable-http --port 8000  # HTTP MCP at /mcp
```

### Check the installation

Run `emu-mcp --doctor` in the same environment your MCP client uses. It prints
the Python and package versions and checks that each runtime dependency loads,
including native libraries. It exits without starting the server or the IDA bridge.

Use `emu-mcp --doctor json` for scripts. The exit status is `0` if all imports
succeed and `1` if any dependency is missing or fails to load. The report lists
every dependency, so you can fix multiple errors at once. Both `--help` and
`--version` work even if you have only installed the package itself.

### Test a local MCP connection

Run an optional end-to-end check from the same environment.

```bash
emu-mcp --doctor --check-stdio
emu-mcp --doctor json --check-stdio
```

After checking imports, the command starts a temporary stdio server with the
IDA bridge disabled. It initializes the connection, sends a ping, then closes
the server. It opens no listening port and creates no emulation session.
The report includes the server identity, negotiated protocol and elapsed time
including startup and shutdown. The connection check has a 30-second timeout.

In JSON mode, check `ok` for the overall result and `stdio` for the connection
details. If a dependency fails to load, `stdio.skipped` is true. The command
returns 1 if any requested check fails. Plain `--doctor` still checks imports
only and preserves the original JSON format.

## MCP client config

Generate a local stdio configuration from the environment where you installed
`emu-mcp`. On Windows, substitute `.\.venv\Scripts\emu-mcp.exe` for `emu-mcp`
if the environment is inactive.

```bash
emu-mcp --print-config                         # JSON
emu-mcp --print-config toml                    # Codex
emu-mcp --print-config toml --ida-bridge --ida-port 9020
```

The command prints the current Python executable and its arguments. It exits
without editing files or starting services. If you move your virtual environment,
generate the configuration again.

| Client | Format | Where to merge the output |
| --- | --- | --- |
| Cursor | JSON | `.cursor/mcp.json` |
| Claude Desktop | JSON | `claude_desktop_config.json` |
| Windsurf | JSON | `~/.codeium/windsurf/mcp_config.json` |
| [Codex](https://learn.chatgpt.com/docs/extend/mcp?surface=cli) | TOML | `~/.codex/config.toml` or the project's `.codex/config.toml` |

For an existing JSON configuration, copy the `emu-mcp` entry into `mcpServers`.
For TOML, add or update the `[mcp_servers.emu-mcp]` table. Keep unrelated entries.

Generated entries disable the IDA bridge by default so multiple clients can run
at once. Add `--ida-bridge` to the generator command if you want a client to start
the bridge. Direct server launches still enable it by default.

### Claude Code

```bash
claude mcp add emu-mcp -- emu-mcp --transport stdio
```

### Streamable HTTP

For a separately running HTTP server, configure the endpoint manually.
The CLI rejects ports outside 0–65535 and matching host and nonzero port
settings for the MCP and IDA listeners. Port 0 requests an available port.

```json
{
  "mcpServers": {
    "emu-mcp": {
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

## Walkthrough: PEB-walking x64 shellcode

Windows x64 shellcode reads `gs:[0x60]`, walks `InMemoryOrderModuleList`, finds `kernel32.dll`, hashes exports with ROR13, calls `VirtualAlloc`, XOR-decrypts `EMU_WINEXEC_OK`, then calls `WinExec`.

```text
create_session   shellcode_hex=<peb walker> arch=x64 os=windows kind=shellcode
write_memory     0x10002000 <xor-5a ciphertext>
emulate_until    start=0x10000000 max_instructions=200000
get_api_log
```

`create_session`:

```json
{
  "session_id": "emu-1",
  "format": "shellcode",
  "arch": "x64",
  "os": "windows",
  "abi": "win64",
  "entry": "0x10000000",
  "image_base": "0x10000000",
  "pc": "0x10000000",
  "win_env": true,
  "ok": true
}
```

`emulate_until`:

```json
{
  "stop_reason": "until",
  "pc": "0xdead0000",
  "instructions": 3460,
  "fault": null
}
```

`get_api_log`:

```json
{
  "calls": [
    {
      "name": "VirtualAlloc",
      "address": "0x76101180",
      "args": ["0x0", "0x1000", "0x3000", "0x4"],
      "return_value": "0x50001000",
      "pc": "0x76101180",
      "caller_pc": "0x1000011d",
      "library": "kernel32.dll",
      "details": {"dwSize": 4096, "flProtect": "0x4"}
    },
    {
      "name": "WinExec",
      "address": "0x761011c0",
      "args": ["0x50001000", "0x1"],
      "return_value": "0x21",
      "pc": "0x761011c0",
      "caller_pc": "0x1000014f",
      "library": "kernel32.dll",
      "details": {"lpCmdLine": "EMU_WINEXEC_OK", "uCmdShow": 1}
    }
  ],
  "count": 2,
  "ok": true
}
```

x86 shellcode uses `fs:[0x30]` the same way. `IsDebuggerPresent` returns 0; `CheckRemoteDebuggerPresent` writes `*pbDebuggerPresent = 0` and returns 1.

## Walkthrough: XOR-unpacked PE, Tenet trace, IDA write-back

An XOR-encrypted PE32+ is written into `VirtualAlloc` memory, decrypted in place, scanned, dumped, then the same decryptor is synced from IDA and annotated.

```text
scan_unpacked_payloads   min_size=64
dump_memory_to_file      address=0x50001000 size=1024 output_path=/tmp/emu-mcp-unpacked.bin
sync_from_idb            cursor/function bytes from the IDB
emulate_cursor           start_ea/end_ea of the decryptor
```

`scan_unpacked_payloads`:

```json
{
  "count": 1,
  "payloads": [
    {
      "address": "0x50001000",
      "size": 8192,
      "format": "PE",
      "sha256": "ff810f941f1d9e5663c8b1b793d86a5bd4736a5aea87e9958f45fcbacd2ec871",
      "preview": "MZ.............................."
    }
  ]
}
```

`dump_memory_to_file`:

```json
{
  "path": "/tmp/emu-mcp-unpacked.bin",
  "address": "0x50001000",
  "size": 1024,
  "sha256": "d15439f5a914797de19c0f244d84fa5a92638dd9d2637904583afee4a21790b0",
  "md5": "ee9c4790426074ed9f2244d3345958c8",
  "magic": "PE/MZ",
  "preview": "MZ..............................",
  "ok": true
}
```

`sync_from_idb`:

```json
{
  "session_id": "emu-3",
  "arch": "x64",
  "entry": "0x10000000",
  "cursor": "0x10000000",
  "start_ea": "0x10000000",
  "end_ea": "0x1000001c"
}
```

`emulate_cursor`:

```json
{
  "stop_reason": "until",
  "decrypted_strings": [
    {
      "address": "0x10001000",
      "encoding": "ascii",
      "length": 13,
      "value": "HELLO_EMU_MCP"
    }
  ],
  "comments": [
    {
      "ea": "0x10001000",
      "text": "emu-mcp: ascii 'HELLO_EMU_MCP'",
      "repeatable": true
    }
  ],
  "tenet_trace_path": "/tmp/emu-mcp-i9u69ot0.trace"
}
```

Load the `.trace` in IDA with Tenet. Each line is one instruction delta; `rip`/`eip`/`pc` is present on every line.

## MCP tools

`session_id` is optional and defaults to the most recently used session. Addresses accept integers or hex strings.

| Tool | Purpose |
| --- | --- |
| `create_session` | Load shellcode or PE/ELF/Mach-O; `init_win_env` defaults true for Windows PE / `os=windows` |
| `list_sessions` / `close_session` / `get_session_info` | Session lifecycle |
| `list_symbols` / `list_imports` | Image symbols and import-to-stub bindings |
| `setup_windows_env` | Map TEB/PEB, LDR lists, and fake DLL export tables |
| `emulate_until` / `step` | Run until stop/breakpoint/limit, or step N instructions |
| `set_breakpoint` / `remove_breakpoint` / `list_breakpoints` | Execution breakpoints |
| `read_registers` / `write_registers` | GPR access |
| `read_memory` / `write_memory` / `map_memory` / `list_memory_regions` | Memory access |
| `search_memory` / `extract_strings` | Hex/ASCII/UTF-16 search and string recovery |
| `snapshot_create` / `snapshot_restore` / `snapshot_list` | Register + memory checkpoints |
| `diff_state` | Register/memory deltas with ASCII, UTF-16, entropy, and magic |
| `scan_unpacked_payloads` | Find embedded PE (`MZ` + `PE\0\0`), ELF, Mach-O |
| `dump_memory_to_file` | Write a buffer to disk; returns SHA-256, MD5, magic |
| `find_crypto_patterns` | AES S-box/Rcon, ChaCha20, SHA-256, MD5, CRC32, RC4 KSA, XOR/ROL/ROR loops |
| `stub_api` / `list_stubs` / `get_api_log` | Hook APIs and read the call log |
| `trace_start` / `trace_stop` / `trace_summary` / `export_tenet` | Trace and Tenet `.trace` |
| `disassemble` | Capstone listing |
| `sync_from_idb` / `emulate_cursor` | IDA cursor/function sync and annotated emulation |
| `ida_sync` / `ida_writeback` | Legacy IDA bridge operations |

Built-in Win32/CRT stubs include `VirtualAlloc`, `VirtualAllocEx`, `VirtualProtect`, `VirtualFree`, `HeapAlloc`, `HeapReAlloc`, `HeapFree`, `GetProcessHeap`, `LocalAlloc`, `GlobalAlloc`, `NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `malloc`, `calloc`, `realloc`, `free`, `LoadLibraryA/W/ExA/ExW`, `GetModuleHandleA/W`, `GetProcAddress`, `memcpy`, `memmove`, `memset`, `strlen`, `wcslen`, `strcpy`, `strncpy`, `strcmp`, `lstrlenA/W`, `lstrcpyA`, `RtlMoveMemory`, `RtlZeroMemory`, `InternetOpenA/W`, `InternetConnectA`, `InternetOpenUrlA`, `HttpOpenRequestA`, `HttpSendRequestA`, `WinHttpOpen`, `WinHttpConnect`, `WSAStartup`, `socket`, `connect`, `CreateProcessA/W`, `WinExec`, `GetTickCount`, `GetTickCount64`, `Sleep`, `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `GetLastError`, `SetLastError`.

## IDA Pro 9.x plugin

1. Start `emu-mcp` so the bridge is listening on `http://127.0.0.1:8741`.
2. Copy `ida_plugin/emu_mcp_ida.py` and `ida_plugin/emu_mcp_protocol.py` into IDA's `plugins/` directory.
3. Actions:
   - `emu-mcp: Sync IDB to emulator`
   - `Emu-MCP: Emulate current function` — syncs cursor/function, emulates, applies repeatable comments at decrypted strings and API call sites, prints a summary
   - `emu-mcp: Emulate from cursor`
   - `Emu-MCP: Export & load Tenet trace` — writes a `.trace` and prints the path
   - `emu-mcp: Write back strings/comments`

Bridge endpoints:

- `GET /health`
- `POST /ida/sync_from_idb`
- `POST /ida/emulate_cursor`
- `POST /v1/ida/sync`
- `POST /v1/ida/emulate`
- `POST /v1/ida/writeback`
- `POST /v1/rpc`

Protocol helpers in `emu_mcp_protocol.py` have no `idaapi` dependency and are unit-tested.

## Tests

Install the development dependencies in your virtual environment first.

```bash
python -m pip install -e ".[dev]"
python -m pytest -v
```

The suite executes real x86, x86-64, and ARM64 machine code: PEB walks, ROR13 API hashing, XOR decryption, unpacker dumps, crypto constants, MCP transports, and IDA bridge/plugin sync.

## Layout

```text
src/emu_mcp/     engine, loader, session, winenv, stubs, analysis, tracer, MCP, HTTP bridge
ida_plugin/      IDA Pro 9.x plugin and protocol helpers
tests/           pytest suite with assembled samples and PE/ELF/Mach-O fixtures
```

## License

MIT © 2026 BLACKROSE (`bl4ckr0ss3`)
