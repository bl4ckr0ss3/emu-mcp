"""Win32/CRT stub pack coverage for memory, loader, anti-debug, and logging."""

from __future__ import annotations

BASE = 0x10000000


def test_win32_crt_stub_pack_handlers(engine) -> None:
    info = engine.create_session(
        shellcode_hex="90",
        arch="x64",
        base=hex(BASE),
        os="windows",
        kind="shellcode",
    )
    sid = info["session_id"]
    session = engine.manager.get(sid)
    stubber = session.stubber

    heap = stubber._get_process_heap([])
    assert heap != 0
    block = stubber._heap_alloc([heap, 0x8, 32])
    assert block != 0
    grown = stubber._heap_realloc([heap, 0, block, 64])
    assert grown != 0
    assert stubber._heap_free([heap, 0, grown]) == 1

    local = stubber._local_alloc([0x40, 16])
    global_ = stubber._global_alloc([0, 16])
    assert local and global_

    old_prot = 0x10006000
    engine.map_memory(old_prot, 0x1000, session_id=sid)
    assert stubber._virtual_protect([BASE, 0x1000, 0x40, old_prot]) == 1

    src = 0x10006100
    dst = 0x10006200
    engine.write_memory(src, b"abc\x00".hex(), session_id=sid)
    engine.map_memory(dst, 0x100, session_id=sid)
    assert stubber._strcpy([dst, src]) == dst
    assert stubber._strlen([dst]) == 3
    wide = 0x10006300
    engine.write_memory(wide, "Hi".encode("utf-16le").hex() + "0000", session_id=sid)
    assert stubber._wcslen([wide]) == 2
    stubber._rtl_zero_memory([dst, 4])
    assert session.read_memory_raw(dst, 4) == b"\x00\x00\x00\x00"

    kernel32 = session.win_env.dlls["kernel32.dll"].base
    assert stubber._get_module_handle_a([0]) == session.image.image_base
    name = 0x10006400
    engine.write_memory(name, b"kernel32.dll\x00".hex(), session_id=sid)
    assert stubber._get_module_handle_a([name]) == kernel32

    assert stubber._is_debugger_present([]) == 0
    flag = 0x10006500
    engine.map_memory(flag, 0x1000, session_id=sid)
    engine.write_memory(flag, b"\xff\xff\xff\xff".hex(), session_id=sid)
    assert stubber._check_remote_debugger_present([0xFFFFFFFF, flag]) == 1
    assert session.read_memory_raw(flag, 4) == b"\x00\x00\x00\x00"

    stubber._set_last_error([5])
    assert stubber._get_last_error([]) == 5
    ticks = stubber._get_tick_count([])
    assert ticks > 0
    stubber._sleep([10])

    agent = 0x10006600
    engine.write_memory(agent, b"Mozilla/5.0\x00".hex(), session_id=sid)
    handle = stubber._internet_open_a([agent, 0, 0, 0, 0])
    assert handle != 0
    cmd = 0x10006700
    engine.write_memory(cmd, b"calc.exe\x00".hex(), session_id=sid)
    assert stubber._win_exec([cmd, 1]) > 31
