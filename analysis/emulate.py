"""Runs Microsoft's own _CheckAllowForeground machine code in a user-mode CPU
emulator (Unicorn) and counts token references taken versus released.

Nothing runs on the real CPU or in the kernel. Kernel imports and helper
functions are replaced by small stubs; the control flow under test is the
original code from the binary.

  pip install unicorn pefile
  python -I emulate.py --cdb <cdb.exe> --work <same dir as analyze_win32kfull.py> 8246 8328 9974 10075
  python -I emulate.py --cdb <cdb.exe> --work <dir> --timeouts --base C:\\Windows\\System32\\win32kbase.sys 9974

Run analyze_win32kfull.py for the same revisions first (it downloads the binaries).
"""
import argparse, os, re, shutil, struct, subprocess, sys

import pefile
from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8,
                               UC_X86_REG_RSP, UC_X86_REG_RIP)

SYMBOLS = "https://msdl.microsoft.com/download/symbols"
TARGET = "CForegroundLaunch::_CheckAllowForeground"
HEAP, STACK, STUBS, DONE = 0x20000000, 0x30000000, 0x50000000, 0x60000000
KUSER, FAKE_KUSER = 0xFFFFF78000000000, 0x70000000
SYSTEM_LUID, USER_LUID = 0x3E7, 0x12345


def symbols(cdb, binary, work, module):
    """address -> name for every public symbol of a module (cdb 'x')."""
    path = "srv*%s*%s" % (os.path.join(work, "sym"), SYMBOLS)
    out = subprocess.run([cdb, "-z", binary, "-y", path, "-c", ".reload /f; x %s!*; q" % module],
                         capture_output=True, text=True, errors="replace", timeout=900).stdout
    table = {}
    for m in re.finditer(r"^([0-9a-f]{8})`([0-9a-f]{8})\s+%s!(.+?)(?:\s+\(.*)?(?:\s+=.*)?$" % module, out, re.M):
        table.setdefault(int(m.group(1) + m.group(2), 16), m.group(3).strip())
    if not table:
        raise SystemExit("no symbols for %s" % binary)
    return table


class Machine:
    def __init__(self):
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        for base, size in ((HEAP, 0x200000), (STACK, 0x100000), (STUBS, 0x100000), (DONE, 0x1000), (FAKE_KUSER, 0x1000)):
            self.uc.mem_map(base, size)
        self.names, self.mocks, self.next_heap, self.next_stub = {}, {}, HEAP + 0x1000, STUBS
        self.code = {}  # symbol name -> address, for functions that really execute

    def alloc(self, size=0x1000):
        a = self.next_heap
        self.next_heap += (size + 0xFF) & ~0xFF
        return a

    def q(self, a, v=None):
        if v is None:
            return struct.unpack("<Q", self.uc.mem_read(a, 8))[0]
        self.uc.mem_write(a, struct.pack("<Q", v & (2**64 - 1)))

    def d(self, a, v):
        self.uc.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))

    def load(self, path, syms, run, at=None):
        """Map a PE image; symbols named in `run` execute, every other one is a stub."""
        pe = pefile.PE(path)
        base = pe.OPTIONAL_HEADER.ImageBase
        image = pe.get_memory_mapped_image()
        if at is not None:           # second module: both prefer the same base address
            pe.relocate_image(at)
            image = pe.get_memory_mapped_image()
            syms = {addr - base + at: name for addr, name in syms.items()}
            base = at
        self.uc.mem_map(base, (max(len(image), pe.OPTIONAL_HEADER.SizeOfImage) + 0xFFFF) & ~0xFFFF)
        self.uc.mem_write(base, image)
        text = [(base + s.VirtualAddress, base + s.VirtualAddress + s.Misc_VirtualSize)
                for s in pe.sections if s.Characteristics & 0x20000000]
        for addr, name in syms.items():
            if name in run:
                self.code[name] = addr
            elif any(a <= addr < b for a, b in text):
                self.names[addr] = name
        missing = set(run) - set(self.code)
        if missing:
            raise SystemExit("symbols not found: %s" % ", ".join(sorted(missing)))
        pe.parse_data_directories()
        for lib in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in lib.imports:
                name = imp.name.decode() if imp.name else "ordinal"
                self.names[self.next_stub] = name
                self.q(imp.address - pe.OPTIONAL_HEADER.ImageBase + base, self.next_stub)
                self.next_stub += 16
        # Tracing globals point at themselves, which switches tracing off.
        for addr, name in syms.items():
            if name in ("WPP_GLOBAL_Control", "WPP_RECORDER_INITIALIZED"):
                self.q(addr, addr)

    def _hook(self, uc, address, size, _):
        name = self.names.get(address)
        if name is None:
            return
        args = [uc.reg_read(r) for r in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8)]
        mock = self.mocks.get(name)
        if mock is None:
            self.unmocked.add(name)
        result = mock(*args) if mock else 0
        uc.reg_write(UC_X86_REG_RAX, (result or 0) & (2**64 - 1))
        rsp = uc.reg_read(UC_X86_REG_RSP)
        uc.reg_write(UC_X86_REG_RSP, rsp + 8)
        uc.reg_write(UC_X86_REG_RIP, self.q(rsp))

    def call(self, name, *args):
        self.unmocked = set()
        rsp = STACK + 0x80000
        self.q(rsp, DONE)
        self.uc.reg_write(UC_X86_REG_RSP, rsp)
        for reg, value in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8), args):
            self.uc.reg_write(reg, value)
        hook = self.uc.hook_add(UC_HOOK_CODE, self._hook)
        try:
            self.uc.emu_start(self.code[name], DONE, count=2_000_000)
        except UcError as e:
            raise SystemExit("emulation failed at %#x: %s (stubs without mock: %s)" %
                             (self.uc.reg_read(UC_X86_REG_RIP), e, ", ".join(sorted(self.unmocked))))
        finally:
            self.uc.hook_del(hook)
        if self.uc.reg_read(UC_X86_REG_RIP) != DONE:
            raise SystemExit("function did not return")
        return self.uc.reg_read(UC_X86_REG_RAX)


def run_case(a, rev, luid=USER_LUID, query_status=0, has_token=True, force=False, timing=None):
    binary = os.path.join(a.work, str(rev), "win32kfull.sys")
    syms = a.cache.setdefault(rev, symbols(a.cdb, binary, a.work, "win32kfull"))
    m = Machine()
    run = [TARGET] + (["CanForceForeground"] if timing else [])
    m.load(binary, syms, run)
    session = m.alloc(0x10000)
    launcher, w32p, process, token, dword, inputs = (m.alloc() for _ in range(6))
    m.q(w32p, process)
    for stub, n in list(m.names.items()):
        if n == "luidSystem" and STUBS <= stub < STUBS + 0x100000:
            m.q(stub, SYSTEM_LUID)
    count = {"ref": 0, "release": 0, "force_calls": 0}

    def lock_process(this, pid, _):
        m.uc.mem_write(this, b"\0" * 0x30)
        m.q(this + 0x18, process)
        m.d(this + 0x28, 1)          # same session
        return this

    def lock_by_id(pid, process_out, session_out):   # older builds
        m.q(process_out, process)
        m.d(session_out, 1)
        return 0

    def reference(proc, *_):
        if not has_token:
            return 0
        count["ref"] += 1
        return token

    def release(obj, *_):
        if obj == token:
            count["release"] += 1
        return 0

    def query_luid(tok, out, _):
        if query_status == 0:
            m.q(out, luid)
        return query_status

    def force_stub(*_):
        count["force_calls"] += 1
        return int(force)

    m.mocks.update({
        "CLockProcessByPid::CLockProcessByPid": lock_process,
        "LockProcessByClientIdEx": lock_by_id,
        "W32GetCurrentWin32kSessionId": lambda *_: 1,
        "W32GetUserSessionState": lambda *_: session,
        "PsGetProcessWin32Process": lambda *_: w32p,
        "PsGetProcessInheritedFromUniqueProcessId": lambda *_: 4321,
        "PsReferencePrimaryToken": reference,
        "SeQueryAuthenticationIdToken": query_luid,
        "ObfDereferenceObject": release,
        "ObDereferenceObject": release,
        "PsDereferencePrimaryToken": release,
        "UPDWORDPointer": lambda *_: dword,
    })
    if timing:
        timeout, idle = timing
        base_syms = a.cache.setdefault("base", symbols(a.cdb, a.base_copy, a.work, "win32kbase"))
        timer = "CInputGlobals::IsTimeFromLastInputEvent"
        m.load(a.base_copy, base_syms, [timer], at=0x180000000)
        m.d(dword, timeout)
        now = 10_000_000
        # The emulator cannot map kernel addresses: point the timer's two shared-data
        # constants at a low page instead.
        start = m.code[timer]
        body = bytes(m.uc.mem_read(start, 0x80))
        for offset in (0x4, 0x320):
            at = body.index(struct.pack("<Q", KUSER + offset))
            m.uc.mem_write(start + at, struct.pack("<Q", FAKE_KUSER + offset))
        m.d(FAKE_KUSER + 4, 1 << 24)      # TickCountMultiplier: 1 tick == 1 ms
        m.q(FAKE_KUSER + 0x320, now)      # TickCount
        m.q(inputs + 8, now - idle)  # time of last input
        # Session state in which every other way to be allowed is closed.
        queue, other = m.alloc(), m.alloc()
        m.q(session + 0xBF0, inputs)
        m.q(session + 0x4E70, queue)
        m.q(queue + 0x1D0, other)
        m.q(session + 0x4E60, 1)
        m.d(session + 0x4E3C, 1)
        for n in list(m.names.values()):
            if n.startswith("?Test@LastWokenThread"):   # 0 would mean "allowed"
                m.mocks[n] = lambda *_: 1
            if "IsTimeFromLastInputEvent" in n:   # import slot in win32kfull -> real code in win32kbase
                for stub, sn in list(m.names.items()):
                    if sn == n and STUBS <= stub < STUBS + 0x100000:
                        del m.names[stub]
                        m.uc.mem_write(stub, b"\x48\xb8" + struct.pack("<Q", m.code[timer]) + b"\xff\xe0")
    else:
        m.mocks["CanForceForeground"] = force_stub
    launcher_w32p = m.alloc()
    m.q(launcher_w32p, process)
    m.call(TARGET, launcher, launcher_w32p)
    return count


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cdb", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--base", help="win32kbase.sys, needed for --timeouts")
    ap.add_argument("--timeouts", action="store_true", help="also run CanForceForeground and the input timer")
    ap.add_argument("revisions", nargs="+", type=int)
    a = ap.parse_args()
    a.work, a.cache = os.path.abspath(a.work), {}
    if a.timeouts:
        a.base_copy = os.path.join(a.work, "local", "win32kbase.sys")
        os.makedirs(os.path.dirname(a.base_copy), exist_ok=True)
        shutil.copyfile(a.base, a.base_copy)
        for rev in a.revisions:
            print("26100.%d: token references left behind, by live timeout and time since last input" % rev)
            idles = (100, 600, 300_000)
            print("  %-12s" % "timeout" + "".join("%14s" % ("idle %d ms" % i) for i in idles))
            for timeout in (0, 500, 200_000, 0x7FFFFFFF):
                cells = []
                for idle in idles:
                    c = run_case(a, rev, timing=(timeout, idle))
                    cells.append(c["ref"] - c["release"])
                print("  %-12d" % timeout + "".join("%14d" % v for v in cells), flush=True)
        return
    cases = (("user token", {}), ("SYSTEM token", {"luid": SYSTEM_LUID}),
             ("query fails", {"query_status": 0xC0000001}), ("no token", {"has_token": False}),
             ("ancestor allowed", {"force": True}))
    for rev in a.revisions:
        for name, kw in cases:
            c = run_case(a, rev, **kw)
            print("26100.%-6d %-17s referenced=%d released=%d left=%d" %
                  (rev, name, c["ref"], c["release"], c["ref"] - c["release"]), flush=True)


if __name__ == "__main__":
    sys.exit(main())
