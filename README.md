# Windows 11 kernel Token leak: cause, affected builds, fix

Windows 11 machines that start many console processes (build tools, CI runners, Git Bash,
coding agents) can lose gigabytes of **paged pool** under the tag `Toke`. No process
owns the memory, closing programs does not return it, and it grows until the next restart.

| | |
|---|---|
| **Cause** | `win32kfull!CForegroundLaunch::_CheckAllowForeground` takes a reference on a process token and never releases it |
| **Introduced** | `win32kfull.sys` 10.0.26100.**8328** (KB5083631, 2026-04-30) |
| **Still present** | every build checked up to 10.0.26100.**9974** (KB5132061, 2026-11-10) |
| **Fixed** | 10.0.26100.**10075** (KB5132057, optional preview, 2026-11-19) |
| **Applies to** | the 26100 binary family: Windows 11 24H2 and the releases that ship the same binaries (25H2 observed here; 26H2 per the KB title) |

These rows come from disassembling the published binaries and from
[running that machine code in an emulator](#running-the-code-before-and-after-the-fix).
The fixed binary has not been tested on a live system yet; see
[What is not verified](#what-is-not-verified).

[Türkçe özet](README.tr.md)

## Am I affected?

No administrator rights, changes nothing:

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\Get-TokenLeak.ps1 -WatchSeconds 60
```

Example from an affected machine after 10 days of uptime:

```
win32kfull.sys                   : 10.0.26100.9974
Verdict (file on disk)           : AFFECTED: install KB5132057 (26100.10075) or a later update, then restart
Uptime (days)                    : 10.25
Live Token objects               : 1276378
Token related pool (MB)          : 3545
Tokens per day of uptime         : 124479
ForegroundLockTimeout (live, ms) : 2147483647
```

## Fix

1. Install KB5132057 (Settings → Windows Update, optional preview updates) or any later
   cumulative update.
2. **Restart.** Reports say that "Shut down" with Fast Startup enabled keeps the leaked memory.
3. Run `Get-TokenLeak.ps1` again.

Preview updates are optional for a reason; some users have reported installation errors
for this one. Waiting for the next regular cumulative update is a reasonable choice.

## If you cannot update yet

The leaking path is skipped when the time since the last keyboard or mouse input is larger
than the *live* foreground lock timeout. At sign-in Windows overwrites that value with
`0x7FFFFFFF`, so the condition can never be met.

Double-click `tools\Apply-Workaround.cmd`.

| Value | Leak | Focus protection |
|---|---|---|
| `2147483647` (after sign-in) | every qualifying launch | full |
| `500` (script default) | only launches within 0.5 s of your input | for 0.5 s after your input |
| `0` | practically none | none: any program can take keyboard focus |

- It lasts until the next sign-in (or until Windows reloads user preferences).
- It does not free anything that already leaked.
- Windows rejects the change from background processes (error 87).
- Others have reported that `0` stops the leak, and one report says it did not.
- The table is confirmed [in emulation](#running-the-code-before-and-after-the-fix) but
  **has not been measured on a live system** by us.
- Undo: `Apply-Workaround.cmd -Restore`.

## Reproduce it

`repro\tokenleak_repro.c` starts short-lived processes that each start one console child.
It enlarges each middle process' token first, so a leaked token leaves a large, easy to
count `SeTd` allocation even on a busy desktop.

```cmd
repro\build.cmd
repro\tokenleak_repro.exe 100 child
repro\tokenleak_repro.exe 50 nochild
```

Measured on 26100.9974 (OS build 26200.9974), other programs running:

| Mode | Iterations | Estimated leaked tokens |
|---|---|---|
| `child` | 50 | 52, 56 |
| `child` | 100 | 106 |
| `nochild` (control) | 50 | 1, 1, 4 |

Values above the iteration count and the non-zero control are background activity.
Each run leaks a few hundred KB until the next restart.

## Which builds were checked

`analysis\analyze_win32kfull.py` downloads each binary from the Microsoft symbol server
(ids from [Winbindex](https://winbindex.m417z.com/)) and disassembles it with `cdb`.

| Revision of 10.0.26100 | Result |
|---|---|
| 5074, 8036, 8115, 8246 | releases the reference |
| 8328, 8457, 8521, 8655, 8737, 8875, 8972, 9168, 9278, 9444, 9549, 9711, 9818, 9974 | **never releases it** |
| 10075 | releases the reference |

```powershell
python -I analysis\analyze_win32kfull.py --work $env:TEMP\tokenleak `
  --cdb "C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe" 8246 8328 9974 10075
```

Details: [docs/root-cause.md](docs/root-cause.md).

## Running the code before and after the fix

`analysis\emulate.py` executes the original machine code of `_CheckAllowForeground` in the
[Unicorn](https://www.unicorn-engine.org/) CPU emulator, with kernel functions replaced by
stubs, and counts references. Run `analyze_win32kfull.py` for the same revisions first.

```powershell
pip install unicorn pefile
python -I analysis\emulate.py --work $env:TEMP	okenleak --cdb <cdb.exe> 8246 8328 9974 10075
```

Token references left behind after one call:

| Case | 8246 | 8328 | 9974 | 10075 |
|---|---|---|---|---|
| parent runs as a user | 0 | **1** | **1** | 0 |
| parent runs as SYSTEM | 0 | **1** | **1** | 0 |
| token query fails | 0 | **1** | **1** | 0 |
| no token | 0 | 0 | 0 | 0 |
| parent allowed to take the foreground (never referenced) | 0 | 0 | 0 | 0 |

With `--timeouts --base C:\Windows\System32\win32kbase.sys 9974` the real
`CanForceForeground` and input timer run too, with every other way of being allowed closed:

| Live timeout (ms) | input 100 ms ago | input 600 ms ago | input 300 s ago |
|---|---|---|---|
| 0 | 0 | 0 | 0 |
| 500 | **1** | 0 | 0 |
| 200000 | **1** | **1** | 0 |
| 2147483647 | **1** | **1** | **1** |

Emulation proves what the code does for the states we feed it. It does not replace a test
on a running system.

## Can the leaked memory be recovered without a restart?

Not safely, as far as we know. The kernel lost track of references it took; undoing that
would mean modifying live kernel objects, which is blocked by PatchGuard and HVCI on a
normal system and would risk corrupting security tokens. This project does not attempt it.

## What is not verified

- The 10075 binary has only been run in the emulator, not as a loaded driver. One public report says tokens still leaked on
  OS build 26300.10075; it may be a different leak. Run the repro after updating and
  please open an issue with the output.
- Only the 26100 binary family was analysed. Other Windows versions were not checked.
- The workaround values were not measured on a live system.
- There may be other, unrelated causes of `Toke` growth (drivers, services).

## Earlier work

Several people investigated this before this repository existed, and their reports pointed
at the function and at the timeout workaround:

- [git-for-windows/git#6471](https://github.com/git-for-windows/git/issues/6471)
- [microsoft/terminal#20781](https://github.com/microsoft/terminal/issues/20781) (includes a Microsoft comment that the bug is fixed in Windows)
- [Digital-Process-Tools/claude-remember#1011](https://github.com/Digital-Process-Tools/claude-remember/issues/1011)
- [gunrgbcr/windows-token-leak-logon-fix](https://github.com/gunrgbcr/windows-token-leak-logon-fix)

What this repository adds: a before/after comparison across published builds that identifies
the introducing and fixing updates, an emulation harness that runs the affected code, a repro
that stays readable on a busy machine, and a read-only checker.

Not affiliated with or endorsed by Microsoft. Licensed under [MIT](LICENSE).
