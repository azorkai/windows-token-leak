# Root cause

All listings come from `cdb` with Microsoft's public symbols, trimmed of tracing code.

## The path

Starting a console process makes the console host call `NtUserConsoleControl`, which
reaches:

```
xxxConsoleControl
  xxxUserNotifyConsoleApplication
    ForegroundLaunch::ApplyForegroundPolicyConsole
      CForegroundLaunch::ApplyForegroundPolicyConsole
        CForegroundLaunch::_CheckAllowForeground      <- leaks here
```

`_CheckAllowForeground` is also called from `CForegroundLaunch::ApplyForegroundPolicy`
(starting GUI applications) and `TryRecordParentPidLegacyPolicy`.

## What the function does

It decides whether a new process may take the foreground by walking up to five ancestors.
Approximate reconstruction (names of locals are ours):

```c
for (i = 0; i < 5; i++) {
    ancestor = lock_process(pid);
    if (is_win32_process(ancestor)) {
        if (CanForceForeground(ancestor))  goto allowed;
        ...
        if (first_such_ancestor) {
            token = PsReferencePrimaryToken(ancestor);
            if (token && NT_SUCCESS(SeQueryAuthenticationIdToken(token, &luid))
                      && luid == SYSTEM_LUID)
                allow = TRUE;
            /* 26100.8328 .. 26100.9974: no release */
        }
    }
    pid = parent_of(ancestor);
}
```

## 26100.9974 (affected)

```
call    PsReferencePrimaryToken
test    rax,rax
je      out
lea     rdx,[rbp-49h]
mov     rcx,rax                      ; only copy of the pointer
call    SeQueryAuthenticationIdToken ; rax is overwritten
test    eax,eax
js      out
...                                  ; compare with luidSystem
```

The pointer is never saved, and the whole function contains no call to
`ObfDereferenceObject` or `PsDereferencePrimaryToken`.

## 26100.10075 (fixed)

```
call    PsReferencePrimaryToken
mov     r13,rax                      ; keep it
test    rax,rax
je      skip
mov     rcx,rax
call    SeQueryAuthenticationIdToken
...
mov     rcx,r13
call    ObfDereferenceObject         ; both outcomes pass here
skip:
```

26100.8246 and earlier have the same keep-and-release shape.

## Why the memory grows

The reference is taken on the **ancestor's** token. While that process runs, nothing is
visible. When it exits, the extra reference keeps its token object alive forever. So the
number of stuck tokens follows the number of *distinct short-lived parents* (shells,
wrappers, hook scripts), not the number of calls. A parent such as `bash -c`, `cmd /c`
or a launcher script is exactly that.

Each token occupies several pool allocations (`Toke`, `SeTd`, `SeDt`, `SeAt`), about
2-3 KB in total on the machine measured.

## When the path is skipped

`CanForceForeground` returns TRUE, and the token is never referenced, under several
process and session conditions (for example when the ancestor owns the foreground).
One of them is a time test:

```c
/* win32kbase!CInputGlobals::IsTimeFromLastInputEvent */
return (now_ms - last_input_ms) > timeout;      /* unsigned compare */
```

`timeout` is the live foreground lock timeout (`SPI_GETFOREGROUNDLOCKTIMEOUT`).
`LoadCPUserPreferences` ends with an unconditional store:

```
mov     ecx,2001h
call    UPDWORDPointer
mov     dword ptr [rax],7FFFFFFFh
```

so after sign-in the test cannot succeed. This store is also present in builds that do
**not** leak; it is not the bug, but it removes the most common way around it. Lowering
the live value restores that way out, which is why the workaround has an effect.

`SystemParametersInfo(SPI_SETFOREGROUNDLOCKTIMEOUT)` itself goes through
`CanForceForeground` for the calling process, which is why background processes get
error 87 (`ERROR_INVALID_PARAMETER`).

## Method for finding it

1. Pool tag totals (`NtQuerySystemInformation`, class 22, no elevation) show `Toke`
   growing while the number of processes stays flat.
2. Public symbols + `uf` on the candidate function; count references and releases.
3. Repeat over published builds to find where the release disappears and returns.
4. Confirm at run time with the repro and its control group.
