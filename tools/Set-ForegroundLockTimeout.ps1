<#
.SYNOPSIS
  Temporary workaround for machines that cannot install the fixed update yet.
.DESCRIPTION
  Sets the LIVE foreground lock timeout. The registry is not touched and Windows
  puts the value back to 2147483647 at the next sign-in.

  The affected code skips the leaking path when the time since the last keyboard
  or mouse input is larger than this value.
    0     skips it almost always; any program may then take keyboard focus
    500   keeps focus protection for half a second after your input; processes
          started within that window can still leak
  It does not free tokens that already leaked.

  Windows only accepts the change from a process that is allowed to take the
  foreground: start it by double-clicking Apply-Workaround.cmd.
.PARAMETER Restore
  Put the value Windows uses after sign-in (2147483647) back.
#>
param(
    [ValidateRange(0, 2147483647)][int]$Milliseconds = 500,
    [switch]$Restore
)

if (-not ('TokenLeak.Focus' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace TokenLeak {
  public static class Focus {
    [DllImport("user32.dll", EntryPoint="SystemParametersInfoW", SetLastError=true)] public static extern bool Get(uint action, uint param, ref uint value, uint flags);
    [DllImport("user32.dll", EntryPoint="SystemParametersInfoW", SetLastError=true)] public static extern bool Set(uint action, uint param, IntPtr value, uint flags);
  }
}
'@
}

if ($Restore) { $Milliseconds = 2147483647 }
$old = [uint32]0
[void][TokenLeak.Focus]::Get(0x2000, 0, [ref]$old, 0)
$ok = [TokenLeak.Focus]::Set(0x2001, 0, [IntPtr]$Milliseconds, 0)
$err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
$new = [uint32]0
[void][TokenLeak.Focus]::Get(0x2000, 0, [ref]$new, 0)

if ($ok) { "ForegroundLockTimeout: $old -> $new ms"; exit 0 }
"Windows refused the change (error $err); the value is still $new ms."
"Run Apply-Workaround.cmd by double-clicking it in Explorer and do not click elsewhere until it finishes."
exit 1
