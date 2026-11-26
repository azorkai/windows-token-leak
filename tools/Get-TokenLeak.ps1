<#
.SYNOPSIS
  Read-only check for the Windows kernel Token leak. No administrator rights needed.
.PARAMETER WatchSeconds
  Also measure how fast Token objects accumulate over this many seconds.
#>
param([ValidateRange(0, 3600)][int]$WatchSeconds = 0)

if (-not ('TokenLeak.Native' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
namespace TokenLeak {
  public static class Native {
    [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int cls, IntPtr buf, int len, out int ret);
    [DllImport("user32.dll")] public static extern bool SystemParametersInfo(uint action, uint param, ref uint value, uint flags);
    // tag -> { live paged allocations, paged bytes }
    public static Dictionary<string, long[]> PoolTags() {
      int len = 1 << 22, ret; IntPtr buf = Marshal.AllocHGlobal(len);
      try {
        while (NtQuerySystemInformation(22, buf, len, out ret) != 0) {
          if (len >= (1 << 27)) throw new InvalidOperationException("pool tag query failed");
          Marshal.FreeHGlobal(buf); len *= 2; buf = Marshal.AllocHGlobal(len);
        }
        var result = new Dictionary<string, long[]>(StringComparer.Ordinal);
        int count = Marshal.ReadInt32(buf), size = IntPtr.Size == 8 ? 40 : 28;
        for (int i = 0; i < count; i++) {
          IntPtr e = IntPtr.Add(buf, IntPtr.Size + i * size);
          var tag = new byte[4]; Marshal.Copy(e, tag, 0, 4);
          long live = unchecked((uint)(Marshal.ReadInt32(e, 4) - Marshal.ReadInt32(e, 8)));
          long bytes = Marshal.ReadIntPtr(e, IntPtr.Size == 8 ? 16 : 12).ToInt64();
          result[System.Text.Encoding.ASCII.GetString(tag)] = new long[] { live, bytes };
        }
        return result;
      } finally { Marshal.FreeHGlobal(buf); }
    }
  }
}
'@
}

$file = Get-Item "$env:SystemRoot\System32\win32kfull.sys"
$v = $file.VersionInfo
$build = $v.FileBuildPart
$revision = $v.FilePrivatePart

# Ranges come from static analysis of the published binaries (see README).
$status = if ($build -ne 26100) { "NOT CHECKED: only the 26100 binary family was analysed" }
elseif ($revision -ge 10075) { "FIXED as of 10075 (later revisions were not checked one by one)" }
elseif ($revision -ge 8328) { "AFFECTED: install KB5132057 (26100.10075) or a later update, then restart" }
elseif ($revision -le 8246) { "NOT AFFECTED: older than the change that introduced the leak" }
else { "NOT CHECKED: no binary between 8246 and 8328 was analysed" }

$tags = [TokenLeak.Native]::PoolTags()
$tokens = $tags['Toke'][0]
$bytes = 0
foreach ($t in 'Toke', 'SeAt', 'SeTd', 'SeDt', 'SeTl') { if ($tags.ContainsKey($t)) { $bytes += $tags[$t][1] } }
$uptime = (Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
$timeout = [uint32]0
[void][TokenLeak.Native]::SystemParametersInfo(0x2000, 0, [ref]$timeout, 0)

[pscustomobject]@{
    'win32kfull.sys'          = "10.0.$build.$revision"
    'Verdict (file on disk)'  = $status
    'Uptime (days)'           = [math]::Round($uptime.TotalDays, 2)
    'Live Token objects'      = $tokens
    'Token related pool (MB)' = [math]::Round($bytes / 1MB)
    'Tokens per day of uptime' = [math]::Round($tokens / [math]::Max($uptime.TotalDays, 0.01))
    'ForegroundLockTimeout (live, ms)' = $timeout
} | Format-List

"A healthy desktop usually holds a few thousand Token objects. If you installed an update but did not restart yet, the old driver is still loaded."

if ($WatchSeconds) {
    $before = [TokenLeak.Native]::PoolTags()['Toke'][0]
    Start-Sleep -Seconds $WatchSeconds
    $after = [TokenLeak.Native]::PoolTags()['Toke'][0]
    "Token objects changed by {0:+#;-#;0} in {1} s ({2:N2} per second)." -f ($after - $before), $WatchSeconds, (($after - $before) / $WatchSeconds)
}
