# Только чтение состояния интерактивных сеансов через доверенный агент UTM.
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Version.Major -lt 10) { throw 'Unsupported Windows version' }
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class WtsObservation {
  [DllImport("wtsapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern bool WTSQuerySessionInformationW(IntPtr server, int session, int info, out IntPtr p, out int size);
  [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr p);
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
  public struct Details {
    public int SessionId, State, Flags;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst=33)] public string Station;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst=21)] public string User;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst=18)] public string Domain;
    public long Logon, Connected, Disconnected, LastInput, Current;
  }
  [StructLayout(LayoutKind.Sequential)]
  struct Report { public int Level; public Details Info; }
  public static Details Query(int session) {
    IntPtr p; int size;
    if (!WTSQuerySessionInformationW(IntPtr.Zero,session,25,out p,out size)) throw new Exception("WTS");
    try {
      if (size < Marshal.SizeOf(typeof(Report))) throw new Exception("size");
      Report report = (Report)Marshal.PtrToStructure(p,typeof(Report));
      if (report.Level != 1 || report.Info.SessionId != session) throw new Exception("session");
      return report.Info;
    } finally { WTSFreeMemory(p); }
  }
}
"@
$results = @(foreach ($id in (Get-Process explorer -ErrorAction SilentlyContinue | Select-Object -ExpandProperty SessionId -Unique)) {
    $s = [WtsObservation]::Query($id)
    [ordered]@{ session=$s.SessionId; state=$s.State; flags=$s.Flags; station=$s.Station
        account=$s.Domain + '\' + $s.User; logon=[string]$s.Logon; connected=[string]$s.Connected
        disconnected=[string]$s.Disconnected }
})
[ordered]@{ challenge='@CHALLENGE@'; sessions=$results } | ConvertTo-Json -Compress -Depth 3 |
    Set-Content -Encoding UTF8 -LiteralPath '@RESULT@'
