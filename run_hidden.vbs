Set WshShell = CreateObject("WScript.Shell")
WshShell.Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -File ""D:\github_fix\github_fix_kit\refresh_hosts.ps1"" -NoElevate -SkipDiagnose", 0, False
