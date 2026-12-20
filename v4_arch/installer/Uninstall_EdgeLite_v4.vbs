' Zero-console GUI uninstaller for EdgeLite v4 (pure ASCII, no cmd flash, no pause).
Option Explicit
Dim shell, fso, baseDir, scriptPath, cmd
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
baseDir = fso.GetParentFolderName(WScript.ScriptFullName)
scriptPath = fso.BuildPath(baseDir, "uninstall.ps1")
If Not fso.FileExists(scriptPath) Then
    MsgBox "Missing uninstall.ps1 next to this uninstaller.", 16, "EdgeLite v4 Uninstaller"
    WScript.Quit 1
End If
cmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & scriptPath & """ -Gui"
shell.Run cmd, 0, False
