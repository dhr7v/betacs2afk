#define MyAppName "betacs2afk"
#define MyAppExeName "betacs2afk.exe"

[Setup]
AppName=%MyAppName%
AppVersion=1.0.0
AppPublisher=betacs2afk
DefaultDirName={pf}\%MyAppName%
DefaultGroupName=%MyAppName%
AllowNoIcons=yes
Compression=lzma
SolidCompression=yes
PrivilegesRequired=lowest

[Tasks]
Name: "autostart"; Description: "Launch %MyAppName% at user logon"; GroupDescription="Autostart:"

[Files]
Source: "target\x86_64-pc-windows-msvc\release\betacs2afk.exe"; DestDir: "{app}"; Flags: ignoreversion

[Run]
Filename: "{app}\betacs2afk.exe"; Description: "Launch betacs2afk"; Flags: nowait postinstall skipifsilent

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; \
  ValueName: "betacs2afk"; ValueData: """{app}\betacs2afk.exe"""; Tasks: autostart
