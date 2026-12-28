; Inno Setup script for Network Monitor (Windows).
; Builds ONE setup file (NetworkMonitor-Setup.exe) that installs the whole app as one folder:
; the end user runs the setup and then launches "Network Monitor". There is no zip of source files and no
; build.bat to run, and Python is not needed on the user's PC (it is in the _internal folder).
;
; Build it with build.bat (one step: it builds NetworkMonitor.exe, installs Inno Setup if needed and compiles
; this script), or open this file in the Inno Setup Compiler (https://jrsoftware.org/isdl.php) and press Build.
;
; nmap is NOT inside the setup: its packet-capture driver (Npcap) may not be redistributed under its free license,
; and its free installer cannot run silently. When nmap is missing, the setup offers to install it from the
; official source (winget, which runs the Nmap and Npcap installers from nmap.org). Scanning needs nmap; the
; uptime pings do not.
;
; FILE PROTECTION (always on), for any install folder, not only Program Files:
;   {app}        the program. Everyone can read and run it (Windows needs that to start it at all); only
;                Administrators and SYSTEM can change it. See ProtectFolder below.
;   {app}\data   everything the program writes: settings, devices, incidents, journal, keys and password
;                files. Only Administrators and SYSTEM can open it. NetworkMonitor.exe --prepare-data makes it and
;                moves the files of older versions into it (data_dir.py, tested by test_data_dir.py).
;   {app}\web    the HTTPS certificate of the web page and its key. The same, plus the web page's own Windows account.
; The files keep their normal formats (no encryption).

#define AppName "Network Monitor"
#define AppVersion "5.0.0"
#define AppPublisher "Project 76"
#define ExeName "NetworkMonitor.exe"
#define TaskName "Network Monitor"
#define ServiceName "NetworkMonitor"
#define WebServiceName "NetworkMonitorWeb"

[Setup]
AppId={{8F3A9C2E-5B7D-4E1A-9C6F-2D4B8E0A1F37}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\Network Monitor
DefaultGroupName=Network Monitor
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\_internal\web_assets\favicon.ico
SetupIconFile=netmon.ico
; Tells Windows at the end to load icons again. Without it, an upgrade can keep showing the old one.
ChangesAssociations=yes
OutputDir=.
OutputBaseFilename=NetworkMonitor-Setup
Compression=lzma2/max
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "service"; Description: "Start monitoring when this PC starts, before anyone signs in (Windows service). You then use the web page; the window cannot open while it runs"; GroupDescription: "Startup:"; Flags: unchecked
Name: "firewall"; Description: "Open the web page port (1717) for my local network"; GroupDescription: "Network:"

[InstallDelete]
; The libraries of the version before, so no old or foreign file stays between the new ones.
Type: filesandordirs; Name: "{app}\_internal"
; An uninstaller of an older version that lost its list of files (.dat) cannot do anything any more.
Type: files; Name: "{app}\unins000.exe"; Check: OldUninstallerIsDead
; Made again below when the services are chosen.
Type: files; Name: "{commonstartup}\Network Monitor icon.lnk"

[UninstallDelete]
Type: files; Name: "{app}\web_address.txt"

[Files]
; NetworkMonitor.exe, and _internal with Python and the packages.
Source: "dist\NetworkMonitor\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
; rules.csv and device_types.csv are in {app}\_internal. Your own rules are in {app}\data\my_rules.csv.
Source: "docs\USER_GUIDE.txt"; DestDir: "{app}\docs"; Flags: ignoreversion

[Icons]
; IconFilename: Windows remembers icons by file name, and this file was never used for a shortcut before.
Name: "{group}\Network Monitor"; Filename: "{app}\{#ExeName}"; IconFilename: "{app}\_internal\web_assets\favicon.ico"
Name: "{group}\Network Monitor User Guide"; Filename: "{app}\docs\USER_GUIDE.txt"
Name: "{group}\Uninstall Network Monitor"; Filename: "{uninstallexe}"; IconFilename: "{app}\_internal\web_assets\favicon.ico"
Name: "{autodesktop}\Network Monitor"; Filename: "{app}\{#ExeName}"; IconFilename: "{app}\_internal\web_assets\favicon.ico"; Tasks: desktopicon
; A Windows service cannot show an icon next to the clock, so a small program does, for everyone who signs in.
Name: "{commonstartup}\Network Monitor icon"; Filename: "{app}\{#ExeName}"; Parameters: "--icon"; Tasks: service

[Run]
; Firewall rule for the web page, local network only. Delete first so a re-install does not stack them.
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Network Monitor web page"""; Flags: runhidden; Tasks: firewall
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""Network Monitor web page"" dir=in action=allow protocol=TCP localport=1717 remoteip=localsubnet profile=any"; Flags: runhidden; Tasks: firewall
; The mailbox page of 4.x is gone, so its rule goes too, whatever was chosen.
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Network Monitor mailbox page"""; Flags: runhidden

; Offer to start it at the end. runascurrentuser: with the Administrator rights of the setup, which the program needs.
Filename: "{app}\{#ExeName}"; Description: "Start Network Monitor now"; Flags: nowait postinstall skipifsilent runascurrentuser; Check: not WizardIsTaskSelected('service')
; The icon for the services. Explorer starts it, so it has no Administrator rights, also when build.bat started this setup with them.
Filename: "{win}\explorer.exe"; Parameters: """{commonstartup}\Network Monitor icon.lnk"""; Description: "Show the icon next to the clock"; Flags: nowait postinstall skipifsilent runasoriginaluser; Tasks: service

[UninstallRun]
Filename: "{sys}\net.exe"; Parameters: "stop {#WebServiceName}"; Flags: runhidden; RunOnceId: "StopWebService"
Filename: "{sys}\sc.exe"; Parameters: "delete {#WebServiceName}"; Flags: runhidden; RunOnceId: "DelWebService"
Filename: "{sys}\net.exe"; Parameters: "stop {#ServiceName}"; Flags: runhidden; RunOnceId: "StopService"
Filename: "{sys}\sc.exe"; Parameters: "delete {#ServiceName}"; Flags: runhidden; RunOnceId: "DelService"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Network Monitor web page"""; Flags: runhidden; RunOnceId: "DelWebRule"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Network Monitor mailbox page"""; Flags: runhidden; RunOnceId: "DelMailRule"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""{#TaskName}"" /F"; Flags: runhidden; RunOnceId: "DelLogonTask"

[Code]
function OldUninstallerIsDead: Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\unins001.dat')) and not FileExists(ExpandConstant('{app}\unins000.dat'));
end;

function NmapInstalled: Boolean;
begin
  Result := FileExists(ExpandConstant('{commonpf}\Nmap\nmap.exe')) or
            FileExists(ExpandConstant('{commonpf32}\Nmap\nmap.exe'));
end;

{ nmap from the official source: winget downloads the Nmap installer from nmap.org and runs it (with its own
  Npcap installer, which asks a few questions). The window stays visible so the user sees what happens. }
procedure OfferNmap;
var
  ResultCode: Integer;
begin
  if WizardSilent then
    Exit;
  if MsgBox('Nmap is needed for scanning (the uptime pings and the web page work without it).' + #13#10#13#10 +
            'Install it now from the official source (nmap.org)? This needs an internet connection; the Nmap and ' +
            'Npcap installers will ask a few questions.', mbConfirmation, MB_YESNO) = IDYES then
    Exec(ExpandConstant('{cmd}'), '/C winget install -e --id Insecure.Nmap --accept-package-agreements ' +
         '--accept-source-agreements', '', SW_SHOW, ewWaitUntilTerminated, ResultCode);
  if not NmapInstalled then
    if MsgBox('Nmap is not installed yet, so scanning will not work. Open the Nmap download page now?' + #13#10 +
              '(Install it, then start Network Monitor again.)', mbInformation, MB_YESNO) = IDYES then
      ShellExec('open', 'https://nmap.org/download', '', '', SW_SHOWNORMAL, ewNoWait, ResultCode);
end;

{ Runs a program hidden and waits. True when it ran and returned exit code 0. }
function RunHidden(const FileName, Params: String): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
  if not Result then
    Log(Format('Failed (exit code %d): %s %s', [ResultCode, FileName, Params]));
end;

{ Only Administrators and SYSTEM may change anything in the program folder. (The data folder is stricter, see
  PrepareData. It is skipped here: resetting it, even for a moment, would let every user read it.)
  1. Administrators own every file and folder, so nobody else can change the permissions back.
  2. The folder stops inheriting permissions from its parent (C:\ gives every signed-in user "Modify" on new
     folders) and gets only: Administrators full, SYSTEM full, and Users read + run.
     Users MUST keep read + run: Windows starts every program from a normal (not elevated) process first, even
     for an administrator (the desktop shortcut, Explorer, the Start menu). Without it Windows cannot even read
     NetworkMonitor.exe and says "Windows cannot access the specified device, path, or file".
  3. Every other file and subfolder inherits exactly that.
  Uses SIDs instead of group names, so it also works on Windows in other languages. }
function ProtectFolder: Boolean;
var
  Icacls, App, Grants: String;
  Item: TFindRec;
begin
  Icacls := ExpandConstant('{sys}\icacls.exe');
  App := ExpandConstant('{app}');
  Grants := '*S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX';
  Result := RunHidden(Icacls, '"' + App + '" /setowner *S-1-5-32-544 /T /C /Q') and
            RunHidden(Icacls, '"' + App + '" /inheritance:r /grant:r ' + Grants + ' /C /Q');
  if FindFirst(App + '\*', Item) then
  try
    repeat
      if (Item.Name <> '.') and (Item.Name <> '..') and (CompareText(Item.Name, 'data') <> 0) and
         (CompareText(Item.Name, 'web') <> 0) then
        Result := RunHidden(Icacls, '"' + App + '\' + Item.Name + '" /reset /T /C /Q') and Result;
    until not FindNext(Item);
  finally
    FindClose(Item);
  end;
end;

{ Makes the private data folder and moves the files of version 4.2.0 and older into it. The program does the work
  (data_dir.py) and writes one message: what to do next, or what went wrong. }
function PrepareData: Boolean;
var
  ResultFile: String;
  Text: AnsiString;
  Ok: Boolean;
begin
  ResultFile := ExpandConstant('{tmp}\prepare_data.txt');
  Ok := RunHidden(ExpandConstant('{app}\{#ExeName}'), '--prepare-data "' + ResultFile + '"');
  if not LoadStringFromFile(ResultFile, Text) then
    Text := '';
  if Ok and (Text <> '') then
    SuppressibleMsgBox(String(Text), mbInformation, MB_OK, IDOK)
  else if not Ok then
    SuppressibleMsgBox('WARNING: the private data folder is not ready. ' + String(Text) + #13#10#13#10 +
                       'Start Network Monitor to try again.', mbError, MB_OK, IDOK);
  Result := Ok;
end;

{ The web page is a second service, because other devices can reach it. It runs as "NT SERVICE\NetworkMonitorWeb": Windows makes
  this account itself, without a password. It may read the program and use the folder web, and it cannot open the data folder.
  "privs" takes away every special right except the one that all programs have. }
function RegisterWebService: Boolean;
var
  Sc, Settings: String;
begin
  Sc := ExpandConstant('{sys}\sc.exe');
  Settings := ' {#WebServiceName} binPath= "\"' + ExpandConstant('{app}\{#ExeName}') + '\" --web-service" start= delayed-auto ' +
              'obj= "NT SERVICE\{#WebServiceName}" DisplayName= "{#AppName} web page"';
  Result := RunHidden(Sc, 'create' + Settings) or RunHidden(Sc, 'config' + Settings);
  if not Result then
    Exit;
  RunHidden(Sc, 'description {#WebServiceName} "Shows the Network Monitor web page. It gets everything from the service {#AppName}."');
  RunHidden(Sc, 'failure {#WebServiceName} reset= 86400 actions= restart/60000/restart/60000/restart/60000');
  Result := RunHidden(Sc, 'privs {#WebServiceName} SeChangeNotifyPrivilege') and
            RunHidden(ExpandConstant('{sys}\net.exe'), 'start {#WebServiceName}');
end;

{ The Windows service runs the program as SYSTEM, because nmap needs full network access. "delayed-auto" starts it about
  two minutes after Windows, when the network is ready: otherwise every device would look switched off. Windows starts it
  again one minute after a crash. The path is in quotes, so Windows cannot run another program such as C:\Program.exe. }
function RegisterService: Boolean;
var
  Sc, Settings: String;
begin
  Sc := ExpandConstant('{sys}\sc.exe');
  Settings := ' {#ServiceName} binPath= "\"' + ExpandConstant('{app}\{#ExeName}') + '\" --service" start= delayed-auto ' +
              'obj= LocalSystem DisplayName= "{#AppName}"';
  Result := RunHidden(Sc, 'create' + Settings) or RunHidden(Sc, 'config' + Settings);
  if not Result then
    Exit;
  RunHidden(Sc, 'description {#ServiceName} "Pings and scans your devices and opens incidents (Network Monitor)."');
  RunHidden(Sc, 'failure {#ServiceName} reset= 86400 actions= restart/60000/restart/60000/restart/60000');
  { The service replaces the task that older versions made to start the window at logon. }
  RunHidden(ExpandConstant('{sys}\schtasks.exe'), '/Delete /TN "{#TaskName}" /F');
  Result := RunHidden(ExpandConstant('{sys}\net.exe'), 'start {#ServiceName}') and RegisterWebService;
end;

{ Both do nothing when there is no service. }
procedure StopService;
begin
  RunHidden(ExpandConstant('{sys}\net.exe'), 'stop {#WebServiceName}');
  RunHidden(ExpandConstant('{sys}\net.exe'), 'stop {#ServiceName}');
end;

procedure RemoveService;
begin
  StopService;
  RunHidden(ExpandConstant('{sys}\sc.exe'), 'delete {#WebServiceName}');
  RunHidden(ExpandConstant('{sys}\sc.exe'), 'delete {#ServiceName}');
end;

{ The icon next to the clock, of everyone who is signed in. It also keeps the files open. Only the icon, not an open window. }
procedure CloseIcon;
begin
  RunHidden(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), '-NoProfile -NonInteractive -Command "Get-CimInstance ' +
            'Win32_Process -Filter \"Name=''{#ExeName}''\" | Where-Object { $_.CommandLine -match '' --icon\s*$'' } | ' +
            'ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    CloseIcon;
end;

{ Before any file is replaced: a running service keeps the old files open. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopService;
  CloseIcon;
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  DataReady: Boolean;
begin
  if CurStep = ssPostInstall then
  begin
    if not ProtectFolder then
      MsgBox('WARNING: the program folder could not be protected, so non-administrators may be able to change ' +
             'its files.' + #13#10#13#10 + 'Fix it from a Command Prompt opened as Administrator:' + #13#10 +
             '  icacls "' + ExpandConstant('{app}') + '" /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" ' +
             '"*S-1-5-18:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX"' + #13#10 +
             'Do not run icacls /reset on the data folder: that would let every user read it.', mbError, MB_OK);
    DataReady := PrepareData;
    if not NmapInstalled then
      OfferNmap;
    if not WizardIsTaskSelected('service') then
      RemoveService
    else if not DataReady then
      MsgBox('The Windows service was not set up, because the data folder is not ready. Solve the problem of the message ' +
             'before, then run this setup again.', mbError, MB_OK)
    else if not RegisterService then
      MsgBox('The Windows service could not be set up or started. Nothing is monitored yet. Restart the PC and run this ' +
             'setup again, or open Network Monitor as a window.', mbError, MB_OK);
  end;
end;
