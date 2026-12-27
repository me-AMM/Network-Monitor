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
; uptime pings and the mailbox do not.
;
; FILE PROTECTION (always on), for any install folder, not only Program Files:
;   {app}        the program. Everyone can read and run it (Windows needs that to start it at all); only
;                Administrators and SYSTEM can change it. See ProtectFolder below.
;   {app}\data   everything the program writes: settings, devices, incidents, journal, mailbox, keys and password
;                files. Only Administrators and SYSTEM can open it. NetworkMonitor.exe --prepare-data makes it and
;                moves the files of older versions into it (data_dir.py, tested by test_data_dir.py).
; The files keep their normal formats (no encryption).

#define AppName "Network Monitor"
#define AppVersion "4.3.0"
#define AppPublisher "Project 76"
#define ExeName "NetworkMonitor.exe"
#define TaskName "Network Monitor"

[Setup]
AppId={{8F3A9C2E-5B7D-4E1A-9C6F-2D4B8E0A1F37}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\Network Monitor
DefaultGroupName=Network Monitor
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\{#ExeName}
SetupIconFile=netmon.ico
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
Name: "startup"; Description: "Start Network Monitor in the tray when I log in (no prompt)"; GroupDescription: "Startup:"; Flags: unchecked
Name: "firewall"; Description: "Open the web page (1717) and mailbox page (1725) ports for my local network"; GroupDescription: "Network:"

[InstallDelete]
; The libraries of the version before, so no old or foreign file stays between the new ones.
Type: filesandordirs; Name: "{app}\_internal"

[Files]
; NetworkMonitor.exe, and _internal with Python and the packages.
Source: "dist\NetworkMonitor\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
; rules.csv and device_types.csv are in {app}\_internal. Your own rules are in {app}\data\my_rules.csv.
Source: "docs\USER_GUIDE.txt"; DestDir: "{app}\docs"; Flags: ignoreversion

[Icons]
Name: "{group}\Network Monitor"; Filename: "{app}\{#ExeName}"
Name: "{group}\Network Monitor User Guide"; Filename: "{app}\docs\USER_GUIDE.txt"
Name: "{group}\Uninstall Network Monitor"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Network Monitor"; Filename: "{app}\{#ExeName}"; Tasks: desktopicon

[Run]
; Firewall rules for the web page and the mailbox page, local network only. Delete first so a re-install does not stack them.
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Network Monitor web page"""; Flags: runhidden; Tasks: firewall
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""Network Monitor web page"" dir=in action=allow protocol=TCP localport=1717 remoteip=localsubnet profile=any"; Flags: runhidden; Tasks: firewall
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Network Monitor mailbox page"""; Flags: runhidden; Tasks: firewall
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""Network Monitor mailbox page"" dir=in action=allow protocol=TCP localport=1725 remoteip=localsubnet profile=any"; Flags: runhidden; Tasks: firewall

; Offer to start it at the end.
Filename: "{app}\{#ExeName}"; Description: "Start Network Monitor now"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Network Monitor web page"""; Flags: runhidden; RunOnceId: "DelWebRule"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Network Monitor mailbox page"""; Flags: runhidden; RunOnceId: "DelMailRule"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""{#TaskName}"" /F"; Flags: runhidden; RunOnceId: "DelLogonTask"

[Code]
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
  if MsgBox('Nmap is needed for scanning (the uptime pings and the alert mailbox work without it).' + #13#10#13#10 +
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
      if (Item.Name <> '.') and (Item.Name <> '..') and (CompareText(Item.Name, 'data') <> 0) then
        Result := RunHidden(Icacls, '"' + App + '\' + Item.Name + '" /reset /T /C /Q') and Result;
    until not FindNext(Item);
  finally
    FindClose(Item);
  end;
end;

{ Makes the private data folder and moves the files of version 4.2.0 and older into it. The program does the work
  (data_dir.py) and writes one message: what to do next, or what went wrong. }
procedure PrepareData;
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
end;

{ Starts the app hidden in the tray at logon, as Administrator without a prompt. Windows blocks programs that
  need Administrator rights in the Startup folder, so this is a scheduled task (like autostart.bat), with no
  3-day time limit and no stop on battery power. }
function RegisterLogonTask: Boolean;
var
  Exe, App, Ps: String;
begin
  Exe := ExpandConstant('{app}\{#ExeName}');
  App := ExpandConstant('{app}');
  Ps := '-NoProfile -ExecutionPolicy Bypass -Command "' +
        '$a = New-ScheduledTaskAction -Execute ''' + Exe + ''' -Argument ''--tray'' -WorkingDirectory ''' + App + '''; ' +
        '$t = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME; ' +
        '$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0 -MultipleInstances IgnoreNew; ' +
        '$p = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest; ' +
        'Register-ScheduledTask -TaskName ''{#TaskName}'' -Action $a -Trigger $t -Settings $s -Principal $p -Force | Out-Null"';
  Result := RunHidden(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Ps);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    if not ProtectFolder then
      MsgBox('WARNING: the program folder could not be protected, so non-administrators may be able to change ' +
             'its files.' + #13#10#13#10 + 'Fix it from a Command Prompt opened as Administrator:' + #13#10 +
             '  icacls "' + ExpandConstant('{app}') + '" /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" ' +
             '"*S-1-5-18:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX"' + #13#10 +
             'Do not run icacls /reset on the data folder: that would let every user read it.', mbError, MB_OK);
    PrepareData;
    if WizardIsTaskSelected('startup') and not RegisterLogonTask then
      MsgBox('Network Monitor could not be set to start at logon. Create a scheduled task "At log on, Run with ' +
             'highest privileges" for ' + ExpandConstant('{app}\{#ExeName}') + ' --tray yourself.', mbInformation, MB_OK);
    if not NmapInstalled then
      OfferNmap;
  end;
end;
