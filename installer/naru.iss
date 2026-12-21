; Naru 설치 파일 (Inno Setup 6)
; - Naru(naru-mount, naru-service)와 WinFsp 를 한 번에 설치한다.
; - 제거할 때 Naru 가 설치했던 WinFsp 는 같이 지운다. 원래 있던 WinFsp 는 남긴다.
; 빌드: installer\build-installer.ps1

#define AppVersion "0.1.0"
#define WinFspMsi "winfsp.msi"

[Setup]
AppId={{1577C68F-15B6-4C21-853E-A0BAF61FD190}
AppName=Naru
AppVersion={#AppVersion}
AppPublisher=전지훈
AppPublisherURL=https://github.com/bihyang/naru
DefaultDirName={autopf}\Naru
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\build\installer
OutputBaseFilename=NaruSetup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
LicenseFile=..\LICENSE
UninstallDisplayName=Naru
WizardStyle=modern
CloseApplications=no

[Languages]
Name: "ko"; MessagesFile: "compiler:Languages\Korean.isl"

[Files]
Source: "..\build\Release\naru-mount.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\build\Release\naru-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#WinFspMsi}"; DestDir: "{tmp}"; Flags: deleteafterinstall

[UninstallRun]
Filename: "{app}\naru-service.exe"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "NaruService"

[UninstallDelete]
Type: filesandordirs; Name: "{commonappdata}\Naru"

[Code]
const
  NaruKey = 'SOFTWARE\Naru';
  WinFspKey = 'SOFTWARE\WOW6432Node\WinFsp';
  UninstallKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall';

function WinFspInstalled(): Boolean;
var
  Dir: String;
begin
  Result := RegQueryStringValue(HKLM, WinFspKey, 'InstallDir', Dir) and (Dir <> '');
end;

// 설치된 WinFsp 의 MSI 제품 코드 (32비트 제품이라 WOW6432Node 아래에 있다)
function WinFspProductCode(): String;
var
  Keys: TArrayOfString;
  I: Integer;
  Name: String;
begin
  Result := '';
  if RegGetSubkeyNames(HKLM32, UninstallKey, Keys) then
    for I := 0 to GetArrayLength(Keys) - 1 do
      if RegQueryStringValue(HKLM32, UninstallKey + '\' + Keys[I], 'DisplayName', Name) and
         (Pos('WinFsp', Name) = 1) then
      begin
        Result := Keys[I];
        Exit;
      end;
end;

// 업데이트 설치: 돌고 있는 서비스(와 마운트)를 멈춰야 실행 파일을 덮어쓸 수 있다.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Result := '';
  if Exec(ExpandConstant('{sys}\sc.exe'), 'stop Naru', '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0) then
    Sleep(5000);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    if not WinFspInstalled() then
    begin
      WizardForm.StatusLabel.Caption := 'WinFsp 드라이버를 설치하는 중...';
      if not Exec('msiexec.exe', '/i "' + ExpandConstant('{tmp}\{#WinFspMsi}') +
                  '" /qn /norestart', '', SW_HIDE, ewWaitUntilTerminated, Code) or
         ((Code <> 0) and (Code <> 3010)) then
      begin
        MsgBox('WinFsp 설치에 실패했습니다 (코드 ' + IntToStr(Code) + ').', mbError, MB_OK);
        Abort;
      end;
      // Naru 가 설치했다는 표시: 제거할 때 같이 지운다.
      RegWriteStringValue(HKLM, NaruKey, 'WinFspProductCode', WinFspProductCode());
    end;
    // WinFsp must be installed and running before Naru starts scanning disks.
    WizardForm.StatusLabel.Caption := 'Naru 서비스를 시작하는 중...';
    if not Exec(ExpandConstant('{app}\naru-service.exe'), 'install', '', SW_HIDE,
                ewWaitUntilTerminated, Code) or (Code <> 0) then
    begin
      SuppressibleMsgBox('Naru 또는 WinFsp 서비스 시작에 실패했습니다 (코드 ' +
                         IntToStr(Code) + ').', mbError, MB_OK, IDOK);
      Abort;
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Product: String;
  Code: Integer;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    if RegQueryStringValue(HKLM, NaruKey, 'WinFspProductCode', Product) and (Product <> '') then
      Exec('msiexec.exe', '/x ' + Product + ' /qn /norestart', '', SW_HIDE,
           ewWaitUntilTerminated, Code);
    RegDeleteKeyIncludingSubkeys(HKLM, NaruKey);
  end;
end;
