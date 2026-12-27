@echo off
rem Dong goi bo cai tu dong: nhung justAV.exe + JustAV.Amsi.dll + hashes.db + sources.txt vao mot tep .exe tu bung.
rem Chay sau khi build.cmd da tao justAV.exe. Ket qua: "justAV-Setup.exe" o thu muc dist\.
setlocal
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
set APP=..\justAV.exe
set AMSI=..\JustAV.Amsi.dll
set DB=..\hashes.db
set SRC=..\sources.txt
set OUT=..\dist\justAV-Setup.exe
if not exist ..\dist mkdir ..\dist
if not exist "%APP%" echo Chua co justAV.exe - hay chay build.cmd truoc. & exit /b 1
if not exist "%AMSI%" echo Chua co JustAV.Amsi.dll - hay chay build.cmd truoc. & exit /b 1
rem So phien ban cua bo cai lay tu justAV.exe.
set VER=
for /f %%v in ('powershell -NoProfile -Command "[Reflection.AssemblyName]::GetAssemblyName((Resolve-Path '%APP%').Path).Version.ToString()"') do set VER=%%v
if "%VER%"=="" echo Khong doc duoc phien ban justAV.exe. & exit /b 1
> ..\dist\SetupVersion.cs echo [assembly: System.Reflection.AssemblyVersion("%VER%"), System.Reflection.AssemblyFileVersion("%VER%")]
"%CSC%" /nologo /optimize+ /target:winexe /codepage:65001 /utf8output /win32icon:..\src\justAV.ico ^
  /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Core.dll ^
  /resource:"%APP%",justAV.exe ^
  /resource:"%AMSI%",JustAV.Amsi.dll ^
  /resource:"%DB%",hashes.db ^
  /resource:"%SRC%",sources.txt ^
  /out:"%OUT%" Installer.cs ..\dist\SetupVersion.cs
if errorlevel 1 exit /b 1
echo Da tao "%OUT%"
exit /b 0
