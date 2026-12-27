@echo off
rem Bien dich bang trinh bien dich C# co san trong Windows. "build.cmd test" de chay kiem thu.
setlocal
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
set LIBOPT=/nologo /optimize+ /platform:anycpu /codepage:65001 /utf8output /resource:src\rules.b64,rules.b64 /r:System.dll /r:System.Core.dll
set OPT=/nologo /optimize+ /platform:anycpu /codepage:65001 /utf8output /win32manifest:src\app.manifest /win32icon:src\justAV.ico /resource:src\justAV.ico,justAV.ico /resource:src\rules.b64,rules.b64 /r:System.IO.Compression.dll /r:System.Security.dll /r:Microsoft.CSharp.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Core.dll /r:System.Web.Extensions.dll /r:System.Management.dll
rem Ma hoa bo luat: neu nhung nguyen van, antivirus khac nham cac mau nhan dien la ma doc.
powershell -NoProfile -Command "[IO.File]::WriteAllText('%CD%\src\rules.b64', [Convert]::ToBase64String([IO.File]::ReadAllBytes('%CD%\src\rules.txt')))"
if errorlevel 1 exit /b 1
if /i "%~1"=="test" goto test
"%CSC%" %LIBOPT% /target:library /out:JustAV.Amsi.dll amsi\AmsiProvider.cs
if errorlevel 1 exit /b 1
"%CSC%" %OPT% /target:winexe /main:JustAV.Program /out:justAV.exe src\*.cs
if errorlevel 1 exit /b 1
echo Da tao justAV.exe
exit /b 0
:test
if not exist tests\out mkdir tests\out
"%CSC%" %LIBOPT% /target:library /out:JustAV.Amsi.dll amsi\AmsiProvider.cs
if errorlevel 1 exit /b 1
"%CSC%" %OPT% /target:exe /main:JustAV.Tests /out:tests\out\Tests.exe src\*.cs tests\Tests.cs
if errorlevel 1 exit /b 1
tests\out\Tests.exe
if not %ERRORLEVEL%==0 exit /b 1
exit /b 0
