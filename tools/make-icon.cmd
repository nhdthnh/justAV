@echo off
rem Dung lai src\justAV.ico tu src\Logo.cs. "make-icon.cmd <thu muc>" de ghi them anh xem thu.
setlocal
cd /d "%~dp0.."
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist tools\out mkdir tools\out
"%CSC%" /nologo /codepage:65001 /r:System.Drawing.dll /out:tools\out\MakeIcon.exe tools\MakeIcon.cs src\Logo.cs
if errorlevel 1 exit /b 1
tools\out\MakeIcon.exe src\justAV.ico %1
