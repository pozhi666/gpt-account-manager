@echo off
chcp 65001 >nul
setlocal EnableExtensions
title Plus Trial Query Helper (keep this window open)
cd /d "%~dp0"

set "PYEXE="

rem ---- 1) python on PATH (skip broken bundled runtimes that fail "import urllib.request") ----
for /f "delims=" %%P in ('where python 2^>nul') do call :try_python "%%~P"
if defined PYEXE goto run

rem ---- 2) py launcher ----
call :try_py_launcher
if defined PYEXE goto run

rem ---- 3) common install locations ----
for %%V in (314 313 312 311 310 39) do call :try_python "%LocalAppData%\Programs\Python\Python%%V\python.exe"
if defined PYEXE goto run
for /d %%D in ("%ProgramFiles%\Python3*") do call :try_python "%%~D\python.exe"
if defined PYEXE goto run
for /d %%D in ("%LocalAppData%\Programs\Python\Python3*") do call :try_python "%%~D\python.exe"
if defined PYEXE goto run
goto nopy

:try_python
if defined PYEXE goto :eof
if not exist "%~1" goto :eof
"%~1" -c "import urllib.request" >nul 2>nul
if errorlevel 1 goto :eof
set PYEXE="%~1"
goto :eof

:try_py_launcher
if defined PYEXE goto :eof
py -3 -c "import urllib.request" >nul 2>nul
if errorlevel 1 goto :eof
set PYEXE=py -3
goto :eof

:run
echo Using Python: %PYEXE%
%PYEXE% "plus_trial_helper.py"
goto end

:nopy
echo.
echo [ERROR] No usable Python 3 was found on this computer.
echo (Some bundled python.exe from other apps are incomplete and cannot run this tool.)
echo Please install Python 3 from https://www.python.org/downloads/ and tick "Add python.exe to PATH",
echo then double-click this file again.
echo.

:end
echo.
pause