@echo off
chcp 65001 >nul
title Plus Trial Query Helper (keep this window open)
cd /d "%~dp0"

python --version >nul 2>nul
if errorlevel 1 goto trypy
python "plus_trial_helper.py"
goto end

:trypy
py -3 --version >nul 2>nul
if errorlevel 1 goto nopy
py -3 "plus_trial_helper.py"
goto end

:nopy
echo.
echo [ERROR] Python 3 was not found on this computer.
echo Please install Python 3 (python.org) and double-click this file again.
echo.

:end
echo.
pause