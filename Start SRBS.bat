@echo off
REM Double-click to start SRBS. Use the SHUT DOWN button on the page to stop it.
cd /d "%~dp0"
if exist venv\Scripts\activate.bat call venv\Scripts\activate.bat
python gui.py %*
if errorlevel 1 pause
