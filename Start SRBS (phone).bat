@echo off
REM Same as Start SRBS, but also opens it to phones on the same Wi-Fi (prints a private link).
cd /d "%~dp0"
if exist venv\Scripts\activate.bat call venv\Scripts\activate.bat
python gui.py --lan
if errorlevel 1 pause
