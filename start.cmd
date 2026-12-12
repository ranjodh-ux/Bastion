@echo off
cd /d "%~dp0"
python -u app.py --open-browser
if errorlevel 1 (
    echo.
    echo Server stopped with an error. Read the message above.
    pause
)
