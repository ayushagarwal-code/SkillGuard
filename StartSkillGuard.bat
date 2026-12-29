@echo off
setlocal
title SkillGuard — Offline Security Auditor
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
    echo Python 3.10+ is required to run SkillGuard from source.
    echo Install Python from https://www.python.org/ or use the packaged SkillGuard-windows.exe release.
    pause
    exit /b 1
)

python -c "import flask" >nul 2>nul
if errorlevel 1 (
    echo Installing required dependency: flask>=3.0
    python -m pip install "flask>=3.0"
    if errorlevel 1 (
        echo Failed to install flask. Please check your Python environment.
        pause
        exit /b 1
    )
)

python skillguard_launcher.py serve --port 5068
if errorlevel 1 pause
endlocal
