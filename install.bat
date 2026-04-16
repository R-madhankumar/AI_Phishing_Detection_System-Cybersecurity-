@echo off
title Phishing Detector AI - Installer
color 0A

echo.
echo ========================================
echo    PHISHING DETECTOR AI - INSTALLER
echo ========================================
echo.
echo [1/5] Checking Python installation...
python --version
if errorlevel 1 (
    echo ERROR: Python not found!
    echo Please install Python from https://python.org
    echo Make sure to check "Add Python to PATH"
    pause
    exit
)
echo Python found! OK

echo.
echo [2/5] Creating virtual environment...
python -m venv venv
echo Virtual environment created! OK

echo.
echo [3/5] Activating virtual environment...
call venv\Scripts\activate.bat
echo Activated! OK

echo.
echo [4/5] Installing required libraries...
pip install pandas numpy scikit-learn xgboost flask flask-cors requests beautifulsoup4 python-whois tldextract
echo Libraries installed! OK

echo.
echo [5/5] Training AI Model...
python train_model.py
echo AI Model trained! OK

echo.
echo ========================================
echo    INSTALLATION COMPLETE!
echo ========================================
echo.
echo Now run START.bat to launch the server!
echo.
pause