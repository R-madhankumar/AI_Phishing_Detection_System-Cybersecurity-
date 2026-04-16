@echo off
title Phishing Detector AI - Server
color 0B

echo.
echo ========================================
echo    PHISHING DETECTOR AI
echo    Starting Server...
echo ========================================
echo.

:: Activate virtual environment
call venv\Scripts\activate.bat

:: Check if model exists
if not exist phishing_model.pkl (
    echo ERROR: Model not found!
    echo Please run install.bat first!
    pause
    exit
)

echo Server is starting...
echo.
echo ========================================
echo  HOW TO USE:
echo  1. Server is now running
echo  2. Open Chrome browser
echo  3. Go to chrome://extensions
echo  4. Turn on Developer Mode
echo  5. Click Load Unpacked
echo  6. Select chrome-extension folder
echo  7. Visit any website and click extension!
echo ========================================
echo.
echo Press Ctrl+C to stop the server
echo.

:: Open Chrome automatically
start chrome "https://www.google.com"

:: Start Flask server
python app.py
pause
