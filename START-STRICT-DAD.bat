@echo off
setlocal
cd /d "%~dp0"
title JS SPEC // STRICT DAD
echo.
echo   ==============================
echo       JS SPEC // STRICT DAD v1.0
echo   ==============================
echo.
set "NODE=node"
where node >nul 2>&1
if errorlevel 1 (
  if exist "%ProgramFiles%\nodejs\node.exe" (
    set "NODE=%ProgramFiles%\nodejs\node.exe"
  ) else (
    echo ERROR: Node.js was not found.
    echo Install Node.js 22 or newer from https://nodejs.org/ then run this again.
    pause
    exit /b 1
  )
)
where gh >nul 2>&1
if errorlevel 1 (
  if not exist "%ProgramFiles%\GitHub CLI\gh.exe" (
    echo NOTE: The GitHub CLI was not found. Strict Dad will open and explain how to connect.
    echo       Get it from https://cli.github.com/ then run: gh auth login
    echo.
  )
)
echo Opening http://127.0.0.1:4189 - leave this window open while it reviews.
echo Reviews use your Claude subscription through the Claude Code CLI. Your GitHub token stays in memory.
"%NODE%" server.mjs --open
if errorlevel 1 (
  echo.
  echo Strict Dad stopped with an error. Read the message above.
)
pause
