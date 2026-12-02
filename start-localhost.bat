@echo off
title NoteSpark Full-Stack Server
cd /d "%~dp0"
if not exist ".env" (
  copy ".env.example" ".env" >nul
  echo Created .env from .env.example (edit .env to add SMTP / GEMINI_API_KEY).
)
if not exist "node_modules" (
  echo Installing dependencies...
  call npm install
)
echo Starting NoteSpark Full-Stack Server at http://localhost:3000 ...
start "" "http://localhost:3000"
node server.js
pause
