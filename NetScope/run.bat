@echo off
setlocal
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
  echo [NetScope] Python introuvable dans le PATH. Installez Python 3.10+ depuis python.org
  echo [NetScope] et cochez "Add Python to PATH" lors de l'installation.
  pause
  exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
  echo [NetScope] Creation de l'environnement virtuel...
  python -m venv .venv
  if errorlevel 1 (
    echo [NetScope] Echec de la creation de l'environnement virtuel.
    pause
    exit /b 1
  )
)

call .venv\Scripts\activate.bat
python -m pip install --quiet --upgrade pip
python -m pip install --quiet -r requirements.txt
if errorlevel 1 (
  echo [NetScope] Echec de l'installation des dependances.
  pause
  exit /b 1
)

start "" powershell -NoProfile -Command "Start-Sleep -Seconds 2; Start-Process 'http://127.0.0.1:8765/'"
echo [NetScope] Interface web : http://127.0.0.1:8765/
echo [NetScope] Appuyez sur Ctrl+C pour arreter le serveur.
python -m uvicorn app.main:app --host 127.0.0.1 --port 8765
pause
