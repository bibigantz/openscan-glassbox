@echo off
cd /d "%~dp0"
echo Building standalone zero-dependency OpenScan-GlassBox.exe ...
python -m PyInstaller --noconfirm --onefile --name "OpenScan-GlassBox" ^
  --icon "static\favicon.ico" ^
  --add-data "templates;templates" ^
  --add-data "static;static" ^
  --add-data "rules;rules" ^
  --hidden-import update_rules ^
  --collect-binaries yara ^
  --collect-submodules cryptography ^
  app.py
echo.
echo Build complete! Standalone executable is at: dist\OpenScan-GlassBox.exe
pause
