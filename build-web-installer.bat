@echo off
echo === Building DaUmBlock binaries for GitHub Pages ESP Web Tools ===
set CLI=%ProgramFiles%\Arduino IDE\resources\app\lib\backend\resources\arduino-cli.exe
if not exist "%CLI%" set CLI=%LOCALAPPDATA%\Programs\Arduino IDE\resources\app\lib\backend\resources\arduino-cli.exe
if not exist "%CLI%" (
  echo ERROR: arduino-cli.exe not found. Please install Arduino IDE 2.x.
  pause
  exit /b 1
)

if not exist "docs\firmware" mkdir "docs\firmware"
if not exist "build_export" mkdir "build_export"

"%CLI%" compile --fqbn "esp32:esp32:esp32c3:CDCOnBoot=cdc,PartitionScheme=no_ota" --output-dir "build_export" "%~dp0"
if errorlevel 1 (
  echo Build failed!
  pause
  exit /b 1
)

copy /Y "build_export\AdBlock.ino.bootloader.bin" "docs\firmware\bootloader.bin" >nul
copy /Y "build_export\AdBlock.ino.partitions.bin" "docs\firmware\partitions.bin" >nul
copy /Y "build_export\AdBlock.ino.bin" "docs\firmware\daumblock.bin" >nul

for /f "delims=" %%F in ('dir /b /s "%LOCALAPPDATA%\Arduino15\packages\esp32\hardware\esp32\*\tools\partitions\boot_app0.bin" 2^>nul') do (
  copy /Y "%%F" "docs\firmware\boot_app0.bin" >nul
)

rmdir /S /Q "build_export"
echo.
echo Done! Binaries updated in docs\firmware\ ready to push to GitHub Pages.
pause
