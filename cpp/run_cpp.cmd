@echo off
cd /d "%~dp0"
g++ -std=c++17 main.cpp -lws2_32 -o upi_mesh_server.exe
if errorlevel 1 exit /b 1
upi_mesh_server.exe
