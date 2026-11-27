@echo off
cd /d "%~dp0"
set L=evidencias.txt
echo Execucao em %date% %time% > %L%
docker compose down >> %L% 2>&1
docker compose up -d --build servidor
if errorlevel 1 goto erro
timeout /t 15 /nobreak >nul
docker compose up -d --build cliente
if errorlevel 1 goto erro
rem senhas apenas de demonstracao
for %%u in ("ana medico" "bia recepcao") do echo senha1234| docker compose exec -T servidor python usuarios.py %%~u >> %L% 2>&1
docker compose exec -T cliente sh -c "echo laudo ficticio > laudo.txt"
docker compose exec -d servidor timeout 20 tcpdump -Z root -U -i eth0 -w dados/captura.pcap port 8443
timeout /t 3 /nobreak >nul
call :teste "T04 medico envia" senha1234 ana enviar
call :teste "T04 recepcao baixa" senha1234 bia baixar
call :teste "T01 recepcao tenta enviar" senha1234 bia enviar
for %%i in (1 2 3) do call :teste "T02 senha errada" errada123 ana baixar
call :teste "T02 senha correta apos bloqueio" senha1234 ana baixar
timeout /t 20 /nobreak >nul
echo. >> %L%
echo === T03 captura (conteudo cifrado) === >> %L%
docker compose exec -T servidor tcpdump -r dados/captura.pcap -A -c 20 >> %L% 2>&1
echo === Firewall === >> %L%
docker compose exec -T servidor iptables -L -n -v >> %L% 2>&1
echo === Portas === >> %L%
docker compose exec -T servidor ss -tlnp >> %L% 2>&1
echo === Logs do servidor === >> %L%
docker compose logs servidor >> %L% 2>&1
type %L%
echo PRONTO. Resultado salvo em evidencias.txt
pause
exit /b

:teste
echo. >> %L%
echo === %~1: %3 %4 === >> %L%
echo %2| docker compose exec -T cliente python cliente.py %3 %4 laudo.txt >> %L% 2>&1
exit /b

:erro
echo ERRO. Tire um print desta janela.
pause
