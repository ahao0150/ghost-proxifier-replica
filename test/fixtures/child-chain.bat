@echo off
rem Child-process chain test: an injected cmd starts another cmd which runs curl.
rem With immediate child injection the request must reach the test proxy
rem (HELLO_FROM_PROXY_TARGET); otherwise it times out on TEST-NET-3.
C:\Windows\System32\cmd.exe /c "curl -s -m 10 http://203.0.113.9/ > %TEMP%\gpp-chain.txt 2>&1"
