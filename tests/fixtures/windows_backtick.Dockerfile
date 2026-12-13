# escape=`
# A Windows Dockerfile using the backtick escape character (#57). Under this
# directive the backtick continues a line, while a backslash is a literal path
# separator rather than an escape — so Windows paths survive intact and an
# instruction is not swallowed by a preceding path that ends in `\`.
FROM mcr.microsoft.com/windows/servercore:ltsc2022

WORKDIR C:\app

ENV APP_HOME=C:\app `
    APP_CONFIG=C:\app\config.ini

EXPOSE 8080

ENTRYPOINT ["server.exe"]
