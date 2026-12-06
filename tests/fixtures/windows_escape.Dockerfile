# escape=`
FROM mcr.microsoft.com/windows/servercore:ltsc2022
ARG APP_DIR=C:\app
ENV CONFIG=C:\config\app.ini
WORKDIR C:\app\
EXPOSE 8080
COPY app.exe C:\app\
CMD ["C:\\app\\app.exe"]
