FROM registry.suse.com/bci/dotnet-aspnet:10.0.15 AS base
# installs .NET 10.0.16, because SUSE publishes no base image with it yet and 10.0.15 has known vulnerabilities
RUN zypper -n install \
    "aspnetcore-runtime-10.0=10.0.16" \
    "dotnet-runtime-10.0=10.0.16" \
    "dotnet-hostfxr-10.0=10.0.16" \
    "dotnet-runtime-deps-10.0=10.0.16" \
    "dotnet-host=10.0.16" \
    && zypper clean --all
USER $APP_UID
WORKDIR /app
EXPOSE 8080
EXPOSE 8081

FROM registry.suse.com/bci/dotnet-sdk:10.0.15 AS build
ARG BUILD_CONFIGURATION=Release
WORKDIR /src
COPY ./Directory.*.props .
COPY ./src ./src
RUN dotnet restore "src/BlazorApp/BlazorApp.csproj"
RUN dotnet build "src/BlazorApp/BlazorApp.csproj" --no-restore -c "$BUILD_CONFIGURATION"

FROM build AS publish
ARG BUILD_CONFIGURATION=Release
WORKDIR /src
RUN dotnet publish "src/BlazorApp/BlazorApp.csproj" --no-build \
    -c "$BUILD_CONFIGURATION" -o /app/publish /p:UseAppHost=false

FROM base AS final
WORKDIR /app
COPY --from=publish /app/publish .
USER $APP_UID
ENV DOTNET_RUNNING_IN_CONTAINER=true \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1
ENTRYPOINT ["dotnet", "Keeptrack.BlazorApp.dll"]
