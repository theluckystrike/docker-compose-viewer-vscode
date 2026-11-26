# Docker Compose Graph Viewer for VS Code

Open Docker Compose files in the editor without a running Docker daemon. Large `docker-compose.yml` stacks mix service dependencies, host port mappings, shared networks, bind mounts and inline environment secrets across hundreds of lines of YAML. This extension parses Compose files locally in plain JavaScript with no daemon connection and no cloud upload.

![Docker Compose Graph Viewer showing service dependency graph, network and volume matrix, port collisions and security checks](images/screenshot.png)

## What it opens

- Docker Compose files (`docker-compose.yml`, `docker-compose.yaml`, `compose.yml`, `compose.yaml`, `docker-compose.*.yml`, `compose.*.yml`).
- Any open `.yml` or `.yaml` file via the Command Palette or Explorer context menu (Open in Docker Compose Graph Viewer).
- Nothing to install, no Docker daemon required, nothing uploaded.

## The free part

- Service dependency graph: lists every service with its image or build context, `depends_on` edges (including startup conditions), ports, networks, volumes and check status.
- Network and volume matrix: maps which services share each network or volume and highlights bind mounts such as `/var/run/docker.sock`.
- Port collision detector: flags duplicate host port bindings across services before `docker compose up` fails.
- Security posture checks: flags `privileged: true`, `network_mode: host`, `:latest` or untagged images, root container users, Docker socket mounts and plaintext environment secrets.
- Search and filter: filter services by name, image, network, port or check status offline.

## The Pro tools, with 1 free try

Pro adds the audit, comparison and export steps: generate a Markdown security, port-conflict and reliability audit report across one Compose file or a folder, compare two Compose files (such as dev and prod) with service, image, port and security deltas in Markdown, or export a Mermaid dependency diagram with a Markdown and CSV service inventory locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain YAML

Plain text makes it easy to miss two services claiming host port 8080, a privileged debug container or a hardcoded database password. A local viewer puts the service table, dependency graph, network and volume matrix and security checks on one screen without starting Docker.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-docker-compose-viewer/](https://vscode.zovo.one/extensions/zovo-docker-compose-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
