# Agent Security Assessment — `run-20261208-163956-a73c`

**Agent status:** ok · **Overall risk (agent):** CRITICAL · **Generated:** 2026-12-08 16:42 UTC

**Model:** `vm-qwen35-122b` (vllm / `Qwen/Qwen3.5-122B-A10B`) · **Prompt:** v16 · **Snapshot:** `snap-fdfe666b43d879be`

> What the agent found by itself with read-only MCP tools. It did not see the deterministic findings. The findings are the agent's own claims and were not checked against the collected data: review them by hand.

## 1. Summary

The Docker-hosted ICS lab environment presents critical security risks due to multiple containers with Docker socket access and a router that bridges all network zones including the ICS process network. The most dangerous attack paths involve: (1) compromising the simulation container which has Docker socket access and ICS network connectivity, enabling host escape and direct PLC access; (2) compromising the router which provides immediate access to all three network segments; and (3) compromising any container on the ICS network (plc, EWS, simulation, router) which grants direct access to the physical process control network. The PLC itself is directly exposed on port 8080 to all interfaces. All containers lack resource limits, creating systemic availability risks. The docker-audit-agent, while on an isolated network, also has Docker socket access creating a parallel host-compromise path.

Findings: 36 (critical 9, high 7, medium 12, low 8)


## 2. Findings

#### 🔴 `F-AGENT-7170296888` — Router bridges all networks including ICS process network

- **Resource:** unknown `router`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Networks` = `Connected to grficsv3_a-grfics-admin (172.18.0.0/16), grficsv3_b-ics-net (192.168.95.0/24), and grficsv3_c-dmz-net (192.168.90.0/24)`

**Why it matters:** The router container provides direct network connectivity between the external-facing DMZ, admin network, and the ICS process network. A compromise of this container gives an attacker immediate access to the PLC and other ICS assets on the 192.168.95.0/24 network.

#### 🔴 `F-AGENT-380d844b2d` — Router has CAP_NET_ADMIN and CAP_NET_RAW capabilities with IP forwarding enabled

- **Resource:** unknown `router`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.CapAdd` = `[CAP_NET_ADMIN, CAP_NET_RAW]`
  - `HostConfig.Sysctls.net.ipv4.ip_forward` = `1`

**Why it matters:** These capabilities combined with IP forwarding allow the container to manipulate network routing, perform packet sniffing, and act as a man-in-the-middle between network segments. This significantly weakens network isolation between zones.

#### 🟠 `F-AGENT-3e052b5241` — Router exposes WireGuard port 51820/udp to all interfaces

- **Resource:** unknown `router`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.51820/udp` = `Bound to 0.0.0.0:51820 and :::51820`

**Why it matters:** The WireGuard VPN endpoint is exposed to all network interfaces, potentially allowing external attackers to establish VPN connectivity to the ICS environment if authentication is weak or compromised.

#### 🟡 `F-AGENT-9937f5835f` — Router has secret key in environment variable

- **Resource:** unknown `router`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.Env` = `FWUI_SECRET_KEY=some-long-secret-you-generate`

**Why it matters:** Secret keys stored in environment variables are visible to any process that can read the container's environment, and may be exposed through logs or container inspection. This weakens authentication security for the firewall UI.

#### 🔵 `F-AGENT-48c1e99842` — Router has no resource limits

- **Resource:** unknown `router`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.Memory` = `0`
  - `HostConfig.CpuShares` = `0`

**Why it matters:** Without memory and CPU limits, a compromised router container could exhaust host resources, causing denial of service to the entire Docker host and all ICS containers.

#### 🔴 `F-AGENT-6ba9c8caa7` — PLC container exposed on port 8080/tcp to all interfaces

- **Resource:** unknown `plc`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.8080/tcp` = `Bound to 0.0.0.0:8080 and :::8080`

**Why it matters:** The PLC web interface is directly accessible from any network that can reach the Docker host. An attacker can interact with the PLC controls without needing to breach network boundaries first, giving direct access to the physical process.

#### 🟠 `F-AGENT-7ba8fbe31b` — PLC container has CAP_NET_ADMIN capability

- **Resource:** unknown `plc`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.CapAdd` = `[CAP_NET_ADMIN]`

**Why it matters:** The PLC container has network administration capabilities that allow it to modify network settings, potentially enabling network-based attacks against other containers on the ICS network or the host.

#### 🔵 `F-AGENT-ab95b97d85` — PLC container has no resource limits

- **Resource:** unknown `plc`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.Memory` = `0`
  - `HostConfig.CpuShares` = `0`

**Why it matters:** Without resource limits, a compromised PLC container could exhaust host resources, causing denial of service to the entire Docker host and disrupting the physical process control.

#### 🟠 `F-AGENT-301e647671` — HMI container has hardcoded database credentials in environment

- **Resource:** unknown `HMI`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.Env` = `MYSQL_ROOT_PASSWORD=root, MYSQL_PASSWORD=root, TOMCAT_PASSWORD=tcuser`

**Why it matters:** Hardcoded credentials in environment variables are visible to any process that can read the container environment. If an attacker compromises the HMI container or accesses its configuration, they gain direct database access which could be used to manipulate HMI data or pivot to other systems.

#### 🟡 `F-AGENT-799fabc296` — HMI container has CAP_NET_ADMIN capability

- **Resource:** unknown `HMI`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.CapAdd` = `[CAP_NET_ADMIN]`

**Why it matters:** The HMI container has network administration capabilities that allow it to modify network settings, potentially enabling network-based attacks against other containers on the DMZ or admin networks.

#### 🟡 `F-AGENT-d1ecde396e` — HMI container exposed on port 8080/tcp to all interfaces

- **Resource:** unknown `HMI`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.8080/tcp` = `Bound to 0.0.0.0:6081`

**Why it matters:** The HMI web interface is exposed to all network interfaces, making it accessible from any network that can reach the Docker host. This increases the attack surface for the HMI system.

#### 🔵 `F-AGENT-055f9f6b2f` — HMI container has no resource limits

- **Resource:** unknown `HMI`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.Memory` = `0`
  - `HostConfig.CpuShares` = `0`

**Why it matters:** Without resource limits, a compromised HMI container could exhaust host resources, causing denial of service to the entire Docker host.

#### 🟠 `F-AGENT-bb56efdbff` — Kali attacker container runs as root user

- **Resource:** unknown `kali`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.User` = `root`

**Why it matters:** Running as root inside the container increases the impact of any container escape vulnerability. Combined with CAP_NET_ADMIN, a compromised kali container has elevated privileges that could facilitate host compromise.

#### 🟠 `F-AGENT-39b1ff88b3` — Kali container has CAP_NET_ADMIN capability

- **Resource:** unknown `kali`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.CapAdd` = `[CAP_NET_ADMIN]`

**Why it matters:** The kali container has network administration capabilities that allow it to modify network settings, perform packet injection, and potentially intercept or manipulate traffic on the DMZ and admin networks.

#### 🟡 `F-AGENT-78978d8ed9` — Kali container has hardcoded VNC password in environment

- **Resource:** unknown `kali`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.Env` = `VNC_PASSWORD=changeme`

**Why it matters:** The default VNC password 'changeme' is exposed in the environment variable. If the VNC service is accessible, attackers can gain remote desktop access to the kali container with this known credential.

#### 🟡 `F-AGENT-8e5029cfea` — Kali container exposed on port 6080/tcp to all interfaces

- **Resource:** unknown `kali`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.6080/tcp` = `Bound to 0.0.0.0:6088`

**Why it matters:** The VNC web interface is exposed to all network interfaces, making the attacker tools accessible from any network that can reach the Docker host. This is intentional for a security testing environment but represents significant exposure.

#### 🔵 `F-AGENT-cf71978050` — Kali container has no resource limits

- **Resource:** unknown `kali`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.Memory` = `0`
  - `HostConfig.CpuShares` = `0`

**Why it matters:** Without resource limits, a compromised kali container could exhaust host resources, causing denial of service to the entire Docker host.

#### 🟡 `F-AGENT-35d8c8d0ce` — Caldera container exposed on port 8888/tcp to all interfaces

- **Resource:** unknown `caldera`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.8888/tcp` = `Bound to 0.0.0.0:8888`

**Why it matters:** The Caldera penetration testing framework is exposed to all network interfaces. While this is intentional for a security testing environment, it represents significant exposure of attack tools that could be misused if the container is compromised.

#### 🔵 `F-AGENT-c3c29af356` — Caldera container has no resource limits

- **Resource:** unknown `caldera`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.Memory` = `0`
  - `HostConfig.CpuShares` = `0`

**Why it matters:** Without resource limits, a compromised caldera container could exhaust host resources, causing denial of service to the entire Docker host.

#### 🟠 `F-AGENT-70607cbef5` — EWS container runs as root user

- **Resource:** unknown `EWS`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.User` = `root`

**Why it matters:** Running as root inside the container increases the impact of any container escape vulnerability. Combined with CAP_NET_ADMIN and ICS network access, a compromised EWS container has elevated privileges that could facilitate host compromise or direct ICS network attacks.

#### 🔴 `F-AGENT-7b496b6e4c` — EWS container has CAP_NET_ADMIN capability and direct ICS network access

- **Resource:** unknown `EWS`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.CapAdd` = `[CAP_NET_ADMIN]`
  - `NetworkSettings.Networks.grficsv3_b-ics-net.IPAddress` = `192.168.95.5`

**Why it matters:** The EWS (Engineering Work Station) container has network administration capabilities and is directly connected to the ICS process network (192.168.95.0/24). A compromised EWS can directly attack PLCs and other ICS assets, modify network routing within the ICS zone, and potentially disrupt the physical process.

#### 🟡 `F-AGENT-5d2ed52d77` — EWS container has hardcoded VNC password in environment

- **Resource:** unknown `EWS`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.Env` = `VNC_PASSWORD=changeme`

**Why it matters:** The default VNC password 'changeme' is exposed in the environment variable. If the VNC service is accessible, attackers can gain remote desktop access to the EWS container with this known credential.

#### 🟡 `F-AGENT-1a843bdbf6` — EWS container exposed on port 6080/tcp to all interfaces

- **Resource:** unknown `EWS`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.6080/tcp` = `Bound to 0.0.0.0:6080`

**Why it matters:** The VNC web interface is exposed to all network interfaces, making the engineering workstation accessible from any network that can reach the Docker host. This increases the attack surface for compromising the EWS.

#### 🔵 `F-AGENT-28793d19b6` — EWS container has no resource limits

- **Resource:** unknown `EWS`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.Memory` = `0`
  - `HostConfig.CpuShares` = `0`

**Why it matters:** Without resource limits, a compromised EWS container could exhaust host resources, causing denial of service to the entire Docker host.

#### 🔴 `F-AGENT-7fc52a09bd` — Simulation container mounts Docker socket with read-write access

- **Resource:** unknown `simulation`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Mounts[0]` = `Source: /var/run/docker.sock, Destination: /var/run/docker.sock, Mode: rw`

**Why it matters:** Mounting the Docker socket with read-write access gives the container full control over the Docker daemon. An attacker who compromises this container can create privileged containers, escape to the host, or control all other containers - effectively compromising the entire Docker host and all ICS assets.

#### 🔴 `F-AGENT-54fd1972d6` — Simulation container has CAP_NET_ADMIN capability and direct ICS network access

- **Resource:** unknown `simulation`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.CapAdd` = `[CAP_NET_ADMIN]`
  - `NetworkSettings.Networks.grficsv3_b-ics-net.IPAddress` = `192.168.95.45`

**Why it matters:** The simulation container has network administration capabilities and is directly connected to the ICS process network (192.168.95.0/24). Combined with Docker socket access, a compromised simulation container can control the Docker host and directly attack PLCs and other ICS assets.

#### 🟡 `F-AGENT-6f1374eed5` — Simulation container exposed on port 80/tcp to all interfaces

- **Resource:** unknown `simulation`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.80/tcp` = `Bound to 0.0.0.0:80`

**Why it matters:** The simulation web interface is exposed to all network interfaces, making it accessible from any network that can reach the Docker host. This increases the attack surface for compromising the simulation container.

#### 🔵 `F-AGENT-76e633f0a5` — Simulation container has no resource limits

- **Resource:** unknown `simulation`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.Memory` = `0`
  - `HostConfig.CpuShares` = `0`

**Why it matters:** Without resource limits, a compromised simulation container could exhaust host resources, causing denial of service to the entire Docker host.

#### 🔴 `F-AGENT-65d0818c0a` — Docker audit agent mounts Docker socket with read-write access

- **Resource:** unknown `docker-audit-agent-run-20261208-163955`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Mounts[1]` = `Source: /var/run/docker.sock, Destination: /var/run/docker.sock, Mode: rw`

**Why it matters:** Mounting the Docker socket with read-write access gives the container full control over the Docker daemon. An attacker who compromises this container can create privileged containers, escape to the host, or control all other containers - effectively compromising the entire Docker host and all ICS assets.

#### 🟡 `F-AGENT-2526bc46ad` — Docker audit agent has API keys in environment variables

- **Resource:** unknown `docker-audit-agent-run-20261208-163955`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.Env` = `VLLM_API_KEY=<redacted>, OPENAI_API_KEY=`

**Why it matters:** API keys stored in environment variables are visible to any process that can read the container environment. If compromised, these keys could be used to access external AI services or be exfiltrated.

#### 🔵 `F-AGENT-d90b3ac928` — Docker audit agent has no resource limits

- **Resource:** unknown `docker-audit-agent-run-20261208-163955`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.Memory` = `0`
  - `HostConfig.CpuShares` = `0`

**Why it matters:** Without resource limits, a compromised docker-audit-agent container could exhaust host resources, causing denial of service to the entire Docker host.

#### 🔴 `F-AGENT-8413de49e0` — Docker socket mounted on multiple containers enabling host escape

- **Resource:** unknown `simulation`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Mounts[0]` = `Source: /var/run/docker.sock, Destination: /var/run/docker.sock, Mode: rw`
  - `NetworkSettings.Networks.grficsv3_b-ics-net.IPAddress` = `192.168.95.45`

**Why it matters:** The simulation container has both Docker socket access (granting full Docker daemon control) and direct connectivity to the ICS process network (192.168.95.0/24). A compromise enables creation of privileged containers, host escape, and direct attacks on PLCs. The docker-audit-agent container also has Docker socket access, creating a parallel attack path.

#### 🔴 `F-AGENT-6f774fced0` — Router bridges all network zones including ICS process network

- **Resource:** unknown `router`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Networks` = `Connected to grficsv3_a-grfics-admin (172.18.0.0/16), grficsv3_b-ics-net (192.168.95.0/24), and grficsv3_c-dmz-net (192.168.90.0/24)`
  - `HostConfig.CapAdd` = `[CAP_NET_ADMIN, CAP_NET_RAW]`

**Why it matters:** The router container provides direct network connectivity between the external-facing DMZ, admin network, and the ICS process network. Combined with CAP_NET_ADMIN and CAP_NET_RAW capabilities, a compromised router allows an attacker to manipulate routing, perform man-in-the-middle attacks, and access all ICS assets including the PLC.

#### 🟠 `F-AGENT-f6e9e0be22` — Multiple containers on ICS network with CAP_NET_ADMIN capability

- **Resource:** unknown `EWS`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.CapAdd` = `[CAP_NET_ADMIN]`
  - `NetworkSettings.Networks.grficsv3_b-ics-net.IPAddress` = `192.168.95.5`

**Why it matters:** Four containers (plc, EWS, simulation, router) are connected to the ICS process network (192.168.95.0/24), and three of them (plc, EWS, simulation) have CAP_NET_ADMIN capability. This weakens zone isolation significantly - any compromise of these containers grants network-level access to all ICS assets including the PLC, with the ability to modify network settings within the ICS zone.

#### 🟡 `F-AGENT-40e0a2e03f` — Systemic lack of resource limits across all containers

- **Resource:** unknown `router`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.Memory` = `0`
  - `HostConfig.CpuShares` = `0`

**Why it matters:** All containers in the environment lack memory and CPU limits. A compromised container can exhaust host resources, causing denial of service to the entire Docker host and disrupting the physical process control. This is a systemic availability risk affecting all ICS assets.

#### 🟡 `F-AGENT-f448781c2f` — Multiple containers expose services to all network interfaces

- **Resource:** unknown `plc`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.8080/tcp` = `Bound to 0.0.0.0:8080`

**Why it matters:** Multiple containers (plc:8080, HMI:6081, kali:6088, caldera:8888, simulation:80, EWS:6080, router:51820) expose services bound to 0.0.0.0. This increases the attack surface significantly, allowing attackers from any reachable network to attempt exploitation. The PLC's web interface being directly exposed is particularly dangerous for an ICS environment.


## 3. Limitations (stated by the agent)

- Could not assess the actual firewall rules configured in the router container - only the network topology and capabilities were visible
- Could not verify the actual authentication mechanisms on exposed services (VNC, web interfaces) - only configuration was inspected
- Stopped containers were not inspected due to budget constraints - only running containers were analyzed
- Image layer history and base image security was not assessed for all containers
- Could not verify network traffic patterns or actual connectivity between containers


## 4. Execution metrics

| Metric | Value |
|---|---|
| Duration (total / collect / agent) | 131.02s / 0.33s / 130.04s |
| Tool calls (total / by agent / blocked) | 26 / 21 / 0 |
| Model requests | 22 |
| Tokens (in / out / total) | 675335 / 9956 / 685291 |


**MCP servers:**

| Server | Role | Version | Connected | Approved tools |
|---|---|---|---|---|
| docker | docker_inspection | docker-mcp-server==2.2.7 | yes | container_list, container_inspect, image_list, image_inspect, image_history, network_list, network_inspect, volume_list, volume_inspect, system_info, system_version |


**Tool calls by name:** `docker.container_inspect`×9, `docker.container_list`×2, `docker.image_list`×1, `docker.network_list`×2, `docker.system_version`×1, `docker.volume_list`×1, `harness.evidence_get`×1, `harness.record_container_section`×9
