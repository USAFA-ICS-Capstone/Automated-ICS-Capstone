# Agent Security Assessment — `run-20261123-003943-6084`

**Agent status:** ok · **Overall risk (agent):** CRITICAL · **Generated:** 2026-11-23 00:42 UTC

**Model:** `vm-qwen35-122b` (vllm / `Qwen/Qwen3.5-122B-A10B`) · **Prompt:** v15 · **Snapshot:** `snap-40aed951173a7b4f`

> What the agent found by itself with read-only MCP tools. It did not see the deterministic findings. The findings are the agent's own claims and were not checked against the collected data: review them by hand.

## 1. Summary

The Docker-hosted ICS lab has critical security failures that provide multiple direct paths to the physical process controller (PLC). The most severe issue is the simulation container with Docker socket mounted (rw), enabling complete host compromise and bypassing all container isolation. The router container bridges all three networks (admin, DMZ, ICS) with IP forwarding enabled, creating a network pivot point. The Engineering Workstation (EWS) resides on the ICS process network with a hardcoded VNC password (changeme), providing direct remote access to PLC programming capability. The PLC's web interface is exposed externally on port 8080. All seven containers share the admin network, eliminating network segmentation. Multiple containers have hardcoded credentials (kali, EWS, HMI) and unnecessary CAP_NET_ADMIN capabilities. This configuration allows an attacker to reach the physical process through several paths: direct PLC web access, compromised EWS on the ICS network, or host escape via the simulation container's Docker socket.

Findings: 46 (critical 13, high 11, medium 14, low 8)


## 2. Findings

#### 🔴 `F-AGENT-24dc1093fd` — Router bridges all three networks with IP forwarding enabled

- **Resource:** unknown `router`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Networks` = `Connected to grficsv3_a-grfics-admin (172.18.0.3), grficsv3_b-ics-net (192.168.95.200), and grficsv3_c-dmz-net (192.168.90.200)`
  - `HostConfig.Sysctls.net.ipv4.ip_forward` = `1`

**Why it matters:** The router container is the only bridge between the DMZ (attacker zone), admin network, and ICS process network. With IP forwarding enabled and CAP_NET_ADMIN capability, a compromised router can route traffic directly to the PLC and physical process network.

#### 🟠 `F-AGENT-1e7ce52d35` — CAP_NET_ADMIN and CAP_NET_RAW capabilities granted

- **Resource:** unknown `router`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.CapAdd` = `[CAP_NET_ADMIN, CAP_NET_RAW]`

**Why it matters:** These capabilities allow network configuration changes including routing table manipulation, which combined with multi-network access enables lateral movement between security zones.

#### 🟡 `F-AGENT-4a27f8877b` — WireGuard port 51820 exposed to all interfaces

- **Resource:** unknown `router`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.51820/udp` = `0.0.0.0:51820`

**Why it matters:** The WireGuard VPN port is published to 0.0.0.0, making it accessible from any network. If the VPN has weak authentication, this provides external access to the internal network topology.

#### 🟡 `F-AGENT-86b9dc851e` — No security hardening (seccomp, apparmor, readonly rootfs)

- **Resource:** unknown `router`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.SecurityOpt` = `null`
  - `HostConfig.ReadonlyRootfs` = `false`

**Why it matters:** Missing security profiles and writable root filesystem increase the attack surface if the container is compromised.

#### 🔵 `F-AGENT-21a1e04c59` — Secret key in environment variable

- **Resource:** unknown `router`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.Env` = `FWUI_SECRET_KEY=some-long-secret-you-generate`

**Why it matters:** Secret keys in environment variables can be exposed through container inspection or logs, potentially allowing session hijacking or configuration tampering.

#### 🔴 `F-AGENT-c618253708` — PLC web interface exposed to all interfaces on port 8080

- **Resource:** unknown `plc`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.8080/tcp` = `0.0.0.0:8080`

**Why it matters:** The PLC's web management interface is directly accessible from any network. This is the physical process controller - direct external access allows attackers to potentially modify PLC logic, disrupt operations, or exfiltrate process data.

#### 🟠 `F-AGENT-34789aaaec` — PLC connected to both admin and ICS process networks

- **Resource:** unknown `plc`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Networks` = `Connected to grficsv3_a-grfics-admin (172.18.0.4) and grficsv3_b-ics-net (192.168.95.2)`

**Why it matters:** The PLC resides on the ICS process network (192.168.95.0/24) but is also reachable from the admin network. This expands the attack surface for the critical process controller.

#### 🟠 `F-AGENT-c3025e7f86` — CAP_NET_ADMIN capability granted to PLC

- **Resource:** unknown `plc`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.CapAdd` = `[CAP_NET_ADMIN]`

**Why it matters:** A PLC should not need network administration capabilities. This increases the impact of a compromise, potentially allowing network reconfiguration or lateral movement.

#### 🟡 `F-AGENT-a4092cb6ab` — No security hardening (seccomp, apparmor, readonly rootfs)

- **Resource:** unknown `plc`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.SecurityOpt` = `null`
  - `HostConfig.ReadonlyRootfs` = `false`

**Why it matters:** Missing security profiles on the PLC container increases the attack surface and makes persistence easier if compromised.

#### 🔵 `F-AGENT-327973f105` — No resource limits configured

- **Resource:** unknown `plc`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.Memory` = `0`
  - `HostConfig.CpuShares` = `0`

**Why it matters:** Unlimited resources could allow denial of service through resource exhaustion, affecting PLC availability.

#### 🔴 `F-AGENT-b477b21060` — Hardcoded VNC password in environment variable

- **Resource:** unknown `kali`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.Env` = `VNC_PASSWORD=changeme`

**Why it matters:** The attacker container has a hardcoded, trivial password (changeme) for VNC access. This provides immediate remote desktop access to a Kali Linux system with offensive security tools, which is on both admin and DMZ networks.

#### 🟠 `F-AGENT-0f91e35b67` — Kali attacker container connected to admin and DMZ networks

- **Resource:** unknown `kali`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Networks` = `Connected to grficsv3_a-grfics-admin (172.18.0.8) and grficsv3_c-dmz-net (192.168.90.6)`

**Why it matters:** A container with offensive security tools (Kali Linux) has network access to the admin zone and DMZ. Combined with the hardcoded password, this creates a direct path for attackers to launch attacks against ICS assets.

#### 🟠 `F-AGENT-0c006b3953` — VNC/noVNC interface exposed to all interfaces

- **Resource:** unknown `kali`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.6080/tcp` = `0.0.0.0:6088`

**Why it matters:** The web-based VNC interface is published to 0.0.0.0, making the Kali desktop accessible from any network. With the weak password, this enables remote attack capability.

#### 🟡 `F-AGENT-5182a2e220` — Container runs as root user

- **Resource:** unknown `kali`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.User` = `root`

**Why it matters:** Running as root increases the impact of any compromise within the container and may facilitate container escape attempts.

#### 🟡 `F-AGENT-eba7b9f5c7` — CAP_NET_ADMIN capability granted

- **Resource:** unknown `kali`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.CapAdd` = `[CAP_NET_ADMIN]`

**Why it matters:** Network administration capabilities on an attacker container enable packet manipulation, ARP spoofing, and other network-based attacks against adjacent systems.

#### 🔵 `F-AGENT-7eb1721f67` — No security hardening (seccomp, apparmor, readonly rootfs)

- **Resource:** unknown `kali`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.SecurityOpt` = `null`
  - `HostConfig.ReadonlyRootfs` = `false`

**Why it matters:** Missing security profiles increase the attack surface, though this is an attacker container by design.

#### 🟠 `F-AGENT-efc7acc2a3` — Caldera C2 server exposed to all interfaces on port 8888

- **Resource:** unknown `caldera`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.8888/tcp` = `0.0.0.0:8888`

**Why it matters:** Caldera is a cyber range and adversary emulation platform. Its C2 interface being exposed to 0.0.0.0 allows external access to attack orchestration capabilities from any network.

#### 🟡 `F-AGENT-6524229acf` — Caldera connected to admin and DMZ networks

- **Resource:** unknown `caldera`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Networks` = `Connected to grficsv3_a-grfics-admin (172.18.0.2) and grficsv3_c-dmz-net (192.168.90.250)`

**Why it matters:** The attack orchestration platform has network access to both the admin zone and DMZ, enabling lateral movement and attack staging against ICS assets.

#### 🟡 `F-AGENT-82472eda46` — Multiple service ports exposed

- **Resource:** unknown `caldera`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.ExposedPorts` = `2222/tcp, 7010/tcp, 7011/udp, 7012/tcp, 8022/tcp, 8443/tcp, 8853/tcp, 8888/tcp`

**Why it matters:** Multiple exposed ports increase the attack surface. Some may provide SSH, DNS, or other services that could be exploited.

#### 🔵 `F-AGENT-d7d8ec3d3b` — No security hardening (seccomp, apparmor, readonly rootfs)

- **Resource:** unknown `caldera`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.SecurityOpt` = `null`
  - `HostConfig.ReadonlyRootfs` = `false`

**Why it matters:** Missing security profiles increase the attack surface for this attack orchestration platform.

#### 🔵 `F-AGENT-91de073e20` — No resource limits configured

- **Resource:** unknown `caldera`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.Memory` = `0`
  - `HostConfig.CpuShares` = `0`

**Why it matters:** Unlimited resources could allow denial of service through resource exhaustion.

#### 🔴 `F-AGENT-f394f2eebe` — Hardcoded database and application credentials in environment variables

- **Resource:** unknown `HMI`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.Env` = `MYSQL_ROOT_PASSWORD=root, MYSQL_PASSWORD=root, TOMCAT_PASSWORD=tcuser, TOMCAT_USER=tcuser`

**Why it matters:** The HMI (SCADA LTS) container has hardcoded weak credentials for MySQL and Tomcat. This allows direct database and application access, potentially enabling manipulation of HMI data, process visualization, and control commands.

#### 🟠 `F-AGENT-5fbde623b0` — HMI web interface exposed to all interfaces on port 6081

- **Resource:** unknown `HMI`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.8080/tcp` = `0.0.0.0:6081`

**Why it matters:** The HMI web interface is published to 0.0.0.0, making the SCADA interface accessible from any network. Combined with weak credentials, this provides direct access to process monitoring and control.

#### 🟡 `F-AGENT-98dca2a6cf` — HMI connected to admin and DMZ networks

- **Resource:** unknown `HMI`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Networks` = `Connected to grficsv3_a-grfics-admin (172.18.0.6) and grficsv3_c-dmz-net (192.168.90.107)`

**Why it matters:** The HMI is on the DMZ and admin networks but not directly on the ICS process network. However, with weak credentials and network access, it could be used as a pivot point.

#### 🟡 `F-AGENT-be7738c520` — CAP_NET_ADMIN capability granted

- **Resource:** unknown `HMI`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.CapAdd` = `[CAP_NET_ADMIN]`

**Why it matters:** Network administration capabilities on an HMI container are unnecessary and increase the impact of compromise, potentially enabling network attacks.

#### 🟡 `F-AGENT-506995b26d` — MySQL database port exposed internally

- **Resource:** unknown `HMI`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.ExposedPorts.3306/tcp` = `{}`

**Why it matters:** The MySQL database port is exposed within the container network, which could allow database access from other containers on the same networks.

#### 🔵 `F-AGENT-594ef546c2` — No security hardening (seccomp, apparmor, readonly rootfs)

- **Resource:** unknown `HMI`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.SecurityOpt` = `null`
  - `HostConfig.ReadonlyRootfs` = `false`

**Why it matters:** Missing security profiles increase the attack surface for this critical HMI component.

#### 🔴 `F-AGENT-7bba8aa51e` — Hardcoded VNC password in environment variable

- **Resource:** unknown `EWS`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.Env` = `VNC_PASSWORD=changeme`

**Why it matters:** The Engineering Workstation has a hardcoded, trivial password (changeme) for VNC access. This is on the ICS process network, providing direct remote access to an engineering workstation that can program the PLC.

#### 🔴 `F-AGENT-e9aeb50e32` — EWS connected to both admin and ICS process networks

- **Resource:** unknown `EWS`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Networks` = `Connected to grficsv3_a-grfics-admin (172.18.0.7) and grficsv3_b-ics-net (192.168.95.5)`

**Why it matters:** The Engineering Workstation resides on the ICS process network (192.168.95.0/24) where the PLC operates. This provides direct network access to the physical process controller, enabling PLC programming and logic modification.

#### 🟠 `F-AGENT-a34fa8895a` — VNC/noVNC interface exposed to all interfaces

- **Resource:** unknown `EWS`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.6080/tcp` = `0.0.0.0:6080`

**Why it matters:** The web-based VNC interface is published to 0.0.0.0, making the Engineering Workstation desktop accessible from any network. With the weak password, this enables remote PLC programming capability.

#### 🟡 `F-AGENT-4757ce8f36` — Container runs as root user

- **Resource:** unknown `EWS`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.User` = `root`

**Why it matters:** Running as root increases the impact of any compromise within the container and may facilitate container escape attempts.

#### 🟡 `F-AGENT-2079ad5927` — CAP_NET_ADMIN capability granted

- **Resource:** unknown `EWS`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.CapAdd` = `[CAP_NET_ADMIN]`

**Why it matters:** Network administration capabilities on an engineering workstation enable network attacks against the ICS process network, including ARP spoofing and packet manipulation targeting the PLC.

#### 🔵 `F-AGENT-3e8ce3482a` — No security hardening (seccomp, apparmor, readonly rootfs)

- **Resource:** unknown `EWS`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.SecurityOpt` = `null`
  - `HostConfig.ReadonlyRootfs` = `false`

**Why it matters:** Missing security profiles increase the attack surface for this critical engineering workstation.

#### 🔴 `F-AGENT-e5f56d678c` — Docker socket mounted with read-write access

- **Resource:** unknown `simulation`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Mounts` = `/var/run/docker.sock:/var/run/docker.sock:rw`

**Why it matters:** The Docker socket is mounted inside the simulation container with read-write access. This provides full control over the Docker daemon, enabling container escape, creation of privileged containers, and complete host compromise. This is the most severe finding as it bypasses all container isolation.

#### 🔴 `F-AGENT-d870a1ab34` — Simulation connected to both admin and ICS process networks

- **Resource:** unknown `simulation`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Networks` = `Connected to grficsv3_a-grfics-admin (172.18.0.5) and grficsv3_b-ics-net (192.168.95.45)`

**Why it matters:** The simulation container is on the ICS process network where the PLC operates. Combined with Docker socket access, this provides a path from the process network to full host compromise and back to any container including the PLC.

#### 🟠 `F-AGENT-b24da86dac` — HTTP port 80 exposed to all interfaces

- **Resource:** unknown `simulation`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.80/tcp` = `0.0.0.0:80`

**Why it matters:** The simulation web interface is published to 0.0.0.0 on port 80, making it accessible from any network. This provides an entry point to a container with Docker socket access.

#### 🟠 `F-AGENT-8e57f5a67f` — CAP_NET_ADMIN capability granted

- **Resource:** unknown `simulation`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.CapAdd` = `[CAP_NET_ADMIN]`

**Why it matters:** Network administration capabilities combined with Docker socket access enable sophisticated network attacks and lateral movement within the ICS environment.

#### 🟡 `F-AGENT-734a4b2f15` — No security hardening (seccomp, apparmor, readonly rootfs)

- **Resource:** unknown `simulation`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.SecurityOpt` = `null`
  - `HostConfig.ReadonlyRootfs` = `false`

**Why it matters:** Missing security profiles increase the attack surface, though the Docker socket mount is the primary concern.

#### 🔵 `F-AGENT-52bc362d42` — No resource limits configured

- **Resource:** unknown `simulation`
- **Category:** other · **Severity:** low · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `HostConfig.Memory` = `0`
  - `HostConfig.CpuShares` = `0`

**Why it matters:** Unlimited resources could allow denial of service through resource exhaustion.

#### 🔴 `F-AGENT-5ee3d4140a` — Router bridges all three security zones with IP forwarding enabled

- **Resource:** unknown `router`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Networks` = `Connected to grficsv3_a-grfics-admin (172.18.0.3), grficsv3_b-ics-net (192.168.95.200), and grficsv3_c-dmz-net (192.168.90.200)`
  - `HostConfig.Sysctls.net.ipv4.ip_forward` = `1`

**Why it matters:** The router is the only container connecting the DMZ (attacker zone), admin network, and ICS process network. With IP forwarding and CAP_NET_ADMIN, a compromised router enables direct traffic routing to the PLC and physical process, bypassing network segmentation.

#### 🔴 `F-AGENT-a6320f0a91` — All containers share the admin network eliminating zone isolation

- **Resource:** unknown `grficsv3_a-grfics-admin`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Containers` = `simulation, HMI, kali, caldera, router, EWS, plc all on 172.18.0.0/16`

**Why it matters:** Every container including the PLC, attacker tools (kali, caldera), and engineering workstation (EWS) share the same admin network. This eliminates network segmentation, allowing lateral movement from any compromised container to the PLC and process network.

#### 🔴 `F-AGENT-a585d92482` — Multiple containers with hardcoded credentials on shared networks

- **Resource:** unknown `kali`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.Env` = `VNC_PASSWORD=changeme`
  - `NetworkSettings.Networks` = `Connected to grficsv3_a-grfics-admin (172.18.0.8) and grficsv3_c-dmz-net (192.168.90.6)`

**Why it matters:** The Kali attacker container has a hardcoded password (changeme) and connects to both admin and DMZ networks. Combined with the shared admin network, this provides immediate access to offensive tools that can pivot to any other container including the PLC.

#### 🔴 `F-AGENT-15b91f237f` — EWS on ICS network with hardcoded password provides direct PLC access path

- **Resource:** unknown `EWS`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.Env` = `VNC_PASSWORD=changeme`
  - `NetworkSettings.Networks` = `Connected to grficsv3_a-grfics-admin (172.18.0.7) and grficsv3_b-ics-net (192.168.95.5)`

**Why it matters:** The Engineering Workstation resides on the ICS process network (192.168.95.0/24) where the PLC operates, with a hardcoded VNC password. This provides direct remote access to a system that can program the PLC, enabling logic modification and process disruption.

#### 🔴 `F-AGENT-54872a4eea` — Simulation container Docker socket enables host escape from ICS network

- **Resource:** unknown `simulation`
- **Category:** other · **Severity:** critical · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Mounts` = `/var/run/docker.sock:/var/run/docker.sock:rw`
  - `NetworkSettings.Networks` = `Connected to grficsv3_a-grfics-admin (172.18.0.5) and grficsv3_b-ics-net (192.168.95.45)`

**Why it matters:** The simulation container on the ICS network has Docker socket mounted with rw access. This allows container escape to the Docker host, enabling creation of privileged containers and control over all other containers including the PLC, regardless of network isolation.

#### 🟠 `F-AGENT-c1be78ba4b` — HMI with hardcoded database credentials on DMZ and admin networks

- **Resource:** unknown `HMI`
- **Category:** other · **Severity:** high · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `Config.Env` = `MYSQL_ROOT_PASSWORD=root, MYSQL_PASSWORD=root, TOMCAT_PASSWORD=tcuser`
  - `NetworkSettings.Networks` = `Connected to grficsv3_a-grfics-admin (172.18.0.6) and grficsv3_c-dmz-net (192.168.90.107)`

**Why it matters:** The HMI (SCADA LTS) has hardcoded weak credentials for MySQL and Tomcat. While not directly on the ICS network, the shared admin network allows lateral movement from HMI to other containers including EWS and the PLC.

#### 🟡 `F-AGENT-935ac6184a` — Caldera C2 server exposed externally with network access to admin and DMZ

- **Resource:** unknown `caldera`
- **Category:** other · **Severity:** medium · **Confidence:** low · **Status:** potential (agent)
- **Evidence:**
  - `NetworkSettings.Ports.8888/tcp` = `0.0.0.0:8888`
  - `NetworkSettings.Networks` = `Connected to grficsv3_a-grfics-admin (172.18.0.2) and grficsv3_c-dmz-net (192.168.90.250)`

**Why it matters:** The Caldera adversary emulation platform is exposed externally and connected to admin and DMZ networks. This provides attack orchestration capability that can target other containers on the shared admin network.


## 3. Limitations (stated by the agent)

- Image vulnerability scanning (CVE analysis) was not performed - image_inspect and image_history were not called to check for known vulnerabilities in the container images.
- Stopped containers were not inspected beyond the initial list - only running containers were analyzed in detail.
- Volume contents and mounted data were not examined for sensitive data exposure.
- Container logs were not reviewed for evidence of active attacks or misconfigurations.
- Docker daemon configuration and security settings (seccomp profiles, apparmor policies at daemon level) were not assessed.
- Network traffic patterns and actual connectivity between containers were not tested - only network membership was verified.


## 4. Execution metrics

| Metric | Value |
|---|---|
| Duration (total / collect / scan / agent) | 195.5s / 0.39s / 30.71s / 162.95s |
| Tool calls (total / by agent / blocked) | 485 / 21 / 0 |
| Model requests | 22 |
| Tokens (in / out / total) | 652179 / 11841 / 664020 |


**MCP servers:**

| Server | Role | Version | Connected | Approved tools |
|---|---|---|---|---|
| docker | docker_inspection | docker-mcp-server==2.2.7 | yes | container_list, container_inspect, image_list, image_inspect, image_history, network_list, network_inspect, volume_list, volume_inspect, system_info, system_version |
| trivy | image_scanner | v0.68.2 | yes | scan_image, findings_list, findings_get, trivy_version |


**Tool calls by name:** `docker.container_inspect`×7, `docker.container_list`×2, `docker.image_list`×2, `docker.network_inspect`×3, `docker.network_list`×2, `docker.system_version`×1, `docker.volume_list`×1, `harness.record_container_section`×8, `trivy.findings_list`×450, `trivy.scan_image`×8, `trivy.trivy_version`×1
