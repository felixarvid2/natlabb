# Nätlabb

[Läs på svenska](README.md)

Nätlabb is a desktop program for Linux, written in Rust (egui). You draw a network, much as in Cisco Packet Tracer, but what you draw is built for real in the Linux kernel. Computers and routers are network namespaces, cables are veth pairs, switches are Linux bridges or Open vSwitch, and there are also VXLAN tunnels and TAP interfaces for real virtual machines.

![Lab 02A in Nätlabb with two hosts, two computers and a VXLAN tunnel](docs/skarmbild.png)

This page covers the essentials. The details are in the Swedish [handbook](docs/handbok/).

## Install

Download `natlabb_<version>_amd64.deb` from [Releases](https://github.com/felixarvid2/natlabb/releases/latest) and install it:

```
sudo apt install ./natlabb_*_amd64.deb
```

The package pulls in what the program needs. Open vSwitch, tcpdump, nftables, QEMU, dnsmasq-base and isc-dhcp-client come as recommended packages. Wireshark is optional. The package requires glibc 2.39, that is, Ubuntu 24.04 or Debian 13 (trixie) and later. Then **Nätlabb** is in the application menu, or run `natlabb` in a terminal.

The program looks for new versions when it starts, at most once a day. On the command line: `natlabb update --check`, or `sudo natlabb update` to install. The buttons that install programs and update Nätlabb use `apt`; on other systems they show what to install yourself.

### Build from source

Install Rust with [rustup](https://rustup.rs) and the packages that are needed:

```
sudo apt install iproute2 openvswitch-switch tcpdump nftables curl ca-certificates
cargo build --release
./target/release/natlabb
```

The Debian package is built with `sh packaging/build-deb.sh` and ends up in `target/debian/`.

## Protecting the lab file

The lab file is JSON and holds the lab's passwords and keys. **File, Protect with password…**
encrypts the whole lab (Argon2id with 64 MiB and three passes, XChaCha20-Poly1305). The same item
changes the password or removes the protection. **If you forget the password the file cannot be
opened.**

Commands that read a lab file ask for the password in the terminal. Without a terminal use
`--losenordsfil FILE` (`-` reads the first line of stdin). `natlabb skydda FILE` protects or changes
the password, `natlabb oppna-skydd FILE` removes it, and `natlabb utan-hemligheter FILE -o OUT`
(**File, Save without secrets…**) writes a copy with all passwords and keys empty. The MCP server
does not read lab files.

The protection covers the lab file, its snapshots and the saved state of the built network. It does
not cover the built network itself (`/run/natlabb` and process arguments), the build log,
recordings (passwords masked), exported scripts (they contain the passwords), assignment files and
submissions, or cloud-init files of virtual machines.

## Language

In the window, choose under **View → Språk / Language**: follow the system, Swedish or English. The choice is saved in `~/.config/natlabb/language.json`, so that the command line speaks the same language. The environment variable `NATLABB_LANG` (`en`, `sv` or `system`) takes precedence:

```
NATLABB_LANG=en natlabb --help
```

Without the variable or a saved choice, the command line is in Swedish. Commands, flags, JSON, exported files and the comments in `show running-config` are the same in both languages, so many flag names are Swedish.

## Your first lab

1. Start Nätlabb. In the welcome window you can start a five-minute guide, open a ready-made lab or begin with an empty drawing. **Help → Welcome and guide** opens it again.
2. Choose a device in the palette on the left and click the canvas to place it.
3. Choose **Cable** and click two devices. An interface is created on each side.
4. Set addresses, gateway, VLAN and other settings in the panel on the right.
5. Choose how to get root for the build: **pkexec**, **sudo** or **root**, and connect. Use a lab computer or a virtual machine.
6. Right-click a device and choose **Console**, or ping from it.

You can draw as an ordinary user. Choose a dry run before connecting to simulate a build and follow the commands in the **Log** tab.

## Build and tear down

There are two modes, switched at the start of the toolbar:

- **Build directly** (default). Every change is built on the real system after a short pause. Only what changed is rebuilt.
- **Build with button**. Edit freely, then press **Build** (F5) to build everything, or **Tear down** to remove it.

Before a build, **Review changes** shows what is created, changed and removed, the risks and the commands. If a step fails, what was built is undone. Everything Nätlabb creates is marked, and tear-down only removes marked things.

The network stays when you close the program. Tear it down to remove it.

## Main features

- **See what happens:** every real command in the log, a console and a terminal per device, packet capture on a cable, Wireshark, green and red status dots.
- **Cables:** delay, jitter, packet loss and bandwidth limit (netem), QoS, link aggregation (bonding and LACP), MLAG toward two switches.
- **Traffic generator:** web, calls, video, downloads, DNS and backups at the same time between the lab's own devices, with rate, response time, loss, jitter and an estimated MOS per stream, to show what QoS does. Plain sockets only, with hard limits.
- **Flow analysis:** routers and Linux bridges export NetFlow v9 or IPFIX and Open vSwitch sFlow to a collector in the lab; the Flows window shows who talks to whom over time, with top lists and `show ip cache flow`.
- **Metrics:** turn on Metrics on devices and add Prometheus; Nätlabb runs its own exporter in every measured namespace, alert rules come from the drawing, the Metrics window plots them, `natlabb matt FILE --fraga PROMQL` queries them, and Grafana (Docker or Podman) gets two ready dashboards on 127.0.0.1.
- **Switching:** VLAN and trunks, QinQ, STP, RSTP and MSTP, LLDP, port security, port mirroring (SPAN), DHCP snooping and ARP inspection, 802.1X with RADIUS.
- **Routing:** static routes, OSPF, BGP and RIP with FRR, BFD, IS-IS, MPLS with L3VPN, VRF, EVPN with VXLAN, multicast, VRRP, two internet providers with policy-based routing.
- **Addressing and access:** DHCP, network boot (PXE), IPv6, NAT64 and DNS64, PPPoE, wireless, NAT and firewall with zones and rules.
- **Services:** web (with HTTPS), DNS (with DNSSEC), load balancer, database, mail, directory (LDAP), file server (Samba and NFS), proxy, VPN (WireGuard, OpenVPN, IPsec), IDS/IPS, NTP, syslog, SNMP monitoring.
- **Zero trust:** an access gateway (nginx with client certificates from the lab CA) that lets users into published web applications by group, revocation and conditions; a decision log, a users by applications matrix and a test of real access. Template `zerotrust`.
- **Troubleshooting:** trace the path between two devices, search the whole network for faults, packet flow animation, speed test (iperf3), fault test of the built network, routing, ARP and MAC tables.
- **Learning:** Nätlabb Academy with exercises and exams, your own missions, random faults, and a classroom mode where the teacher makes assignments and grades a folder of hand-ins (files only, nothing is sent).
- **Documentation and exchange:** lab report as HTML, image export, snapshots and comparison, containerlab and Ansible export, import of configuration from Cisco, Juniper (Junos) and MikroTik (RouterOS), not tested with configuration from a real device.
- **NetBox:** draw a network from your own NetBox (3.7 or 4.x) or update addresses in a drawing, and write the lab's prefixes, VLANs and addresses (optionally devices) to it after a dry run. Only objects tagged `natlabb` are ever changed and nothing is deleted.
- **Beyond one computer and namespaces:** real VMs, Azure VMs and AWS EC2 instances, Docker and Podman containers, a lab spread over several computers.
- **Command line in routers and switches**, similar to the one on network equipment.
- **AI:** a built-in assistant and tutor, and an MCP server so that your own AI client can build.

## Command line

A selection; `natlabb --help` lists everything. `FILE` is a topology file.

```
natlabb template [id] [file]         # create a template (without id: list them)
natlabb check FILE                   # check a topology file
natlabb plan FILE [--from OLD] [--live]   # preview: created, changed, removed, risks, commands
sudo natlabb apply FILE [--dry-run] [--keep-on-error] [--resume] [--from OLD] [--yes]
sudo natlabb teardown FILE [--force] [--dry-run]
natlabb script FILE [--teardown] [--sudo]
natlabb journal FILE [-n N] [--details]   # what was done, what failed and was undone
sudo natlabb zerotrust FILE [--prova USER APP] [--dator DEVICE] [--json]   # access gateway
natlabb report FILE [--ut OUTFILE]   # lab report as HTML
natlabb trace FILE FROM TO [--live]  # follow the path between two devices or IP addresses
natlabb troubleshoot FILE [--live]   # look for faults (changes nothing)
natlabb routes FILE DEVICE           # routing table
sudo natlabb mac FILE SWITCH         # MAC table of a switch
sudo natlabb speedtest FILE --fran pc1 --till pc2
sudo natlabb trafik FILE --profil kontor --tid 30 [--json]
sudo natlabb flode FILE [--minuter 5] [--nod NAME] [--json]   # flow analysis
sudo natlabb faulttest FILE --fel F --mellan A,B
natlabb snapshot save|list|diff|restore|delete FILE …
sudo natlabb discover [-o FILE]      # read the network on this computer
natlabb kommandorad FILE DEVICE      # IOS-like command line for a router or switch
natlabb mcp                          # MCP server for AI assistants
natlabb ai FILE "QUESTION"           # the AI assistant on a topology file
```

### IOS-like command line

```
sudo natlabb kommandorad lab.json r1
sudo natlabb kommandorad lab.json r1 < commands.txt
```

`enable`, `configure terminal`, `exit`, `end`, `do`, `no`, unambiguous abbreviations, `?`, Tab and `| include` work. `show` reads the built network, `show running-config` comes from the drawing, and `configure` changes the drawing. The file is saved with `write memory`; with `--bygg` the difference is also built. What does not exist answers that it is not supported in Nätlabb.

## Requirements

- Linux. Tested on Ubuntu 24.04. iproute2 is required.
- Open vSwitch needs `openvswitch-switch`. Without the kernel module openvswitch, OVS bridges are created in user space.
- Capture needs `tcpdump`, firewall rules need `nftables`, DHCP needs `dnsmasq-base` and `isc-dhcp-client`.
- Each service needs its own program, for example `nginx` or `apache2`, `bind9`, `haproxy`, `postgresql`. The full list is in the [Swedish README](README.md#krav-och-begränsningar).
- Kernel modules: `8021q` for VLAN subinterfaces, `sch_netem` for cable properties, `bonding` for link aggregation.
- Virtual machines need `qemu-system-x86`, `qemu-utils` and `cloud-image-utils`.
- The helper process that runs as root only runs allowed commands and does not touch the computer's own network cards, loopback or default route.

**Warning:** The program changes the computer's real network, as root. Run it in a virtual machine or on a lab computer.

## Development

```
cargo test
```

See [the Swedish README](README.md#utveckling) for the real network tests and the layout of the source code.
