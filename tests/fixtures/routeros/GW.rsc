# 2026-02-01 10:00:00 by RouterOS 7.16.1
# software id = ABCD-1234
#
# model = RB4011
/interface bridge
add name=br1 vlan-filtering=yes priority=0x1000 protocol-mode=rstp
/interface ethernet
set [ find default-name=ether1 ] comment="till isp" name=wan
set [ find default-name=ether2 ] comment="trunk till sw"
/interface vlan
add interface=br1 name=vlan10 vlan-id=10
add interface=br1 name=vlan20 vlan-id=20
/interface list
add name=WAN
add name=LAN
/ip pool
add name=pool10 ranges=10.20.10.100-10.20.10.200
/ip dhcp-server
add address-pool=pool10 interface=vlan10 lease-time=10m name=dhcp10
/interface bridge port
add bridge=br1 interface=ether2
add bridge=br1 interface=ether3 pvid=10
add bridge=br1 interface=ether4 pvid=20
/interface bridge vlan
add bridge=br1 tagged=br1,ether2 vlan-ids=10
add bridge=br1 tagged=br1,ether2 vlan-ids=20
/interface list member
add interface=wan list=WAN
add interface=vlan10 list=LAN
add interface=vlan20 list=LAN
/ip address
add address=10.20.10.1/24 interface=vlan10
add address=10.20.20.1/24 interface=vlan20
add address=203.0.113.10/24 interface=wan
/ip dhcp-server network
add address=10.20.10.0/24 dns-server=10.20.10.1 gateway=10.20.10.1
/ip dhcp-server lease
add address=10.20.10.5 mac-address=02:00:00:00:00:05
/ip dns
set servers=192.0.2.53,192.0.2.54
/ip firewall filter
add action=accept chain=input connection-state=established,related,untracked
add action=accept chain=forward connection-state=established,related,untracked
add action=drop chain=forward connection-state=invalid
add action=drop chain=forward comment="allt nytt fran wan" connection-nat-state=!dstnat connection-state=new in-interface-list=WAN
/ip firewall nat
add action=masquerade chain=srcnat out-interface-list=WAN
add action=dst-nat chain=dstnat dst-port=8080 in-interface=wan protocol=tcp to-addresses=10.20.10.5 to-ports=80
/ip route
add gateway=203.0.113.1
/interface wireguard
add listen-port=13231 name=wg0 private-key="PAHITTwgprivat="
/snmp
set contact=it enabled=yes
/snmp community
add addresses=0.0.0.0/0 name=hemligcommunity
/ppp secret
add name=anna password=pahittlosen
/system identity
set name=gw
/system ntp client
set enabled=yes
/system ntp client servers
add address=192.0.2.123
/system logging action
add name=fjarr remote=192.0.2.99 target=remote
/system script
add name=backup source="/export password=pahittskript"
