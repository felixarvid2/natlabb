# 2026-03-01 09:00:00 by RouterOS 7.16.1
/interface bridge
add name=br0 protocol-mode=none vlan-filtering=yes
/interface ethernet
set [ find default-name=ether1 ] comment="trunk till imjunos ge-0/0/1"
set [ find default-name=ether2 ] comment="skrivaren"
/interface vlan
add interface=br0 name=vlan10 vlan-id=10
add interface=br0 name=vlan20 vlan-id=20
add interface=br0 name=vlan30 vlan-id=30
/interface bridge port
add bridge=br0 interface=ether1 frame-types=admit-only-vlan-tagged
add bridge=br0 interface=ether2 pvid=30
/interface bridge vlan
add bridge=br0 tagged=br0,ether1 vlan-ids=10
add bridge=br0 tagged=br0,ether1 vlan-ids=20
add bridge=br0 tagged=br0 untagged=ether2 vlan-ids=30
/ip address
add address=10.0.10.2/30 interface=vlan10
add address=10.0.20.2/30 interface=vlan20
add address=10.3.0.1/24 interface=vlan30
/routing ospf instance
add name=default router-id=3.3.3.3
/routing ospf area
add area-id=0.0.0.0 instance=default name=backbone
/routing ospf interface-template
add area=backbone interfaces=vlan10,vlan20
add area=backbone networks=10.3.0.0/24 passive
/ppp secret
add name=anna password=pahittlosen
/system identity
set name=immikro
