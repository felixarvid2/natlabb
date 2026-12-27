# mar/01/2024 10:00:00 by RouterOS 6.49.10
/interface bonding
add mode=802.3ad name=bond1 slaves=ether2,ether3
/ip address
add address=10.0.1.1/30 interface=ether1
add address=10.0.9.1/24 interface=bond1
add address=10.0.8.1/24 interface=ether4
/routing ospf instance
set [ find default=yes ] router-id=10.255.1.1 distribute-default=always-as-type-1
/routing ospf interface
add interface=ether4 passive=yes
add cost=20 interface=ether1
/routing ospf network
add area=backbone network=10.0.1.0/30
add area=backbone network=10.0.8.0/24
/routing bgp instance
set default as=65010 redistribute-connected=yes router-id=10.255.1.1
/routing bgp peer
add name=isp remote-address=10.0.1.2 remote-as=65000 tcp-md5-key=pahittbgp
/routing bgp network
add network=10.0.8.0/24
/system identity
set name=v6gw
