# WireGuard peer sessions in the RouterOS log, for rules 204105 and 204106 (204100-mikrotik_routeros.xml).
#
# RouterOS logs no WireGuard sessions of its own. Every 30 seconds this script looks at the peers of one WireGuard
# interface and logs, with the topics script,info:
#   wireguard user <peer> logged in from <address>    when a peer's last handshake becomes recent
#   wireguard user <peer> logged out from <address>   once it is more than 3 minutes old
# A live session renews its handshake every 2 minutes. <peer> is the peer's comment, else its name, else the start
# of its public key; <address> is where the peer last connected from. After a reboot, the peers online are logged in
# again; the ones offline then are not logged.
#
# Set interfaceName below to your WireGuard interface, upload this file to the router and run
#   /import file-name=WGscript.rsc
# The script remembers which peers are online in a global variable. RouterOS 7 keeps a scheduled script's global
# variables from one run to the next only when the script and the scheduler have the write and policy policies as
# well as read and test (tested on RouterOS 7.25.3): with fewer, every run logs every online peer in again.

/system script
add name=WGPeerStatus policy=read,write,policy,test dont-require-permissions=no source={
:local interfaceName "wireguard1"
:global WGPeerOnline
:if ([:typeof $WGPeerOnline] != "array") do={ :set WGPeerOnline [:toarray ""] }
:foreach peer in=[/interface wireguard peers find where interface=$interfaceName] do={
  :local key [/interface wireguard peers get $peer public-key]
  :local name [/interface wireguard peers get $peer comment]
  :if ([:len $name] = 0) do={
    :do { :set name [/interface wireguard peers get $peer name] } on-error={ :set name [:pick $key 0 8] }
  }
  :local from [/interface wireguard peers get $peer current-endpoint-address]
  :local handshake [/interface wireguard peers get $peer last-handshake]
  :local online false
  :if ([:typeof $handshake] = "time") do={ :if ($handshake < 3m) do={ :set online true } }
  :local was false
  :if ([:typeof ($WGPeerOnline->$key)] = "bool") do={ :set was ($WGPeerOnline->$key) }
  :if ($online && !$was) do={ :log info "wireguard user $name logged in from $from" }
  :if ($was && !$online) do={ :log info "wireguard user $name logged out from $from" }
  :set ($WGPeerOnline->$key) $online
}
}

/system scheduler
add name=WGPeerCheck interval=30s policy=read,write,policy,test on-event="/system script run WGPeerStatus"
