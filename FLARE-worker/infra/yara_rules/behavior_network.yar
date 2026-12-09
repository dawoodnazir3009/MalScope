import "pe"

rule MalScope_Potential_PE_Socket_Listener : potential_malware network static_indicator
{
    meta:
        description = "Imports socket creation, bind, listen, and accept. This is a network listener capability."
    condition:
        pe.is_pe and
        pe.imports(/^ws2_32\.dll$/i, /^(socket|WSASocket[AW])$/) and
        pe.imports(/^ws2_32\.dll$/i, /^bind$/) and
        pe.imports(/^ws2_32\.dll$/i, /^listen$/) and
        pe.imports(/^ws2_32\.dll$/i, /^(accept|WSAAccept)$/)
}

rule MalScope_Potential_PE_Connect_And_Transfer : potential_malware network static_indicator
{
    meta:
        description = "Imports socket creation, an outbound connection function, and a send or receive function."
    condition:
        pe.is_pe and
        pe.imports(/^ws2_32\.dll$/i, /^(socket|WSASocket[AW])$/) and
        pe.imports(/^ws2_32\.dll$/i, /^(connect|WSAConnect)$/) and
        pe.imports(/^ws2_32\.dll$/i, /^(send|recv|WSASend|WSARecv)$/)
}

rule MalScope_Potential_PE_Literal_IP_URL : potential_malware network static_indicator
{
    meta:
        description = "Embeds a URL with a literal IPv4 host and imports a networking library. Check the destination separately."
    strings:
        $url = /https?:\/\/([0-9]{1,3}\.){3}[0-9]{1,3}([:\/?#]|$)/ ascii wide nocase
    condition:
        pe.is_pe and $url and
        pe.imports(/^(ws2_32|winhttp|wininet|urlmon)\.dll$/i, /./)
}
