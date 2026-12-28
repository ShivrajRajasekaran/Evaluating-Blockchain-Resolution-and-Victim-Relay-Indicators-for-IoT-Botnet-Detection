# Offline positive-control fixture (revision R1, review item P1-6)

HAND-WRITTEN TEST DATA. Not a capture: no packet was sent, recorded or
replayed to produce these files, and no host named in them was contacted or
resolved. The logs are Zeek-format TSV text written by hand so the bundle
feature path can be shown to fire on each extractor.

Addresses are from the documentation ranges (RFC 5737: 198.51.100.0/24 and
203.0.113.0/24) or a private LAN (192.168.1.0/24). The TLS server name is one
of the configured gateway hosts in configs/default.yaml, compared as a string.

# IP Addresses
    - Infected device: 192.168.1.50
    - Default GW: 192.168.1.1

Windows (300 s grid from 2019-01-01T00:00:00Z):
- W0: DNS query for the gateway name; one TLS session whose SNI is a listed
  gateway; 30 s later an HTTP GET with a key parameter (server-list pattern);
  SSDP to 239.255.255.250:1900; an HTTP control request whose URI carries the
  WANIPConnection marker.
- W1: SSDP plus a realistic UPnP control request to /upnp/control/WANIPConn1.
  Its action would be carried only in the SOAPAction header or the body, which
  Zeek's default http.log does not record, so the current detector cannot see
  it (a known false negative, pinned by the test).
- W2: NTP flows only, no TLS or HTTP session (a 0/0 gateway proportion).
- W3: 16 TLS sessions to the listed gateway (above the 3.0 contacts/min rule).
