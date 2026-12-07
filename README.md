<div align="center">

<h1>erouter</h1>

<a href="https://github.com/Tape-Out/xrspec"><img alt="spec" src="https://img.shields.io/badge/spec-v0.3-2E3440?style=flat-square"></a>
<img alt="lang" src="https://img.shields.io/badge/lang-BSV+BH-4C6A92?style=flat-square">
<img alt="bus" src="https://img.shields.io/badge/bus-flat-5E81AC?style=flat-square">
<a href="LICENSE-MIT"><img alt="MIT" src="https://img.shields.io/badge/MIT-5E81AC?style=flat-square"></a>
<a href="LICENSE-APACHE"><img alt="Apache-2.0" src="https://img.shields.io/badge/Apache--2.0-6D8CB5?style=flat-square"></a>
<a href="LICENSE-MULAN"><img alt="MulanPSL-2.0" src="https://img.shields.io/badge/MulanPSL--2.0-8FC6D6?style=flat-square"></a>

<sub>Store-and-forward IPv4 router over RMII ports with RFC 1812 header checks, TTL, incremental checksum and a longest-prefix route table.</sub>

</div>

<hr>

<h3>Configuration</h3>

<div align="center">
<table>
<tr><th align="center" valign="middle"><small>Knob</small></th><th align="center" valign="middle"><small>Default</small></th><th align="center" valign="middle"><small>Type / Domain</small></th><th align="center" valign="middle"><small>Description</small></th></tr>
<tr><td align="center" valign="middle"><small><code>ports</code></small></td><td align="center" valign="middle"><small><code>4</code></small></td><td align="center" valign="middle"><small><code>[2, 4]</code></small></td><td align="center" valign="middle"><small>Parameter ports</small></td></tr>
<tr><td align="center" valign="middle"><small><code>routes</code></small></td><td align="center" valign="middle"><small><code>8</code></small></td><td align="center" valign="middle"><small><code>[2, 16]</code></small></td><td align="center" valign="middle"><small>Parameter routes</small></td></tr>
<tr><td align="center" valign="middle"><small><code>mtu</code></small></td><td align="center" valign="middle"><small><code>256</code></small></td><td align="center" valign="middle"><small><code>[64, 512]</code></small></td><td align="center" valign="middle"><small>Parameter mtu</small></td></tr>
<tr><td align="center" valign="middle"><small><code>frames</code></small></td><td align="center" valign="middle"><small><code>1</code></small></td><td align="center" valign="middle"><small><code>[1, 4]</code></small></td><td align="center" valign="middle"><small>Parameter frames</small></td></tr>
</table>
</div>

<details>
<summary><sub>Register Map</sub></summary>

<br />

<div align="center">
<table>
<tr><th align="center" valign="middle"><small>Offset</small></th><th align="center" valign="middle"><small>Register</small></th><th align="center" valign="middle"><small>Description</small></th></tr>
<tr><td align="center" valign="middle"><small><code>0x000</code></small></td><td align="center" valign="middle"><small><code>ctrl</code></small></td><td align="center" valign="middle"><small>control</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x010</code></small></td><td align="center" valign="middle"><small><code>machi</code></small></td><td align="center" valign="middle"><small>port MAC address, high 16 bits</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x014</code></small></td><td align="center" valign="middle"><small><code>maclo</code></small></td><td align="center" valign="middle"><small>port MAC address, low 32 bits</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x080</code></small></td><td align="center" valign="middle"><small><code>ipaddr</code></small></td><td align="center" valign="middle"><small>port IPv4 address, answered in ARP</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x100</code></small></td><td align="center" valign="middle"><small><code>rprefix</code></small></td><td align="center" valign="middle"><small>route destination prefix</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x104</code></small></td><td align="center" valign="middle"><small><code>rcfg</code></small></td><td align="center" valign="middle"><small>route prefix length, output port and valid bit</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x108</code></small></td><td align="center" valign="middle"><small><code>rnhhi</code></small></td><td align="center" valign="middle"><small>route next hop MAC address, high 16 bits</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x10C</code></small></td><td align="center" valign="middle"><small><code>rnhlo</code></small></td><td align="center" valign="middle"><small>route next hop MAC address, low 32 bits</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x400</code></small></td><td align="center" valign="middle"><small><code>rxcnt</code></small></td><td align="center" valign="middle"><small>frames received</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x404</code></small></td><td align="center" valign="middle"><small><code>fwdcnt</code></small></td><td align="center" valign="middle"><small>packets forwarded</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x408</code></small></td><td align="center" valign="middle"><small><code>fcscnt</code></small></td><td align="center" valign="middle"><small>frames dropped for a bad FCS or a receive error</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x40C</code></small></td><td align="center" valign="middle"><small><code>l2cnt</code></small></td><td align="center" valign="middle"><small>frames dropped for another destination MAC or a type other than IPv4</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x410</code></small></td><td align="center" valign="middle"><small><code>hdrcnt</code></small></td><td align="center" valign="middle"><small>packets dropped by the RFC 1812 header checks</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x414</code></small></td><td align="center" valign="middle"><small><code>ttlcnt</code></small></td><td align="center" valign="middle"><small>packets dropped because the TTL ran out</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x418</code></small></td><td align="center" valign="middle"><small><code>routecnt</code></small></td><td align="center" valign="middle"><small>packets dropped for no matching route</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x41C</code></small></td><td align="center" valign="middle"><small><code>longcnt</code></small></td><td align="center" valign="middle"><small>frames dropped for not fitting the frame buffer</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x420</code></small></td><td align="center" valign="middle"><small><code>busycnt</code></small></td><td align="center" valign="middle"><small>frames dropped because the port still held an unsent packet</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x424</code></small></td><td align="center" valign="middle"><small><code>arpcnt</code></small></td><td align="center" valign="middle"><small>ARP requests for a port address answered</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x0F4</code></small></td><td align="center" valign="middle"><small><code>arch_id</code></small></td><td align="center" valign="middle"><small>architecture identifier</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x0F8</code></small></td><td align="center" valign="middle"><small><code>cap</code></small></td><td align="center" valign="middle"><small>hardware capability mask</small></td></tr>
<tr><td align="center" valign="middle"><small><code>0x0FC</code></small></td><td align="center" valign="middle"><small><code>version</code></small></td><td align="center" valign="middle"><small>IP version</small></td></tr>
</table>
</div>

</details>

<hr>

<h3>Usage</h3>

```console
$ ran lint erouter
$ ran test erouter
$ ran export erouter -f rdl
```

<hr>

<h3>License</h3>

Licensed under [MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE), or [MulanPSL-2.0](LICENSE-MULAN).
