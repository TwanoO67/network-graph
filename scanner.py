"""Network topology scanner — discovers hosts, enriches via SNMP, builds a graph."""

import re
import socket
import struct
import subprocess
import threading
import time
import ipaddress
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

try:
    from pysnmp.hlapi import (
        getCmd, nextCmd, SnmpEngine, CommunityData,
        UdpTransportTarget, ContextData, ObjectType, ObjectIdentity,
    )
    SNMP_AVAILABLE = True
except ImportError:
    SNMP_AVAILABLE = False

# ── OUI vendor table ──────────────────────────────────────────────────────────

OUI_VENDORS = {
    # Cisco
    "00000C": "Cisco", "000142": "Cisco", "000196": "Cisco", "00049A": "Cisco",
    "0018E7": "Cisco", "001906": "Cisco", "001B54": "Cisco", "001D45": "Cisco",
    "001F27": "Cisco", "002155": "Cisco", "002231": "Cisco", "002304": "Cisco",
    "002413": "Cisco", "002497": "Cisco", "002545": "Cisco", "0026CB": "Cisco",
    "2C3124": "Cisco", "3C08F6": "Cisco", "3CCE73": "Cisco", "442B03": "Cisco",
    "5057A8": "Cisco", "5897BD": "Cisco", "60735C": "Cisco", "6C9989": "Cisco",
    "7486E2": "Cisco", "78BAF9": "Cisco", "84B59C": "Cisco", "887556": "Cisco",
    "906CAC": "Cisco", "9440C9": "Cisco", "A4934C": "Cisco", "B0AA77": "Cisco",
    "BC1665": "Cisco", "C46413": "Cisco", "C89C1D": "Cisco", "CCEF48": "Cisco",
    "D4E880": "Cisco", "D8B190": "Cisco", "DC7B94": "Cisco", "E02F6D": "Cisco",
    "E4AA5D": "Cisco", "EC1D8B": "Cisco", "F06281": "Cisco", "F4CFA2": "Cisco",
    "F8B7E2": "Cisco", "FC5B39": "Cisco",
    # Ubiquiti
    "00156D": "Ubiquiti", "002722": "Ubiquiti", "0418D6": "Ubiquiti",
    "0C8063": "Ubiquiti", "18E829": "Ubiquiti", "1C8341": "Ubiquiti",
    "24A43C": "Ubiquiti", "245A4C": "Ubiquiti", "44D9E7": "Ubiquiti",
    "5043B4": "Ubiquiti", "602232": "Ubiquiti", "687251": "Ubiquiti",
    "7483C2": "Ubiquiti", "788A20": "Ubiquiti", "802AA8": "Ubiquiti",
    "DC9FDB": "Ubiquiti", "E063DA": "Ubiquiti", "F09FC2": "Ubiquiti",
    "FCECDA": "Ubiquiti", "B4FBE4": "Ubiquiti",
    # Netgear
    "00095B": "Netgear", "000FB5": "Netgear", "00146C": "Netgear",
    "001B2F": "Netgear", "001E2A": "Netgear", "00223F": "Netgear",
    "0024B2": "Netgear", "0026F2": "Netgear", "100D7F": "Netgear",
    "1CAFF7": "Netgear", "20E52A": "Netgear", "288088": "Netgear",
    "2C3033": "Netgear", "30469A": "Netgear", "4494FC": "Netgear",
    # TP-Link
    "001D0F": "TP-Link", "0023CD": "TP-Link", "002719": "TP-Link",
    "14CC20": "TP-Link", "18A6F7": "TP-Link", "1C3BF3": "TP-Link",
    "286C07": "TP-Link", "2CAE3A": "TP-Link", "30DE4B": "TP-Link",
    "3460F9": "TP-Link", "382C4A": "TP-Link", "3C52A1": "TP-Link",
    "40169F": "TP-Link", "44334C": "TP-Link", "50BD5F": "TP-Link",
    "54C80F": "TP-Link", "60A44C": "TP-Link", "647002": "TP-Link",
    "704F57": "TP-Link", "74DA38": "TP-Link", "784476": "TP-Link",
    "7C8BCA": "TP-Link", "8035C1": "TP-Link", "8416F9": "TP-Link",
    "882593": "TP-Link", "90F652": "TP-Link", "940C6D": "TP-Link",
    "98DAC4": "TP-Link", "A0F3C1": "TP-Link", "A8574E": "TP-Link",
    "AC84C6": "TP-Link", "B0487A": "TP-Link", "B4B024": "TP-Link",
    "C4E984": "TP-Link", "C8D3A3": "TP-Link", "D8150D": "TP-Link",
    "D84732": "TP-Link", "E4C32A": "TP-Link", "E8DE27": "TP-Link",
    "EC086B": "TP-Link", "F4EC38": "TP-Link", "F81A67": "TP-Link",
    "FCD733": "TP-Link",
    # Apple
    "000393": "Apple", "000A27": "Apple", "000A95": "Apple", "001124": "Apple",
    "001451": "Apple", "0016CB": "Apple", "0017F2": "Apple", "0019E3": "Apple",
    "001B63": "Apple", "001CB3": "Apple", "001D4F": "Apple", "001E52": "Apple",
    "001EC2": "Apple", "001F5B": "Apple", "001FF3": "Apple", "0021E9": "Apple",
    "002241": "Apple", "002312": "Apple", "002332": "Apple", "00236C": "Apple",
    "0023DF": "Apple", "002436": "Apple", "002500": "Apple", "00254B": "Apple",
    "0025BC": "Apple", "002608": "Apple", "00264A": "Apple", "0026B0": "Apple",
    "0026BB": "Apple", "003EE1": "Apple", "040CCE": "Apple", "041552": "Apple",
    "041E64": "Apple", "042665": "Apple", "04489A": "Apple", "045453": "Apple",
    "04F7E4": "Apple", "080007": "Apple", "0C1539": "Apple", "0C3E9F": "Apple",
    "0C4DE9": "Apple", "0C74C2": "Apple", "0C771A": "Apple", "0CBC9F": "Apple",
    "101C0C": "Apple", "1040F3": "Apple", "10417F": "Apple", "1093E9": "Apple",
    "109ADD": "Apple", "14109F": "Apple", "14205E": "Apple", "145A05": "Apple",
    "148FC6": "Apple", "1499E2": "Apple", "182032": "Apple", "183451": "Apple",
    "186590": "Apple", "189EFC": "Apple", "18AF61": "Apple", "18AF8F": "Apple",
    "18E7F4": "Apple", "1C1AC0": "Apple", "1C36BB": "Apple", "1C5CF2": "Apple",
    "1CE62B": "Apple", "2078F0": "Apple", "207D74": "Apple", "209BCD": "Apple",
    "20C9D0": "Apple", "241EEB": "Apple", "24240E": "Apple", "245BA7": "Apple",
    "24A074": "Apple", "24AB81": "Apple", "24E314": "Apple", "280B5C": "Apple",
    "283737": "Apple", "28565A": "Apple", "286ABA": "Apple", "2C1F23": "Apple",
    "2C200B": "Apple", "2CB43A": "Apple", "2CF0A2": "Apple", "3010E4": "Apple",
    "3035AD": "Apple", "30636B": "Apple", "3090AB": "Apple", "30F7C5": "Apple",
    "341298": "Apple", "34159E": "Apple", "34363B": "Apple", "3451C9": "Apple",
    "34A395": "Apple", "34AB37": "Apple", "34C059": "Apple", "34E2FD": "Apple",
    "380F4A": "Apple", "38539C": "Apple", "3866F0": "Apple", "38B54D": "Apple",
    "3C0754": "Apple", "3C15C2": "Apple", "3C2EF9": "Apple", "3CD0F8": "Apple",
    "403CFC": "Apple", "404D7F": "Apple", "406C8F": "Apple", "40A6D9": "Apple",
    "40B395": "Apple", "40CBC0": "Apple", "40D32D": "Apple", "440010": "Apple",
    "442A60": "Apple", "444C0C": "Apple", "44D884": "Apple", "44FB42": "Apple",
    "48437C": "Apple", "4860BC": "Apple", "48746E": "Apple", "48A195": "Apple",
    "48BF6B": "Apple", "48D705": "Apple", "48E9F1": "Apple",
    # Samsung
    "000F45": "Samsung", "001247": "Samsung", "0012FB": "Samsung",
    "001599": "Samsung", "0015B9": "Samsung", "001632": "Samsung",
    "00166B": "Samsung", "0016DB": "Samsung", "0017C9": "Samsung",
    "0017D5": "Samsung", "0018AF": "Samsung", "001A8A": "Samsung",
    "001B98": "Samsung", "001C43": "Samsung", "001D25": "Samsung",
    "001E7D": "Samsung", "001FCC": "Samsung", "002119": "Samsung",
    "002339": "Samsung", "002399": "Samsung", "0023D6": "Samsung",
    "002454": "Samsung", "002490": "Samsung", "002491": "Samsung",
    "002566": "Samsung", "002567": "Samsung", "002637": "Samsung",
    "0C715D": "Samsung", "101DC0": "Samsung", "10D38A": "Samsung",
    # HP
    "0001E6": "HP", "000629": "HP", "000802": "HP", "000E7F": "HP",
    "000F61": "HP", "001083": "HP", "00110A": "HP", "001185": "HP",
    "001279": "HP", "001438": "HP", "001560": "HP",
    # Aruba (HP)
    "000B86": "Aruba", "001A1E": "Aruba", "24DEC6": "Aruba",
    "40E3D6": "Aruba", "6CF37F": "Aruba", "84D47E": "Aruba",
    "94B40F": "Aruba", "ACA31E": "Aruba", "CC8BE1": "Aruba", "D8C7C8": "Aruba",
    # Juniper
    "000585": "Juniper", "00121E": "Juniper", "0019E2": "Juniper",
    "001BC0": "Juniper", "002159": "Juniper", "00239C": "Juniper",
    "002688": "Juniper", "288A1C": "Juniper", "40B4F0": "Juniper",
    "44F477": "Juniper", "482254": "Juniper", "5C4527": "Juniper",
    "648788": "Juniper", "80711F": "Juniper", "841888": "Juniper",
    "A8D0E5": "Juniper", "B0C69A": "Juniper", "F4A739": "Juniper",
    # MikroTik
    "000C42": "MikroTik", "18FD74": "MikroTik", "2CC81B": "MikroTik",
    "488F5A": "MikroTik", "4C5E0C": "MikroTik", "64D154": "MikroTik",
    "6C3B6B": "MikroTik", "744D28": "MikroTik", "B869F4": "MikroTik",
    "C4AD34": "MikroTik", "CC2DE0": "MikroTik", "D401C3": "MikroTik",
    "DC2C6E": "MikroTik", "E48D8C": "MikroTik",
    # Raspberry Pi
    "B827EB": "Raspberry Pi", "DCA632": "Raspberry Pi",
    "E45F01": "Raspberry Pi", "28CDC1": "Raspberry Pi",
    # Intel
    "0002B3": "Intel", "000347": "Intel", "000423": "Intel",
    "0007E9": "Intel", "0008BD": "Intel", "000CF1": "Intel",
    "000E0C": "Intel", "000E35": "Intel", "001111": "Intel",
    "0012F0": "Intel", "001302": "Intel", "001320": "Intel",
    "0013E8": "Intel", "001517": "Intel", "001676": "Intel",
    "0016EA": "Intel", "0016EB": "Intel", "0018DE": "Intel",
    "0019D1": "Intel", "001B21": "Intel", "001CBF": "Intel",
    "001DE0": "Intel", "001E64": "Intel", "001E65": "Intel",
    # Dell
    "00065B": "Dell", "000874": "Dell", "000BDB": "Dell",
    "000D56": "Dell", "000F1F": "Dell", "001143": "Dell",
    "00123F": "Dell", "001372": "Dell", "001422": "Dell",
    "0015C5": "Dell", "0016F0": "Dell", "00188B": "Dell",
    "0019B9": "Dell", "001AA0": "Dell", "001C23": "Dell",
    "001D09": "Dell", "001E4F": "Dell", "001EC9": "Dell",
    "002170": "Dell", "002219": "Dell", "0023AE": "Dell",
    "0024E8": "Dell", "002564": "Dell", "0026B9": "Dell",
    "141877": "Dell", "14FEB5": "Dell", "180373": "Dell",
    # VMware
    "000C29": "VMware", "005056": "VMware",
    # Fortinet
    "00090F": "Fortinet", "000CE6": "Fortinet", "085B0E": "Fortinet",
    "0C5B8F": "Fortinet", "18810E": "Fortinet", "1E399D": "Fortinet",
    "30E4DB": "Fortinet", "704CA5": "Fortinet",
    # Synology / QNAP
    "001132": "Synology", "BC1401": "Synology",
    "00089B": "QNAP", "245EBE": "QNAP",
    # Amazon
    "00FC8B": "Amazon", "18742E": "Amazon", "28EF01": "Amazon",
    "34D270": "Amazon", "40B4CD": "Amazon", "4465F3": "Amazon",
    "50F5DA": "Amazon", "6837E9": "Amazon", "74C246": "Amazon",
    # Google / Nest
    "001A11": "Google", "089E08": "Google", "1CF29A": "Google",
    "3C5AB4": "Google", "48D6D5": "Google", "54600A": "Google",
    "70DC3A": "Google", "A47732": "Google",
    # Sonos
    "000E58": "Sonos", "34170F": "Sonos", "5CAA1D": "Sonos",
    "78288C": "Sonos", "94903B": "Sonos", "B8E937": "Sonos",
    # Philips Hue / Signify
    "001788": "Philips", "7C2F80": "Signify (Hue)",
    # Belkin / Wemo
    "448A5B": "Belkin", "94103E": "Belkin",
    # Lenovo
    "000732": "Lenovo", "001A6B": "Lenovo", "001C25": "Lenovo",
    "001E37": "Lenovo", "002564": "Lenovo", "002608": "Lenovo",
    "0026B9": "Lenovo", "28D244": "Lenovo", "3085A9": "Lenovo",
    # Asus
    "001A92": "ASUS", "002618": "ASUS", "086766": "ASUS",
    "107B44": "ASUS", "1C872C": "ASUS", "2C4D54": "ASUS",
    # D-Link
    "000D88": "D-Link", "0011F5": "D-Link", "00155D": "D-Link",
    "001CF0": "D-Link", "00214D": "D-Link", "002401": "D-Link",
    "1C7EE5": "D-Link", "28107B": "D-Link",
    # ZyXEL
    "00A0C5": "ZyXEL", "000D59": "ZyXEL", "001349": "ZyXEL",
    "001E5A": "ZyXEL", "002170": "ZyXEL",
}


def lookup_vendor(mac: str) -> str:
    if not mac:
        return "Unknown"
    clean = mac.upper().replace(":", "").replace("-", "").replace(".", "")
    if len(clean) < 6:
        return "Unknown"
    return OUI_VENDORS.get(clean[:6], "Unknown")


def classify_device(vendor: str, hostname: str, snmp_descr: str = "") -> str:
    """Best-effort device type from vendor / hostname / SNMP sysDescr."""
    v = vendor.lower()
    h = hostname.lower()
    d = snmp_descr.lower()

    if d:
        if any(k in d for k in ("catalyst", "nexus", "ios xe", "ios xr", " switch", "sg2", "sg3",
                                 "sg5", "procurve", "aruba switch", "comware")):
            return "switch"
        if any(k in d for k in ("airos", "unifi ap", "access point", "802.11", "wireless lan",
                                 "arubaos", "lightweight ap", "capwap")):
            return "access_point"
        if any(k in d for k in ("router", "gateway", "firewall", "pfsense", "openwrt",
                                 "dd-wrt", "asa ", "srx", "mx ", "fortigate")):
            return "router"
        if any(k in d for k in ("windows server", "esxi", "vcenter", "proxmox", "vmware",
                                 "freebsd", "truenas", "freenas")):
            return "server"
        if any(k in d for k in ("linux", "ubuntu", "debian", "centos", "alpine")):
            return "server"
        if any(k in d for k in ("windows", "macos", "mac os x")):
            return "pc"
        if any(k in d for k in ("iphone", "ipad", " ios")):
            return "mobile"
        if any(k in d for k in ("android",)):
            return "mobile"
        if any(k in d for k in ("printer", "jetdirect", "print server", "cups", "mfp")):
            return "printer"
        if any(k in d for k in ("diskstation", "synology", "qnap", "freenas", "truenas")):
            return "nas"
        if any(k in d for k in ("camera", "ipcam", "nvr", "dvr")):
            return "camera"

    if any(k in v for k in ("cisco", "juniper", "aruba", "mikrotik", "fortinet",
                             "extreme", "hp procurve", "procurve")):
        return "switch"
    if any(k in v for k in ("ubiquiti",)):
        return "access_point"
    if any(k in v for k in ("netgear", "tp-link", "asus", "d-link", "zyxel", "tenda", "linksys")):
        return "router"
    if any(k in v for k in ("apple",)):
        return "pc"
    if any(k in v for k in ("samsung", "huawei", "xiaomi", "oneplus")):
        return "mobile"
    if any(k in v for k in ("dell", "intel", "lenovo", "acer", "msi", "hp")):
        return "pc"
    if any(k in v for k in ("synology", "qnap")):
        return "nas"
    if any(k in v for k in ("xerox", "ricoh", "kyocera", "konica", "brother",
                             "epson", "canon", "lexmark")):
        return "printer"
    if "printer" in v:
        return "printer"
    if any(k in v for k in ("raspberry",)):
        return "server"
    if any(k in v for k in ("vmware",)):
        return "server"
    if any(k in v for k in ("sonos", "philips", "belkin", "shelly", "amazon", "google")):
        return "iot"

    if any(k in h for k in ("switch", "sw-", "sw_", "csw", "dsw", "core-", "dist-", "access-")):
        return "switch"
    if any(k in h for k in ("router", "gw-", "gateway", "fw-", "firewall", "pfsense")):
        return "router"
    if any(k in h for k in ("ap-", "ap_", "wifi-", "wap-", "access-point")):
        return "access_point"
    if any(k in h for k in ("nas", "storage", "backup", "synology", "qnap", "freenas")):
        return "nas"
    if any(k in h for k in ("printer", "mfp", "copier", "laserjet", "officejet")):
        return "printer"
    if any(k in h for k in ("iphone", "ipad", "macbook", "imac", "mac-", "apple")):
        return "pc"
    if any(k in h for k in ("android", "pixel", "galaxy", "oneplus")):
        return "mobile"
    if any(k in h for k in ("server", "srv-", "srv_", "db-", "web-")):
        return "server"

    return "unknown"


# ── SNMP helpers ──────────────────────────────────────────────────────────────

SNMP_COMMUNITIES = ["public", "private", "community", "snmp"]
SNMP_TIMEOUT = 1
SNMP_RETRIES = 0


def _snmp_get(ip: str, community: str, oids: list) -> dict:
    """Fetch a list of scalar OIDs via SNMPv2c GET. Returns {oid_str: value_str}."""
    if not SNMP_AVAILABLE:
        return {}
    results = {}
    try:
        objects = [ObjectType(ObjectIdentity(oid)) for oid in oids]
        engine = SnmpEngine()
        for error_indication, error_status, _, var_binds in getCmd(
            engine,
            CommunityData(community, mpModel=1),
            UdpTransportTarget((ip, 161), timeout=SNMP_TIMEOUT, retries=SNMP_RETRIES),
            ContextData(),
            *objects,
        ):
            if error_indication or error_status:
                break
            for var_bind in var_binds:
                oid_str = str(var_bind[0])
                val = var_bind[1]
                results[oid_str] = str(val).strip()
    except Exception:
        pass
    return results


def _snmp_walk(ip: str, community: str, base_oid: str) -> dict:
    """Walk a subtree via SNMPv2c GETNEXT. Returns {oid_str: value_str}."""
    if not SNMP_AVAILABLE:
        return {}
    results = {}
    try:
        engine = SnmpEngine()
        for error_indication, error_status, _, var_binds in nextCmd(
            engine,
            CommunityData(community, mpModel=1),
            UdpTransportTarget((ip, 161), timeout=SNMP_TIMEOUT, retries=SNMP_RETRIES),
            ContextData(),
            ObjectType(ObjectIdentity(base_oid)),
            lexicographicMode=False,
        ):
            if error_indication or error_status:
                break
            for var_bind in var_binds:
                oid_str = str(var_bind[0])
                results[oid_str] = str(var_bind[1]).strip()
    except Exception:
        pass
    return results


def probe_snmp(ip: str) -> tuple[str, dict]:
    """Try SNMP communities; return (working_community, system_info)."""
    for community in SNMP_COMMUNITIES:
        data = _snmp_get(ip, community, [
            "1.3.6.1.2.1.1.1.0",  # sysDescr
            "1.3.6.1.2.1.1.5.0",  # sysName
            "1.3.6.1.2.1.1.4.0",  # sysContact
            "1.3.6.1.2.1.1.6.0",  # sysLocation
            "1.3.6.1.2.1.2.1.0",  # ifNumber
        ])
        if data:
            clean = {}
            for k, v in data.items():
                if "1.1.1.0" in k:
                    clean["sysDescr"] = v
                elif "1.1.5.0" in k:
                    clean["sysName"] = v
                elif "1.1.4.0" in k:
                    clean["sysContact"] = v
                elif "1.1.6.0" in k:
                    clean["sysLocation"] = v
                elif "2.1.0" in k:
                    clean["ifNumber"] = v
            return community, clean
    return "", {}


def get_lldp_neighbors(ip: str, community: str) -> list:
    """Return list of {local_port, remote_name, remote_mac, remote_ip} via LLDP MIB."""
    neighbors = []
    # lldpRemTable: 1.0.8802.1.1.2.1.4.1
    # index: TimeMark.LocalPortNum.RemoteIndex
    # .1.5 = remChassisId (MAC), .1.7 = remPortId, .1.9 = remSysName
    rem_names = _snmp_walk(ip, community, "1.0.8802.1.1.2.1.4.1.1.9")
    rem_chassis = _snmp_walk(ip, community, "1.0.8802.1.1.2.1.4.1.1.5")

    # Local port descriptions: lldpLocPortDescr 1.0.8802.1.1.2.1.4.2.1.5
    loc_ports = _snmp_walk(ip, community, "1.0.8802.1.1.2.1.4.2.1.5")

    for oid, sys_name in rem_names.items():
        # oid ends in .timemark.localport.remindex
        suffix = oid.split("1.0.8802.1.1.2.1.4.1.1.9.")[-1]
        parts = suffix.split(".")
        if len(parts) < 3:
            continue
        local_port_num = parts[1]
        # Get local port description
        local_port_desc = ""
        for p_oid, p_val in loc_ports.items():
            if p_oid.endswith(f".{local_port_num}"):
                local_port_desc = p_val
                break

        # Find chassis ID for same index
        chassis_oid = oid.replace("1.0.8802.1.1.2.1.4.1.1.9.", "1.0.8802.1.1.2.1.4.1.1.5.")
        raw_chassis = rem_chassis.get(chassis_oid, "")
        # Parse hex MAC from SNMP octet string representation
        remote_mac = _parse_snmp_mac(raw_chassis)

        neighbors.append({
            "local_port": local_port_desc or f"port{local_port_num}",
            "remote_name": sys_name,
            "remote_mac": remote_mac,
        })
    return neighbors


def _parse_snmp_mac(raw: str) -> str:
    """Convert SNMP OctetString MAC representation to xx:xx:xx:xx:xx:xx."""
    # pysnmp returns something like "0x001122334455" or "b'\\x00\\x11...'"
    raw = raw.strip()
    hex_chars = re.sub(r'[^0-9a-fA-F]', '', raw.replace("0x", "").replace("0X", ""))
    if len(hex_chars) == 12:
        return ":".join(hex_chars[i:i+2] for i in range(0, 12, 2)).upper()
    return ""


def get_bridge_mac_table(ip: str, community: str) -> dict:
    """Return {port_num: [mac, ...]} from dot1dTpFdbTable."""
    # dot1dTpFdbPort: 1.3.6.1.2.1.17.4.3.1.2
    # dot1dTpFdbStatus: 1.3.6.1.2.1.17.4.3.1.3  (3=learned)
    port_table = _snmp_walk(ip, community, "1.3.6.1.2.1.17.4.3.1.2")
    status_table = _snmp_walk(ip, community, "1.3.6.1.2.1.17.4.3.1.3")

    mac_to_port: dict[str, str] = {}
    for oid, port in port_table.items():
        status_oid = oid.replace(".17.4.3.1.2.", ".17.4.3.1.3.")
        status = status_table.get(status_oid, "0")
        if status != "3":  # only learned entries
            continue
        # OID suffix encodes MAC as decimal octets: .1.3.6.1.2.1.17.4.3.1.2.A.B.C.D.E.F
        suffix = oid.split(".17.4.3.1.2.")[-1]
        octets = suffix.split(".")
        if len(octets) == 6:
            mac = ":".join(f"{int(o):02X}" for o in octets)
            mac_to_port[mac] = port

    port_to_macs: dict[str, list] = defaultdict(list)
    for mac, port in mac_to_port.items():
        port_to_macs[port].append(mac)
    return dict(port_to_macs)


def get_dot1d_port_ifindex(ip: str, community: str) -> dict:
    """Map dot1d bridge port number to ifIndex."""
    data = _snmp_walk(ip, community, "1.3.6.1.2.1.17.1.4.1.2")
    result = {}
    for oid, ifindex in data.items():
        port_num = oid.split(".")[-1]
        result[port_num] = ifindex
    return result


def get_if_descriptions(ip: str, community: str) -> dict:
    """Return {ifIndex: ifDescr} from ifTable."""
    data = _snmp_walk(ip, community, "1.3.6.1.2.1.2.2.1.2")
    result = {}
    for oid, descr in data.items():
        idx = oid.split(".")[-1]
        result[idx] = descr
    return result


# ── Host discovery ────────────────────────────────────────────────────────────

def get_local_networks() -> list:
    """Return list of (local_ip, network_cidr) for active non-loopback interfaces."""
    networks = []
    try:
        out = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5).stdout
        # macOS ifconfig uses hex netmask: inet x.x.x.x netmask 0xffffff00
        pattern = re.compile(r'inet (\d+\.\d+\.\d+\.\d+)\s+netmask\s+(0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)')
        for m in pattern.finditer(out):
            ip, mask = m.groups()
            if ip.startswith("127.") or ip.startswith("169.254."):
                continue
            if mask.startswith("0x"):
                mask_int = int(mask, 16)
                mask = socket.inet_ntoa(struct.pack(">I", mask_int))
            try:
                net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                if not net.is_loopback and net.prefixlen <= 24:
                    networks.append((ip, str(net)))
            except ValueError:
                pass
    except Exception:
        # Fallback: derive from default gateway
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            net = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
            networks.append((local_ip, str(net)))
        except Exception:
            pass
    return networks


def read_arp_cache() -> dict:
    """Return {ip: mac} from the OS ARP cache (no root needed)."""
    hosts = {}
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5).stdout
        pattern = re.compile(r'\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-f:]+)\s', re.IGNORECASE)
        for m in pattern.finditer(out):
            ip, mac = m.groups()
            if mac.lower() != "ff:ff:ff:ff:ff:ff" and "incomplete" not in mac.lower():
                hosts[ip] = mac.upper()
    except Exception:
        pass
    return hosts


def ping_host(ip: str, timeout_ms: int = 800) -> bool:
    """True if host responds to ICMP ping."""
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", str(timeout_ms), ip],
            capture_output=True, timeout=2
        )
        return result.returncode == 0
    except Exception:
        return False


def tcp_probe(ip: str, port: int = 80, timeout: float = 0.3) -> bool:
    """True if TCP port is open."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((ip, port))
        s.close()
        return result == 0
    except Exception:
        return False


def reverse_dns(ip: str) -> str:
    """Reverse DNS lookup; returns hostname or empty string."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def get_default_gateway() -> Optional[str]:
    """Return the default gateway IP."""
    try:
        out = subprocess.run(
            ["netstat", "-rn"], capture_output=True, text=True, timeout=5
        ).stdout
        for line in out.splitlines():
            parts = line.split()
            if parts and parts[0] in ("default", "0.0.0.0"):
                return parts[1]
    except Exception:
        pass
    return None


# ── Scanner class ─────────────────────────────────────────────────────────────

class NetworkScanner:
    def __init__(self):
        self._nodes: dict[str, dict] = {}   # ip -> node
        self._edges: list[dict] = []
        self._lock = threading.Lock()
        self.status = "idle"
        self.progress = 0
        self.progress_msg = ""

    # ── public API ────────────────────────────────────────────────────────────

    def scan(self, custom_subnet: Optional[str] = None):
        with self._lock:
            self._nodes.clear()
            self._edges.clear()
        self.status = "scanning"
        self.progress = 0

        # Phase 1 – discover hosts
        self._update("Détection des interfaces locales…", 2)
        networks = get_local_networks()
        if custom_subnet:
            networks = [("", custom_subnet)]
        if not networks:
            self.status = "error"
            self.progress_msg = "Aucune interface réseau trouvée."
            return

        gateway_ip = get_default_gateway()

        all_hosts: dict[str, str] = {}  # ip -> mac

        self._update("Lecture du cache ARP…", 5)
        all_hosts.update(read_arp_cache())

        self._update("Ping sweep en cours…", 10)
        for local_ip, net_cidr in networks:
            net = ipaddress.IPv4Network(net_cidr)
            # Skip huge subnets to avoid crawling forever
            if net.num_addresses > 1024:
                net = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)

            ips = [str(h) for h in net.hosts()]
            with ThreadPoolExecutor(max_workers=60) as ex:
                future_to_ip = {ex.submit(ping_host, ip): ip for ip in ips}
                for i, fut in enumerate(as_completed(future_to_ip)):
                    ip = future_to_ip[fut]
                    if fut.result():
                        all_hosts.setdefault(ip, "")
                    self.progress = 10 + int((i / len(ips)) * 40)

        self._update("Résolution ARP après ping…", 50)
        arp_refresh = read_arp_cache()
        for ip in list(all_hosts):
            if not all_hosts[ip]:
                all_hosts[ip] = arp_refresh.get(ip, "")

        if not all_hosts:
            self.status = "done"
            self.progress_msg = "Aucun appareil trouvé."
            return

        # Phase 2 – enrich hosts
        self._update(f"Analyse de {len(all_hosts)} appareils…", 52)
        items = list(all_hosts.items())
        with ThreadPoolExecutor(max_workers=20) as ex:
            future_to_ip = {
                ex.submit(self._enrich_host, ip, mac, ip == gateway_ip): ip
                for ip, mac in items
            }
            for i, fut in enumerate(as_completed(future_to_ip)):
                fut.result()
                self.progress = 52 + int((i / len(items)) * 35)

        # Phase 3 – build topology edges
        self._update("Construction de la topologie…", 88)
        self._build_topology(gateway_ip)

        self.status = "done"
        self.progress = 100
        self.progress_msg = f"Terminé — {len(self._nodes)} appareils, {len(self._edges)} liens"

    def get_graph(self) -> dict:
        with self._lock:
            return {
                "nodes": list(self._nodes.values()),
                "edges": list(self._edges),
                "status": self.status,
                "progress": self.progress,
                "msg": self.progress_msg,
            }

    # ── internal ──────────────────────────────────────────────────────────────

    def _update(self, msg: str, pct: int):
        self.progress_msg = msg
        self.progress = pct

    def _enrich_host(self, ip: str, mac: str, is_gateway: bool = False):
        vendor = lookup_vendor(mac)
        hostname = reverse_dns(ip) or ""

        community, snmp_info = probe_snmp(ip)
        snmp_descr = snmp_info.get("sysDescr", "")
        snmp_name = snmp_info.get("sysName", "")

        display_name = snmp_name or hostname or ip
        device_type = classify_device(vendor, display_name, snmp_descr)
        if is_gateway and device_type == "unknown":
            device_type = "router"

        node = {
            "id": ip,
            "ip": ip,
            "mac": mac,
            "vendor": vendor,
            "hostname": hostname,
            "display_name": display_name,
            "type": device_type,
            "snmp": snmp_info,
            "snmp_community": community,
            "has_snmp": bool(community),
            "lldp_neighbors": [],
        }

        if community:
            node["lldp_neighbors"] = get_lldp_neighbors(ip, community)

        with self._lock:
            self._nodes[ip] = node

    def _build_topology(self, gateway_ip: Optional[str]):
        """Create edges from LLDP data, then fall back to star topology."""
        with self._lock:
            nodes = dict(self._nodes)

        edges_set: set[frozenset] = set()
        lldp_covered: set[str] = set()

        # LLDP-based edges (most accurate — actual physical links)
        for ip, node in nodes.items():
            for nb in node.get("lldp_neighbors", []):
                remote_mac = nb.get("remote_mac", "").upper()
                # Find the node with this MAC
                remote_ip = None
                for other_ip, other_node in nodes.items():
                    if other_node.get("mac", "").upper() == remote_mac:
                        remote_ip = other_ip
                        break
                    if other_node.get("display_name", "").lower() == nb.get("remote_name", "").lower() != "":
                        remote_ip = other_ip
                        break

                if remote_ip and remote_ip != ip:
                    key = frozenset([ip, remote_ip])
                    if key not in edges_set:
                        edges_set.add(key)
                        with self._lock:
                            self._edges.append({
                                "source": ip,
                                "target": remote_ip,
                                "type": "ethernet",
                                "label": nb.get("local_port", ""),
                            })
                        lldp_covered.add(ip)
                        lldp_covered.add(remote_ip)

        # Infer via MAC address tables on switches
        switches = [(ip, n) for ip, n in nodes.items() if n["type"] == "switch" and n.get("snmp_community")]
        for sw_ip, sw_node in switches:
            community = sw_node["snmp_community"]
            mac_table = get_bridge_mac_table(sw_ip, community)
            port_ifindex = get_dot1d_port_ifindex(sw_ip, community)
            if_descrs = get_if_descriptions(sw_ip, community)

            for port, macs in mac_table.items():
                ifindex = port_ifindex.get(port, port)
                port_name = if_descrs.get(ifindex, f"port{port}")
                for mac in macs:
                    for other_ip, other_node in nodes.items():
                        if other_node.get("mac", "").upper() == mac.upper() and other_ip != sw_ip:
                            key = frozenset([sw_ip, other_ip])
                            if key not in edges_set:
                                edges_set.add(key)
                                with self._lock:
                                    self._edges.append({
                                        "source": sw_ip,
                                        "target": other_ip,
                                        "type": "ethernet",
                                        "label": port_name,
                                    })

        # Fallback: star topology via gateway for unconnected nodes
        if gateway_ip and gateway_ip in nodes:
            # Find switches and APs to act as intermediate hubs
            hubs = {ip for ip, n in nodes.items()
                    if n["type"] in ("switch", "access_point", "router")}

            for ip, node in nodes.items():
                if ip == gateway_ip:
                    continue
                already_connected = any(
                    e["source"] == ip or e["target"] == ip
                    for e in self._edges
                )
                if already_connected:
                    continue
                # Connect directly to gateway
                key = frozenset([gateway_ip, ip])
                if key not in edges_set:
                    edges_set.add(key)
                    with self._lock:
                        self._edges.append({
                            "source": gateway_ip,
                            "target": ip,
                            "type": "inferred",
                            "label": "",
                        })
