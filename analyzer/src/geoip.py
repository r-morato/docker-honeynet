"""
geoip.py

Optional, offline geolocation of source IPs from MaxMind's free GeoLite2
databases (or any MaxMind-format .mmdb file). Nothing leaves the machine: the
lookups are against files you downloaded yourself.

- A Country or City database adds ``country_code`` / ``country``
  (and ``city`` with the City database).
- An ASN database adds ``asn`` / ``asn_org``, which usually names the hosting
  provider a bot is running from.

Private, loopback and other reserved addresses are never looked up. The
``maxminddb`` package is only imported when a database is actually given, so
the analyzer still runs without it.
"""

import ipaddress


class GeoIPError(RuntimeError):
    """A database couldn't be opened (missing file, wrong format, no reader)."""


def _open(path):
    try:
        import maxminddb
    except ImportError as e:
        raise GeoIPError("GeoIP needs the maxminddb package: pip install maxminddb") from e
    try:
        return maxminddb.open_database(path)
    except FileNotFoundError as e:
        raise GeoIPError(f"database not found: {path}") from e
    except Exception as e:  # maxminddb raises InvalidDatabaseError and friends
        raise GeoIPError(f"not a readable MaxMind database: {path} ({e})") from e


def _public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _country_fields(rec):
    if not isinstance(rec, dict):
        return {}
    country = rec.get("country") or rec.get("registered_country") or {}
    out = {}
    if country.get("iso_code"):
        out["country_code"] = country["iso_code"]
        out["country"] = (country.get("names") or {}).get("en", country["iso_code"])
    city = (rec.get("city") or {}).get("names", {}).get("en")
    if city:
        out["city"] = city
    return out


def _asn_fields(rec):
    if not isinstance(rec, dict):
        return {}
    out = {}
    if rec.get("autonomous_system_number"):
        out["asn"] = rec["autonomous_system_number"]
    if rec.get("autonomous_system_organization"):
        out["asn_org"] = rec["autonomous_system_organization"]
    return out


def enrich(sessions, country_db=None, asn_db=None):
    """
    Add geo fields to each session in place. Returns how many distinct source
    IPs got at least one field. Lookups are cached per IP.
    """
    readers = []
    try:
        if country_db:
            readers.append((_open(country_db), _country_fields))
        if asn_db:
            readers.append((_open(asn_db), _asn_fields))
        if not readers:
            return 0

        cache = {}
        for s in sessions:
            ip = s.get("src_ip")
            if not ip or not _public(ip):
                continue
            if ip not in cache:
                fields = {}
                for reader, extract in readers:
                    try:
                        fields.update(extract(reader.get(ip)))
                    except ValueError:  # e.g. an IPv6 address against an IPv4-only database
                        pass
                cache[ip] = fields
            s.update(cache[ip])
        return sum(1 for f in cache.values() if f)
    finally:
        for reader, _ in readers:
            reader.close()


def describe(s):
    """Short label for an IP's origin, e.g. "DE, Hetzner Online GmbH", or ""."""
    parts = [s.get("country_code"), s.get("asn_org")]
    return ", ".join(p for p in parts if p)
