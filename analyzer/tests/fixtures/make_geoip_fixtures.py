"""
Builds the two tiny MaxMind-format databases the GeoIP tests use.

The mappings are made up for testing (and the org names say so). They are not
real GeoLite2 data. Only needed if you change them:

    pip install mmdb-writer
    python tests/fixtures/make_geoip_fixtures.py
"""

import os

from mmdb_writer import MMDBWriter
from netaddr import IPSet

HERE = os.path.dirname(os.path.abspath(__file__))

COUNTRIES = {
    "62.171.0.0/16": ("DE", "Germany"),
    "194.180.48.0/24": ("NL", "Netherlands"),
    "192.241.0.0/16": ("US", "United States"),
    "5.188.62.0/24": ("RU", "Russia"),
    "2001:db8:1::/48": ("GB", "United Kingdom"),  # documentation range, only used for the IPv6 test
}
ASNS = {
    "62.171.0.0/16": (64496, "Test Hosting DE (fixture)"),
    "192.241.0.0/16": (64497, "Test Cloud US (fixture)"),
}


def build():
    country = MMDBWriter(ip_version=6, ipv4_compatible=True, database_type="GeoLite2-Country",
                         languages=["en"], description="test fixture, not real data")
    for net, (code, name) in COUNTRIES.items():
        country.insert_network(IPSet([net]), {"country": {"iso_code": code, "names": {"en": name}}})
    country.to_db_file(os.path.join(HERE, "test-country.mmdb"))

    asn = MMDBWriter(ip_version=6, ipv4_compatible=True, database_type="GeoLite2-ASN",
                     languages=["en"], description="test fixture, not real data")
    for net, (number, org) in ASNS.items():
        asn.insert_network(IPSet([net]), {"autonomous_system_number": number, "autonomous_system_organization": org})
    asn.to_db_file(os.path.join(HERE, "test-asn.mmdb"))


if __name__ == "__main__":
    build()
