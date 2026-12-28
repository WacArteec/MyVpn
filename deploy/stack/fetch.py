"""Download the actual subscription. Container tests don't change host routes."""
from pathlib import Path
import os
import urllib.request

request = urllib.request.Request("http://panel:3000/s/" + os.environ["FEED_TOKEN"],
                                 headers={"User-Agent": "Mihomo"})
with urllib.request.urlopen(request, timeout=10) as response:
    profile = response.read().decode()
assert "DOMAIN-SUFFIX,ai.test," in profile
assert "DOMAIN-SUFFIX,ru,DIRECT" in profile
assert "reality-opts:" not in profile and "port: 9443" in profile
assert "172.30.250.10" in profile and "172.30.251.11" not in profile
assert "tun:\n  enable: true" in profile
Path("/profile/client.yaml").write_text(profile.replace("tun:\n  enable: true", "tun:\n  enable: false"))
