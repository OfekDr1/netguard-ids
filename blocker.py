import ipaddress
import json
import os
import subprocess
from datetime import datetime

class FirewallBlocker:
    def __init__(self, state_file="blocked_ips.json", config_file="config.json"):
        self.state_file = state_file
        self.config_file = config_file

    def _load_whitelist(self):
        if not os.path.exists(self.config_file):
            return ["127.0.0.1"]
        with open(self.config_file, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        return cfg.get("whitelist", ["127.0.0.1"])

    def _get_local_ips(self):
        try:
            return set(subprocess.check_output(["hostname", "-I"]).decode().split())
        except Exception:
            return {"127.0.0.1"}

    def is_whitelisted(self, ip_str):
        try:
            target = ipaddress.ip_address(ip_str)
        except ValueError:
            return True

        if target.is_loopback or ip_str in self._get_local_ips():
            return True

        for entry in self._load_whitelist():
            try:
                if "/" in entry:
                    if target in ipaddress.ip_network(entry, strict=False):
                        return True
                elif target == ipaddress.ip_address(entry):
                    return True
            except ValueError:
                continue
        return False

    def load_blocked(self):
        if not os.path.exists(self.state_file):
            return {}
        try:
            with open(self.state_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def _save_blocked(self, data):
        with open(self.state_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)

    def _chain_exists(self, chain):
        res = subprocess.run(
            ["iptables", "-L", chain, "-n"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        return res.returncode == 0

    def _rule_exists(self, chain, ip_str):
        res = subprocess.run(
            ["iptables", "-C", chain, "-s", ip_str, "-j", "DROP"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        return res.returncode == 0

    def _get_active_drops(self, chain):
        res = subprocess.run(["iptables", "-S", chain], capture_output=True, text=True)
        if res.returncode != 0:
            return set()
        active = set()
        for line in res.stdout.splitlines():
            parts = line.split()
            if "-A" in parts and chain in parts and "-s" in parts and "-j" in parts and "DROP" in parts:
                src = parts[parts.index("-s") + 1].split("/")[0]
                active.add(src)
        return active

    def request_block(self, ip_str, reason="Manual / Alert Containment", source="Dashboard"):
        try:
            ipaddress.ip_address(ip_str)
        except ValueError:
            return False, "Invalid IP address format"

        if self.is_whitelisted(ip_str):
            return False, f"Protected IP ({ip_str} is in Whitelist / Local)"

        blocked = self.load_blocked()
        blocked[ip_str] = {
            "blocked_at": datetime.now().isoformat(),
            "reason": reason,
            "source": source
        }
        self._save_blocked(blocked)
        return True, f"Block rule queued & applied for {ip_str}"

    def request_unblock(self, ip_str):
        blocked = self.load_blocked()
        if ip_str in blocked:
            del blocked[ip_str]
            self._save_blocked(blocked)
        return True, f"Unblocked {ip_str}"

    def sync_rules(self):
        blocked = self.load_blocked()
        desired_ips = {ip for ip in blocked.keys() if not self.is_whitelisted(ip)}

        chains = ["INPUT"]
        if self._chain_exists("DOCKER-USER"):
            chains.append("DOCKER-USER")

        for chain in chains:
            active_ips = self._get_active_drops(chain)
            for ip_str in desired_ips - active_ips:
                subprocess.run(
                    ["iptables", "-I", chain, "1", "-s", ip_str, "-j", "DROP"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL
                )
            for ip_str in active_ips - desired_ips:
                while self._rule_exists(chain, ip_str):
                    subprocess.run(
                        ["iptables", "-D", chain, "-s", ip_str, "-j", "DROP"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL
                    )
