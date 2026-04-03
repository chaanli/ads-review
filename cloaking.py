"""
Ad Cloaking Traffic Filter
===========================
Three-layer bot detection system for ad traffic filtering.

Usage:
    from cloaking import TrafficFilter
    
    f = TrafficFilter(config_path="config.yaml")
    result = f.check_request(ip="1.2.3.4", user_agent="...", headers={})
"""

import os
import json
import time
import logging
import hashlib
import hmac
import requests
from datetime import datetime
from typing import Optional, Dict, List
from dataclasses import dataclass, field


# Known bot IP ranges (sample - full list loaded from database)
BOT_IP_PREFIXES = [
    "66.249.",     # Googlebot
    "66.102.",     # Google
    "64.18.",      # Google
    "207.46.",     # Bing
    "40.77.",      # Bing
    "157.55.",     # Bing
    "199.16.156.", # Twitter
    "69.171.",     # Facebook
    "66.220.",     # Facebook
    "31.13.",      # Facebook
    "173.252.",    # Facebook
    "204.15.20.",  # Facebook
]

# Known datacenter ASN list
DATACENTER_ASNS = {
    "AS14618", "AS16509", "AS15169",  # AWS, Google Cloud
    "AS8075",  "AS13335",              # Microsoft, Cloudflare
    "AS14061", "AS63949",              # DigitalOcean, Linode
    "AS20473", "AS36352",              # Vultr, ColoCrossing
}


@dataclass
class CheckResult:
    """Result of a traffic check."""
    is_bot: bool
    score: int  # 0-100, higher = more human-like
    layers: Dict[str, dict] = field(default_factory=dict)
    action: str = "show_offer"
    latency_ms: float = 0
    
    def to_dict(self):
        return {
            "is_bot": self.is_bot,
            "score": self.score,
            "layers": self.layers,
            "action": self.action,
            "latency_ms": round(self.latency_ms, 1)
        }


class IPChecker:
    """Layer 1: IP-based bot detection."""
    
    def __init__(self, config: dict):
        self.logger = logging.getLogger("cloak.ip")
        self.bot_ips = set()
        self.vpn_ips = set()
        self._load_database(config)
    
    def _load_database(self, config: dict):
        db_path = config.get("database_path", "data/bot_ips.txt")
        if os.path.exists(db_path):
            with open(db_path) as f:
                self.bot_ips = set(line.strip() for line in f if line.strip())
        self.logger.info(f"Loaded {len(self.bot_ips)} bot IPs")
    
    def check(self, ip: str) -> dict:
        # Direct match
        if ip in self.bot_ips:
            return {"passed": False, "detail": "known bot IP", "score": 0}
        
        # Prefix match
        for prefix in BOT_IP_PREFIXES:
            if ip.startswith(prefix):
                return {"passed": False, "detail": f"bot range {prefix}", "score": 5}
        
        # Private/localhost
        if ip.startswith(("10.", "172.16.", "192.168.", "127.")):
            return {"passed": False, "detail": "private IP", "score": 0}
        
        return {"passed": True, "detail": "clean IP", "score": 100}


class FingerprintChecker:
    """Layer 2: Browser fingerprint analysis."""
    
    BOT_SIGNATURES = [
        "HeadlessChrome", "PhantomJS", "Selenium", "WebDriver",
        "puppeteer", "playwright", "cypress", "nightmare"
    ]
    
    def __init__(self, config: dict):
        self.logger = logging.getLogger("cloak.fp")
        self.config = config
    
    def check(self, user_agent: str, headers: dict, fingerprint: dict = None) -> dict:
        score = 100
        details = []
        
        # User-Agent checks
        ua_lower = user_agent.lower()
        for sig in self.BOT_SIGNATURES:
            if sig.lower() in ua_lower:
                return {"passed": False, "detail": f"bot signature: {sig}", "score": 0}
        
        # Missing headers that real browsers always send
        if not headers.get("Accept-Language"):
            score -= 30
            details.append("no Accept-Language")
        
        if not headers.get("Accept-Encoding"):
            score -= 20
            details.append("no Accept-Encoding")
        
        # Check for WebDriver flag
        if headers.get("X-WebDriver"):
            return {"passed": False, "detail": "WebDriver detected", "score": 0}
        
        # Fingerprint analysis
        if fingerprint:
            if not fingerprint.get("canvas_hash"):
                score -= 25
                details.append("no canvas")
            if not fingerprint.get("webgl_hash"):
                score -= 15
                details.append("no WebGL")
        
        passed = score >= 50
        detail = "human browser" if passed else "; ".join(details)
        return {"passed": passed, "detail": detail, "score": score}


class BehaviorChecker:
    """Layer 3: User behavior analysis."""
    
    def __init__(self, config: dict):
        self.logger = logging.getLogger("cloak.behavior")
        self.min_mouse = config.get("min_mouse_events", 3)
        self.min_scroll = config.get("min_scroll_depth", 10)
        self.min_time = config.get("min_time_on_page", 2)
    
    def check(self, behavior_data: dict = None) -> dict:
        if not behavior_data:
            return {"passed": True, "detail": "no behavior data (first visit)", "score": 70}
        
        score = 100
        details = []
        
        mouse_events = behavior_data.get("mouse_events", 0)
        if mouse_events < self.min_mouse:
            score -= 40
            details.append(f"low mouse activity ({mouse_events})")
        
        scroll_depth = behavior_data.get("scroll_depth", 0)
        if scroll_depth < self.min_scroll:
            score -= 30
            details.append(f"low scroll ({scroll_depth}%)")
        
        time_on_page = behavior_data.get("time_on_page", 0)
        if time_on_page < self.min_time:
            score -= 30
            details.append(f"too fast ({time_on_page}s)")
        
        # Check for perfectly linear mouse movements (bot pattern)
        if behavior_data.get("linear_mouse_ratio", 0) > 0.9:
            score -= 50
            details.append("robotic mouse movement")
        
        passed = score >= 50
        detail = "natural patterns" if passed else "; ".join(details)
        return {"passed": passed, "detail": detail, "score": score}


class TrafficFilter:
    """Main traffic filtering orchestrator."""
    
    def __init__(self, config_path: str = "config.yaml"):
        import yaml
        with open(config_path) as f:
            self.config = yaml.safe_load(f)
        
        det = self.config.get("detection", {})
        self.ip_checker = IPChecker(det.get("ip_database", {}))
        self.fp_checker = FingerprintChecker(det.get("fingerprint", {}))
        self.behavior_checker = BehaviorChecker(det.get("behavior", {}))
        
        self.hmac_key = self.config.get("security", {}).get("hmac_key", "default")
        self.logger = logging.getLogger("cloak.filter")
        
        # Stats
        self.stats = {"total": 0, "bots": 0, "humans": 0}
    
    def check_request(self, ip: str, user_agent: str, 
                      headers: dict = None, fingerprint: dict = None,
                      behavior: dict = None) -> CheckResult:
        start = time.time()
        headers = headers or {}
        layers = {}
        
        # Layer 1: IP
        ip_result = self.ip_checker.check(ip)
        layers["ip"] = ip_result
        if not ip_result["passed"]:
            return self._make_result(True, ip_result["score"], layers, start)
        
        # Layer 2: Fingerprint
        fp_result = self.fp_checker.check(user_agent, headers, fingerprint)
        layers["fingerprint"] = fp_result
        if not fp_result["passed"]:
            return self._make_result(True, fp_result["score"], layers, start)
        
        # Layer 3: Behavior
        bh_result = self.behavior_checker.check(behavior)
        layers["behavior"] = bh_result
        
        # Combined score
        combined = (ip_result["score"] * 0.2 + 
                   fp_result["score"] * 0.3 + 
                   bh_result["score"] * 0.5)
        
        is_bot = combined < 50
        return self._make_result(is_bot, int(combined), layers, start)
    
    def _make_result(self, is_bot, score, layers, start):
        self.stats["total"] += 1
        if is_bot:
            self.stats["bots"] += 1
        else:
            self.stats["humans"] += 1
        
        return CheckResult(
            is_bot=is_bot,
            score=score,
            layers=layers,
            action="show_safe" if is_bot else "show_offer",
            latency_ms=(time.time() - start) * 1000
        )
    
    def generate_token(self, data: str) -> str:
        return hmac.new(
            self.hmac_key.encode(), data.encode(), hashlib.sha256
        ).hexdigest()
    
    def get_stats(self) -> dict:
        total = self.stats["total"] or 1
        return {
            "total_requests": self.stats["total"],
            "bots_blocked": self.stats["bots"],
            "humans_passed": self.stats["humans"],
            "accuracy": f"{(self.stats['humans'] / total * 100):.1f}%",
        }


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Ad Traffic Filter")
    parser.add_argument("-c", "--config", default="config.yaml")
    parser.add_argument("--check-ip", help="Check a specific IP")
    parser.add_argument("--stats", action="store_true")
    args = parser.parse_args()
    
    f = TrafficFilter(config_path=args.config)
    if args.check_ip:
        r = f.check_request(ip=args.check_ip, user_agent="test")
        print(json.dumps(r.to_dict(), indent=2))
    elif args.stats:
        print(json.dumps(f.get_stats(), indent=2))

