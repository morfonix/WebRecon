
import requests
import argparse
import json
import os
import re
import ssl
import socket

from datetime import datetime
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from colorama import Fore, Style, init

init(autoreset=True)

BANNER = r"""
 __        __     _     ____                      
 \ \      / /__  | |__ |  _ \ ___  ___ ___  _ __
  \ \ /\ / / _ \ | '_ \| |_) / _ \/ __/ _ \| '_ \
   \ V  V / (_) || |_) |  _ <  __/ (_| (_) | | | |
    \_/\_/ \___/ |_.__/|_| \_\___|\___\___/|_| |_|

                 WebRecon 2.0
            Web Reconnaissance Tool
"""

HEADERS = {
    "User-Agent": "WebRecon/2.0 (Authorized Testing)"
}

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy"
]

TECHNOLOGIES = {
    "WordPress": ["wp-content", "wp-includes"],
    "Joomla": ["joomla"],
    "Drupal": ["drupal.settings"],
    "React": ["react-dom", "__react"],
    "Vue.js": ["vue.js", "__vue__"],
    "Angular": ["ng-version"],
    "Bootstrap": ["bootstrap.min.css"],
    "jQuery": ["jquery"],
    "Next.js": ["_next/static", "__next"]
}

SERVER_ERRORS = [500, 502, 503, 504]


class WebRecon:

    def __init__(self, target, timeout=10, max_links=150):
        if not target.startswith(("http://", "https://")):
            target = "https://" + target

        self.target = target.rstrip("/")
        self.host = urlparse(self.target).hostname

        if not self.host:
            raise ValueError("Invalid target URL")

        self.timeout = timeout
        self.max_links = max_links

        self.session = requests.Session()
        self.session.headers.update(HEADERS)

        self.results = {
            "tool": "WebRecon",
            "version": "2.0",
            "target": self.target,
            "date": datetime.now().isoformat(),
            "http": {},
            "security_headers": {},
            "technologies": [],
            "files": {},
            "links": [],
            "tls": {},
            "server_errors": []
        }

    def request(self, url):
        try:
            return self.session.get(
                url,
                timeout=self.timeout,
                allow_redirects=True
            )
        except requests.RequestException as error:
            print(Fore.RED + f"[!] Request error: {error}")
            return None

    # HTTP ANALYSIS

    def check_http(self):
        print(Fore.CYAN + "\n[1] HTTP Analysis")

        response = self.request(self.target)

        if not response:
            return None

        self.results["http"] = {
            "status": response.status_code,
            "url": response.url,
            "redirects": len(response.history),
            "server": response.headers.get("Server"),
            "powered_by": response.headers.get("X-Powered-By"),
            "content_type": response.headers.get("Content-Type")
        }

        print(Fore.GREEN + f"[+] Status: {response.status_code}")
        print(Fore.GREEN + f"[+] Server: {response.headers.get('Server', 'Unknown')}")

        for header in SECURITY_HEADERS:
            value = response.headers.get(header)

            self.results["security_headers"][header] = {
                "present": bool(value),
                "value": value
            }

            if value:
                print(Fore.GREEN + f"[+] {header}: {value}")
            else:
                print(Fore.YELLOW + f"[-] Missing: {header}")

        if response.status_code in SERVER_ERRORS:
            self.results["server_errors"].append({
                "url": response.url,
                "status": response.status_code
            })

        return response

    # TECHNOLOGY DETECTION

    def detect_technologies(self, response):
        print(Fore.CYAN + "\n[2] Technology Detection")

        if not response:
            return

        html = response.text.lower()
        detected = set()

        for technology, signatures in TECHNOLOGIES.items():
            for signature in signatures:
                if signature in html:
                    detected.add(technology)
                    break

        server = response.headers.get("Server")
        powered = response.headers.get("X-Powered-By")

        if server:
            detected.add("Server: " + server)

        if powered:
            detected.add("X-Powered-By: " + powered)

        soup = BeautifulSoup(response.text, "html.parser")

        generator = soup.find(
            "meta",
            attrs={"name": re.compile("^generator$", re.I)}
        )

        if generator and generator.get("content"):
            detected.add("Generator: " + generator["content"])

        self.results["technologies"] = sorted(detected)

        for item in sorted(detected):
            print(Fore.GREEN + f"[+] {item}")

        if not detected:
            print(Fore.YELLOW + "[-] No technologies detected")

    # ROBOTS AND SITEMAP

    def check_files(self):
        print(Fore.CYAN + "\n[3] Public Files")

        for filename in ["robots.txt", "sitemap.xml"]:

            url = urljoin(self.target + "/", filename)
            response = self.request(url)

            if not response:
                continue

            self.results["files"][filename] = {
                "url": response.url,
                "status": response.status_code
            }

            if response.status_code == 200:

                self.results["files"][filename]["content"] = (
                    response.text[:4000]
                )

                print(Fore.GREEN + f"[+] Found: {url}")

            else:
                print(Fore.YELLOW + f"[-] {filename}: {response.status_code}")

    # LINK COLLECTION

    def collect_links(self, response):
        print(Fore.CYAN + "\n[4] Link Collection")

        if not response:
            return

        soup = BeautifulSoup(response.text, "html.parser")
        links = set()

        for tag in soup.find_all("a", href=True):

            url = urljoin(response.url, tag["href"])
            parsed = urlparse(url)

            if (
                parsed.scheme in ("http", "https")
                and parsed.hostname == self.host
            ):
                links.add(url.split("#")[0])

            if len(links) >= self.max_links:
                break

        self.results["links"] = sorted(links)

        for link in sorted(links):
            print(Fore.GREEN + f"[+] {link}")

        print(Fore.CYAN + f"[+] Total: {len(links)}")

    # TLS ANALYSIS

    def check_tls(self):
        print(Fore.CYAN + "\n[5] TLS Analysis")

        parsed = urlparse(self.target)

        if parsed.scheme != "https":
            print(Fore.YELLOW + "[-] HTTPS not enabled")
            self.results["tls"] = {"status": "Skipped: HTTP"}
            return

        try:
            context = ssl.create_default_context()
            port = parsed.port or 443

            with socket.create_connection(
                (self.host, port),
                timeout=self.timeout
            ) as sock:

                with context.wrap_socket(
                    sock,
                    server_hostname=self.host
                ) as secure:

                    cert = secure.getpeercert()

                    self.results["tls"] = {
                        "protocol": secure.version(),
                        "cipher": secure.cipher()[0],
                        "subject": cert.get("subject"),
                        "issuer": cert.get("issuer"),
                        "expires": cert.get("notAfter")
                    }

                    print(Fore.GREEN + f"[+] TLS: {secure.version()}")
                    print(Fore.GREEN + f"[+] Expires: {cert.get('notAfter')}")

        except Exception as error:
            self.results["tls"] = {"error": str(error)}
            print(Fore.RED + f"[!] TLS error: {error}")

    # JSON REPORT

    def save_report(self):
        os.makedirs("reports", exist_ok=True)

        safe_host = re.sub(
            r"[^a-zA-Z0-9.-]",
            "_",
            self.host
        )

        filename = (
            f"reports/webrecon_{safe_host}.json"
        )

        with open(filename, "w", encoding="utf-8") as file:
            json.dump(
                self.results,
                file,
                indent=4,
                ensure_ascii=False
            )

        print(Fore.GREEN + f"\n[+] Report saved: {filename}")

    # MAIN

    def run(self):
        print(Fore.CYAN + Style.BRIGHT + BANNER)
        print(Fore.WHITE + f"Target: {self.target}")

        response = self.check_http()

        self.detect_technologies(response)
        self.check_files()
        self.collect_links(response)
        self.check_tls()

        self.save_report()

        print(Fore.GREEN + "\n[+] WebRecon 2.0 completed!")


def main():

    parser = argparse.ArgumentParser(
        description="WebRecon 2.0"
    )

    parser.add_argument(
        "-u", "--url",
        required=True,
        help="Target URL"
    )

    parser.add_argument(
        "--timeout",
        type=int,
        default=10
    )

    parser.add_argument(
        "--max-links",
        type=int,
        default=150
    )

    args = parser.parse_args()

    if args.timeout < 1 or args.max_links < 1:
        parser.error("Timeout and max-links must be positive")

    try:
        scanner = WebRecon(
            args.url,
            timeout=args.timeout,
            max_links=args.max_links
        )

        scanner.run()

    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
