#!/usr/bin/env python3
"""Extrai evidências de um arquivo .eml sem acessar nenhuma URL.

Uso:
    python3 parse_eml.py amostra/amostra-simulada.eml
    python3 parse_eml.py amostra/amostra-simulada.eml --json

Somente biblioteca padrão. O script lê o arquivo local, lista os
cabeçalhos relevantes, o Authentication-Results e os links do corpo
(texto visível x destino), aplicando defang em todos os indicadores.
Nenhuma requisição de rede é feita.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

HEADERS_OF_INTEREST = [
    "From",
    "Reply-To",
    "Return-Path",
    "To",
    "Subject",
    "Date",
    "Message-ID",
    "X-Mailer",
    "Authentication-Results",
]

URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def defang(value: str) -> str:
    """Neutraliza um indicador para publicação segura (sem clique acidental)."""
    value = value.replace("https://", "hxxps://").replace("http://", "hxxp://")
    return value.replace(".", "[.]")


def defang_text(value: str | None) -> str | None:
    """Aplica defang a domínios, IPs e URLs dentro de um texto maior.

    Usado na saída (terminal e JSON) para que prints e relatórios possam
    ser publicados sem nenhum indicador clicável ou resolvível.
    """
    if value is None:
        return None
    value = value.replace("https://", "hxxps://").replace("http://", "hxxp://")
    value = IP_RE.sub(lambda m: m.group(0).replace(".", "[.]"), value)
    value = re.sub(r"\.(example|com\.br|gov\.br|com|net|org)\b", r"[.]\1", value)
    return value


class LinkExtractor(HTMLParser):
    """Coleta pares (href, texto visível) de um corpo HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[dict[str, str]] = []
        self._current_href: str | None = None
        self._current_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            self._current_href = dict(attrs).get("href") or ""
            self._current_text = []

    def handle_data(self, data: str) -> None:
        if self._current_href is not None:
            self._current_text.append(data.strip())

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._current_href is not None:
            self.links.append(
                {
                    "href": self._current_href,
                    "texto_visivel": " ".join(t for t in self._current_text if t),
                }
            )
            self._current_href = None
            self._current_text = []


def domain_of_address(value: str | None) -> str | None:
    if not value:
        return None
    _, addr = parseaddr(value)
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else None


def analyse(path: Path) -> dict:
    raw = path.read_bytes()
    msg = BytesParser(policy=policy.default).parsebytes(raw)

    headers = {name: defang_text(str(msg[name])) if msg[name] else None for name in HEADERS_OF_INTEREST}
    received_raw = [str(value) for value in msg.get_all("Received", [])]
    received = [defang_text(value) for value in received_raw]

    links: list[dict[str, str]] = []
    plain_urls: set[str] = set()
    for part in msg.walk():
        if part.get_content_maintype() != "text":
            continue
        try:
            body = part.get_content()
        except (LookupError, UnicodeDecodeError):
            continue
        if part.get_content_subtype() == "html":
            parser = LinkExtractor()
            parser.feed(body)
            links.extend(parser.links)
        plain_urls.update(URL_RE.findall(body))

    for link in links:
        href_domain = urlparse(link["href"]).hostname or ""
        link["dominio_destino"] = defang(href_domain)
        link["href_defanged"] = defang(link["href"])
        # Sinal clássico: o texto promete um domínio, o destino é outro.
        link["texto_cita_dominio_diferente"] = bool(
            re.search(r"[\w-]+\.(com|com\.br|net|org|gov\.br)\b", link["texto_visivel"])
            and href_domain not in link["texto_visivel"]
        )
        del link["href"]

    # Marca fora do dominio oficial: "correios" em qualquer dominio que nao
    # seja correios.com.br (ou subdominio dele) e sinal de lookalike.
    brand_alerts = []
    candidate_domains = {
        domain_of_address(str(msg[name])) for name in ("From", "Reply-To", "Return-Path") if msg[name]
    } | {urlparse(link["href_defanged"].replace("[.]", ".").replace("hxxps://", "https://")).hostname or "" for link in links}
    for domain in sorted(d for d in candidate_domains if d):
        if "correios" in domain and not (domain == "correios.com.br" or domain.endswith(".correios.com.br")):
            brand_alerts.append(defang(domain))

    auth = headers.get("Authentication-Results") or ""
    auth_results = {
        mech: (match.group(1) if (match := re.search(rf"{mech}=(\w+)", auth)) else None)
        for mech in ("spf", "dkim", "dmarc")
    }

    return {
        "arquivo": path.name,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "cabecalhos": headers,
        "dominios": {
            "from": defang(domain_of_address(str(msg["From"]))) if msg["From"] else None,
            "reply_to": defang(domain_of_address(str(msg["Reply-To"]))) if msg["Reply-To"] else None,
            "return_path": defang(domain_of_address(str(msg["Return-Path"]))) if msg["Return-Path"] else None,
        },
        "received_cadeia_topo_para_base": received,
        "ips_na_cadeia_received": sorted({defang(ip) for hop in received_raw for ip in IP_RE.findall(hop)}),
        "autenticacao": auth_results,
        "links": links,
        "urls_no_texto_defanged": sorted(defang(url) for url in plain_urls),
        "alertas_marca": brand_alerts,
    }


def print_human(result: dict) -> None:
    print(f"Arquivo : {result['arquivo']}")
    print(f"SHA-256 : {result['sha256']}")
    print("\n== Cabeçalhos ==")
    for name, value in result["cabecalhos"].items():
        print(f"{name}: {value}")
    print("\n== Domínios (divergência entre eles é sinal de phishing) ==")
    for label, domain in result["dominios"].items():
        print(f"{label}: {domain or '-'}")
    print("\n== IPs na cadeia Received ==")
    for ip in result["ips_na_cadeia_received"]:
        print(f"- {ip}")
    print("\n== Autenticação ==")
    for mech, value in result["autenticacao"].items():
        print(f"{mech.upper()}: {value}")
    print("\n== Links (texto visível x destino, sem acessar) ==")
    for link in result["links"]:
        print(f"- texto: {defang_text(link['texto_visivel'])!r}")
        print(f"  destino: {link['href_defanged']}")
        print(f"  texto cita domínio diferente do destino: {link['texto_cita_dominio_diferente']}")
    if result["alertas_marca"]:
        print("\n== Alertas de marca (correios fora do domínio oficial) ==")
        for domain in result["alertas_marca"]:
            print(f"- {domain}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("eml", type=Path, help="caminho do arquivo .eml")
    parser.add_argument("--json", action="store_true", help="saída em JSON")
    args = parser.parse_args()

    if not args.eml.is_file():
        print(f"Arquivo não encontrado: {args.eml}", file=sys.stderr)
        return 1

    result = analyse(args.eml)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print_human(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
