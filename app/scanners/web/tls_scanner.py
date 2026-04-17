import socket
import ssl
from datetime import datetime

from app.core.redaction import redact_text
from app.engine.scan_context import FindingRecord, ScanContext
from app.scanners.base import BaseScanner


class TLSScanner(BaseScanner):
    name = "tls_scanner"
    category = "web"

    def run(self, context: ScanContext) -> list[FindingRecord]:
        findings: list[FindingRecord] = []
        host = context.target.host
        try:
            with socket.create_connection((host, 443), timeout=context.settings.scan_connect_timeout) as sock:
                with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as secure_sock:
                    cert = secure_sock.getpeercert()
                    expires = cert.get("notAfter")
                    if expires:
                        expiry = datetime.strptime(expires, "%b %d %H:%M:%S %Y %Z")
                        days_left = (expiry - datetime.utcnow()).days
                        if days_left < 15:
                            evidence = f"Certificado expira em {days_left} dia(s)."
                            findings.append(
                                FindingRecord(
                                    title="Certificado proximo da expiracao",
                                    category="web",
                                    subcategory="tls",
                                    severity="MEDIUM",
                                    confidence="HIGH",
                                    asset=host,
                                    location=context.target.normalized_url,
                                    endpoint=context.target.normalized_url,
                                    method="GET",
                                    parameter="",
                                    evidence_raw=evidence,
                                    evidence_redacted=redact_text(evidence),
                                    impact="Se o certificado expirar, usuarios podem perder confianca e acesso seguro.",
                                    recommendation="Renovar ou reemitir o certificado antes da expiracao.",
                                    scanner_name=self.name,
                                )
                            )
        except Exception as exc:
            findings.append(
                FindingRecord(
                    title="Falha ao validar TLS",
                    category="web",
                    subcategory="tls",
                    severity="LOW",
                    confidence="MEDIUM",
                    asset=host,
                    location=context.target.normalized_url,
                    endpoint=context.target.normalized_url,
                    method="GET",
                    parameter="",
                    evidence_raw=str(exc),
                    evidence_redacted=redact_text(str(exc)),
                    impact="Nao foi possivel confirmar a postura TLS do alvo com a validacao segura.",
                    recommendation="Revisar HTTPS, cadeia do certificado e disponibilidade na porta 443.",
                    scanner_name=self.name,
                )
            )
        return findings
